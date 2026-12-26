"""Regression tests for the reviewed panel RC inputs."""

import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import textwrap
import unittest
from unittest.mock import patch
import zipfile

from ops import panel_rc as oci, panel_rc_release as release


VERSION = "1.2.3-rc.4"
REVISION = "a" * 40
BRANCH = f"rc/panel-v{VERSION}"
ROOT = Path(__file__).resolve().parents[2]


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def native_image(root, *, component="backend", layout="1.0.0", platform="amd64", wrong_diff=False, wrong_sbom=False,
                 version=VERSION, revision=REVISION, damaged=False):
    blobs = {}

    def blob(data, media):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        identifier = sha256(data)
        blobs[identifier] = data
        return {"digest": identifier, "size": len(data), "mediaType": media}

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w"):
        pass
    raw_layer = layer.getvalue()
    diff_id = sha256(raw_layer)
    config = blob({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Labels": {"org.opencontainers.image.title": f"Sekvyr {component}",
                              "org.opencontainers.image.version": version,
                              "org.opencontainers.image.revision": revision}},
        "rootfs": {"type": "layers", "diff_ids": [sha256(b"other") if wrong_diff else diff_id]},
    }, oci.CONFIG)
    image = blob({
        "schemaVersion": 2, "mediaType": oci.MANIFEST, "config": config,
        "layers": [blob(gzip.compress(raw_layer), oci.LAYER + "+gzip")],
    }, oci.MANIFEST)
    image["platform"] = {"os": "linux", "architecture": platform}
    if damaged:
        blobs[config["digest"]] = blobs[config["digest"]].replace(b"linux", b"LINUX")
    files = {
        "index.json": json.dumps({"schemaVersion": 2, "mediaType": oci.INDEX,
                                  "manifests": [image]}).encode(),
        "oci-layout": json.dumps({"imageLayoutVersion": layout}).encode(),
        **{f"blobs/sha256/{name.split(':')[1]}": data for name, data in blobs.items()},
    }
    archive = root / "candidate.oci.tar"
    with tarfile.open(archive, "w") as tar:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    sbom = root / "sbom.cdx.json"
    sbom.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "components": [{"name": "demo"}],
        "metadata": {"component": {"type": "container", "properties": [
            {"name": "aquasecurity:trivy:ImageID", "value": sha256(b"other") if wrong_sbom else config["digest"]},
            {"name": "aquasecurity:trivy:DiffID", "value": diff_id},
        ]}},
    }), encoding="utf-8")
    (root / "SHA256SUMS").write_text(
        "\n".join(f"{oci.digest(path)}  {path.name}" for path in (archive, sbom)) + "\n", encoding="utf-8",
    )


class NativeArchiveTest(unittest.TestCase):
    def read(self, expected_component="backend", **changes):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            native_image(root, **changes)
            return oci.read_image(root, root / "layout", expected_component, "amd64", VERSION, REVISION)

    def test_accepts_matching_inventory_and_uncompressed_layers(self):
        descriptor, paths, _ = self.read()
        self.assertEqual(descriptor["platform"], {"os": "linux", "architecture": "amd64"})
        self.assertEqual(len(paths), 3)

    def test_rejects_inconsistent_metadata_even_with_matching_archive_checksums(self):
        for changes, error in (
            ({"layout": "2.0.0"}, "layout version"),
            ({"platform": "arm64"}, "descriptor platform"),
            ({"wrong_diff": True}, "uncompressed layer digest"),
            ({"wrong_sbom": True}, "inventory does not match"),
            ({"version": "1.2.2"}, "wrong image version"),
            ({"revision": "b" * 40}, "wrong image revision"),
            ({"damaged": True}, "blob does not match descriptor"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, error):
                self.read(**changes)

    def test_rejects_a_valid_image_in_the_other_component_slot(self):
        self.read(expected_component="frontend", component="frontend")
        self.read(expected_component="caddy", component="caddy")
        for expected, actual in (("backend", "frontend"), ("frontend", "backend")):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, "wrong image component"):
                self.read(expected_component=expected, component=actual)


class WorkflowTest(unittest.TestCase):
    def test_every_released_image_is_built_scanned_and_attested(self):
        workflow = (ROOT / ".github/workflows/panel-rc.yml").read_text(encoding="utf-8")
        built = re.findall(r"- component: (\w+)\n\s+architecture: (\w+)\n(?:\s+(?:runner|context): .*\n)+"
                           r"\s+dockerfile: (\S+)", workflow)
        platforms = {**oci.PLATFORMS, **release.OPERATOR_PLATFORMS}
        self.assertEqual({(c, a) for c, a, _ in built}, {(c, a) for c, arches in platforms.items() for a in arches})
        for component, _, dockerfile in built:
            self.assertIn(f"subject-digest: ${{{{ steps.stage.outputs.{component}_digest }}}}", workflow)
            title = f'org.opencontainers.image.title="Sekvyr {component}"'
            self.assertIn(title, (ROOT / dockerfile).read_text(encoding="utf-8"))
            self.assertIn(f"{component}", re.search(r"image: \[(.*)\]", (
                ROOT / ".github/workflows/audit.yml").read_text(encoding="utf-8"))[1].split(", "))

    @unittest.skipUnless(os.name == "posix" and shutil.which("jq") and shutil.which("bash"), "bash and jq required")
    def test_promoting_an_older_release_again_leaves_latest_alone(self):
        workflow = (ROOT / ".github/workflows/panel-rc.yml").read_text(encoding="utf-8")
        script = textwrap.dedent(re.search(
            r"- name: Tag the promoted digests of a stable release\n.*?run: \|\n(.*?)\n      - ", workflow, re.S)[1])
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "panel").mkdir()
            (root / "tags").mkdir()
            skopeo = root / "skopeo"
            skopeo.write_text('''#!/bin/bash
last="${@: -1}"; tag="$TAGS/${last##*:}"
case "$1" in
    inspect) [ -e "$tag" ] || { echo "manifest unknown" >&2; exit 1; }; cat "$tag";;
    copy) cp backend-image.oci.tar "$tag";;
    list-tags) (cd "$TAGS"; ls) | jq -Rn '{Tags: [inputs]}';;
esac
''')
            skopeo.chmod(0o755)
            for version, latest in (("1.2.9", "1.2.9"), ("1.2.10", "1.2.10"), ("1.2.9", "1.2.10")):
                (root / "panel/backend-image.oci.tar").write_text(version)
                digest = hashlib.sha256(version.encode()).hexdigest()
                (root / "panel/release-manifest.json").write_text(json.dumps(
                    {"version": version, "images": {"backend": f"registry.example.invalid/b@sha256:{digest}"}}))
                subprocess.run(["bash", "-c", script], check=True, env={
                    **os.environ, "PATH": f"{root}:{os.environ['PATH']}", "RUNNER_TEMP": str(root),
                    "TAGS": str(root / "tags"), "GITHUB_STEP_SUMMARY": str(root / "summary")})
                self.assertEqual((root / "tags/latest").read_text(), latest)

    @unittest.skipUnless(os.name == "posix" and shutil.which("jq") and shutil.which("bash"), "bash and jq required")
    def test_agent_latest_follows_the_newest_version_also_on_a_retry(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        step = re.search(r"- name: Point latest at the newest published agent\n(.*?)run: \|\n(.*?)\n\n", workflow, re.S)
        # A retry finds the version already published and skips the push.
        self.assertNotIn("steps.published.outputs.published ==", step[1])
        with TemporaryDirectory() as directory:
            root = Path(directory)
            skopeo = root / "skopeo"
            skopeo.write_text('''#!/bin/bash
last="${@: -1}"
case "$1" in
    list-tags) echo '{"Tags": ["1.0.9", "1.0.10", "1.0.10-amd64", "latest"]}';;
    copy) printf index > "$ROOT/latest";;
    inspect) cat "$ROOT/latest";;
esac
''')
            skopeo.chmod(0o755)
            for version, moved in (("1.0.9", False), ("1.0.10", True)):
                subprocess.run(["bash", "-c", textwrap.dedent(step[2])], check=True, env={
                    **os.environ, "PATH": f"{root}:{os.environ['PATH']}", "ROOT": str(root), "AGENT_VERSION": version,
                    "REPOSITORY": "registry.example.invalid/agent", "INDEX": sha256(b"index"),
                    "GITHUB_STEP_SUMMARY": str(root / "summary")})
                self.assertEqual((root / "latest").exists(), moved)

    def test_caddy_build_is_fixed_by_go_sum(self):
        module = (ROOT / "ops/caddy/go.mod").read_text(encoding="utf-8")
        self.assertRegex(module, r"github\.com/caddyserver/caddy/v2 v2\.\d+\.\d+\n")
        self.assertNotIn("replace", module)
        # The version without a fix for CVE-2026-116587 must not come back.
        self.assertNotIn("go-jose/go-jose/v3", module)
        sums = (ROOT / "ops/caddy/go.sum").read_text(encoding="utf-8").splitlines()
        for name, version in re.findall(r"^\t(?:require )?(\S+) (v\S+)", module, re.M):
            self.assertTrue(any(line.startswith(f"{name} {version} h1:") for line in sums), name)


class ReleaseInputsTest(unittest.TestCase):
    def test_operator_manifest_binds_chart_and_both_offline_binaries(self):
        repo, version = "example/sekvyr", "0.1.0-rc.2"
        assets = release.operator_files(version)
        self.assertIn(f"sekvyr-operator-{version}.tgz", assets)
        self.assertIn("sekvyr-provision-linux-amd64", assets)
        self.assertIn("sekvyr-provision-linux-arm64", assets)
        manifest = {
            "format": release.OPERATOR_FORMAT, "repository": repo, "version": version, "revision": REVISION,
            "assets": {name: sha256(name.encode()) for name in assets},
            "images": {"operator": release.image_ref(repo, "operator", sha256(b"operator"))},
        }
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / release.MANIFEST
            path.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(release.checked_manifest(root, repo, version, REVISION, operator=True), manifest)
            with self.assertRaisesRegex(ValueError, "another release"):
                release.checked_manifest(root, repo, version, REVISION)
            del manifest["assets"]["sekvyr-provision-linux-arm64"]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid signed asset manifest"):
                release.checked_manifest(root, repo, version, REVISION, operator=True)

    def test_candidate_artifacts_from_one_attempt(self):
        names = [f"{component}-{arch}" for component, arches in oci.PLATFORMS.items() for arch in arches]
        items = [
            {"name": f"{name}-attempt-{attempt}", "id": i, "digest": sha256(str(i).encode()),
             "expired": False, "workflow_run": {"id": 12, "head_branch": BRANCH, "head_sha": REVISION}}
            for i, (name, attempt) in enumerate(((n, a) for a in (1, 2) for n in names), 1)
        ]

        def select(artifacts):
            return release.candidate_artifacts([{"artifacts": artifacts}], BRANCH, REVISION, 12, 2)

        self.assertEqual({a["id"] for a in select(items).values()}, set(range(len(names) + 1, 2 * len(names) + 1)))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            select(items[:-1])
        with self.assertRaisesRegex(ValueError, "exactly one"):
            select([*items, items[-1]])
        wrong_run = copy.deepcopy(items)
        wrong_run[-1]["workflow_run"]["id"] = 999
        with self.assertRaisesRegex(ValueError, "invalid artifact metadata"):
            select(wrong_run)

    def test_reviewed_draft_is_a_retry_source_and_rejects_replacements(self):
        repo = "example/sekvyr"
        payloads = {name: name.encode() for name in release.FILES}
        payloads[release.MANIFEST] = json.dumps({
            "format": release.FORMAT, "repository": repo, "version": VERSION, "revision": REVISION,
            "assets": {name: sha256(data) for name, data in payloads.items()},
            "images": {name: release.image_ref(repo, name, sha256(name.encode())) for name in oci.PLATFORMS},
        }).encode()
        payloads[release.BUNDLE] = b"demo bundle"
        ids = dict(enumerate(sorted(payloads), 1))
        draft = {
            "id": 11, "tag_name": f"v{VERSION}", "prerelease": True, "draft": True,
            "assets": [{"id": asset_id, "state": "uploaded", "name": name} for asset_id, name in ids.items()],
        }
        manifest_hash = sha256(payloads[release.MANIFEST]).split(":")[1]

        def download(_repo, endpoint, path):
            path.write_bytes(payloads[ids[int(endpoint.rsplit("/", 1)[1])]])

        with TemporaryDirectory() as directory, patch.object(release, "api", return_value=draft) as api, \
                patch.object(release, "download", side_effect=download), patch.object(release.subprocess, "run") as verify:
            root = Path(directory)
            for attempt in range(2):
                output = root / str(attempt)
                release.reviewed(repo, VERSION, REVISION, 11, manifest_hash, output)
                self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, payloads)
            self.assertTrue(all(call.args == (repo, "releases/11") for call in api.call_args_list))
            self.assertEqual(verify.call_count, 2)
            # Every flag narrows who could have signed the manifest.
            self.assertEqual(verify.call_args.args[0], [
                "gh", "attestation", "verify", str(output / release.MANIFEST), "--repo", repo,
                "--bundle", str(output / release.BUNDLE), "--signer-workflow", f"{repo}/{release.WORKFLOW}",
                "--signer-digest", REVISION, "--source-digest", REVISION,
                "--source-ref", f"refs/tags/v{VERSION}", "--deny-self-hosted-runners"])
            self.assertEqual(verify.call_args.kwargs, {"check": True})

            with self.assertRaisesRegex(ValueError, "reviewed copy"):
                release.reviewed(repo, VERSION, REVISION, 11, "f" * 64, root / "replaced-manifest")
            payloads["frontend-image.oci.tar"] = b"substituted"
            with self.assertRaisesRegex(ValueError, "asset digest mismatch"):
                release.reviewed(repo, VERSION, REVISION, 11, manifest_hash, root / "replaced-image")


    def test_prepare_takes_only_the_scanned_candidate_of_this_commit(self):
        repo = "example/sekvyr"
        names = [f"{component}-{arch}" for component, arches in oci.PLATFORMS.items() for arch in arches]
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            for name in release.NATIVE_FILES:
                archive.writestr(name, name)

        def prepare(root, candidate=(), ci=(), payload=packed.getvalue()):
            run = {"id": 12, "run_attempt": 2, "path": release.WORKFLOW, "event": "push",
                   "conclusion": "success", "head_branch": BRANCH, "head_sha": REVISION, **dict(candidate)}
            passed = {"id": 7, "run_attempt": 1, "event": "push", "conclusion": "success",
                      "head_branch": BRANCH, "head_sha": REVISION, **dict(ci)}
            artifacts = [{"artifacts": [
                {"name": f"{name}-attempt-2", "id": number, "digest": sha256(packed.getvalue()), "expired": False,
                 "workflow_run": {"id": 12, "head_branch": BRANCH, "head_sha": REVISION}}
                for number, name in enumerate(names, 1)]}]

            def api(_repo, endpoint, *_args):
                if endpoint.startswith("actions/workflows/"):
                    return {"workflow_runs": [passed]}
                return artifacts if "artifacts" in endpoint else run

            def assemble(_root, output, *_args):
                output.mkdir()
                for name in release.FILES:
                    (output / name).write_text(name)
                return {name: sha256(name.encode()) for name in oci.PLATFORMS}

            with patch.object(release, "api", side_effect=api), patch.object(release, "assemble", side_effect=assemble), \
                    patch.object(release, "download", side_effect=lambda _r, _e, path: path.write_bytes(payload)):
                release.prepare(repo, VERSION, REVISION, 12, 2, root / "out")
            return release.checked_manifest(root / "out", repo, VERSION, REVISION)

        with TemporaryDirectory() as directory:
            manifest = prepare(Path(directory))
            self.assertEqual(manifest["candidate"]["run_id"], 12)
            self.assertEqual(manifest["ci"], {"run_id": 7, "attempt": 1})
        refusals = [({"candidate": {key: value}}, "did not scan this release") for key, value in (
            ("id", 13), ("run_attempt", 1), ("path", ".github/workflows/ci.yml"), ("event", "workflow_dispatch"),
            ("conclusion", "failure"), ("head_branch", "main"), ("head_sha", "b" * 40))]
        refusals += [({"ci": {key: value}}, "did not pass") for key, value in (
            ("event", "pull_request"), ("conclusion", "failure"), ("head_branch", "main"), ("head_sha", "b" * 40))]
        refusals.append(({"payload": b"substituted"}, "artifact digest mismatch"))
        for change, error in refusals:
            with self.subTest(change=change), TemporaryDirectory() as directory, \
                    self.assertRaisesRegex(ValueError, error):
                prepare(Path(directory), **change)

    def test_stable_and_candidate_tags_share_one_path(self):
        self.assertEqual(release.release_tag("refs/tags/v1.2.3"), (False, "1.2.3"))
        self.assertEqual(release.release_tag("refs/tags/v1.2.3-rc.4"), (False, "1.2.3-rc.4"))
        self.assertEqual(release.release_tag("refs/tags/sekvyr-operator-v0.2.0"), (True, "0.2.0"))
        for ref in ("refs/tags/v1.2", "refs/tags/v1.2.3-beta.1", "refs/tags/v1.2.3+build",
                    "refs/heads/v1.2.3", "refs/tags/release-v1.2.3", "refs/tags/v1.2.3\n"):
            with self.assertRaisesRegex(ValueError, "exact release tag"):
                release.release_tag(ref)

    def test_only_a_candidate_draft_is_a_prerelease(self):
        for version, flag, accepted in (("1.2.3", False, True), ("1.2.3", True, False),
                                        ("1.2.3-rc.4", True, True), ("1.2.3-rc.4", False, False)):
            draft = {"id": 11, "tag_name": f"v{version}", "prerelease": flag, "draft": True, "assets": []}
            with TemporaryDirectory() as directory, patch.object(release, "api", return_value=draft):
                with self.assertRaisesRegex(ValueError, "missing or unexpected release assets" if accepted
                                            else "expected a draft or immutable release"):
                    release.reviewed("example/sekvyr", version, REVISION, 11, "f" * 64, Path(directory) / "out")

if __name__ == "__main__":
    unittest.main()
