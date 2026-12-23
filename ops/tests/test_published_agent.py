"""A published agent version is never replaced, and an interrupted release can be finished."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "published_agent.sh"
REPOSITORY = "ghcr.io/example/sekvyr-agent"
REVISION = "a" * 40


def program(path, body):
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(0o755)


@unittest.skipUnless(os.name == "posix" and shutil.which("jq") and shutil.which("bash"), "bash and jq required")
class PublishedAgentTest(unittest.TestCase):
    def run_script(self, *, error="", revision=REVISION, binary=b"signed agent"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "agent").mkdir()
            signed = hashlib.sha256(b"signed agent").hexdigest()
            (root / "agent/manifest.json").write_text(json.dumps(
                {"version": "1.0.8", "files": {arch: {"sha256": signed} for arch in ("amd64", "arm64")}}))
            (root / "binary").write_bytes(binary)
            index = json.dumps({"manifests": [
                {"digest": "sha256:" + digit * 64, "platform": {"os": "linux", "architecture": arch}}
                for digit, arch in (("1", "amd64"), ("2", "arm64"))]})
            (root / "index").write_text(index)
            (root / "config").write_text(json.dumps({"config": {"Labels": {
                "org.opencontainers.image.version": "1.0.8", "org.opencontainers.image.revision": revision}}}))
            program(root / "skopeo", f'''
if [ "$2" = --raw ]; then
    [ -z "{error}" ] || {{ echo "{error}" >&2; exit 1; }}
    cat index
else
    cat config
fi
''')
            program(root / "docker", 'case "$1" in create) echo id;; cp) cp binary "$3";; rm) ;; *) exit 99;; esac\n')
            result = subprocess.run(
                ["bash", str(SCRIPT), REPOSITORY, "1.0.8", REVISION], cwd=root, text=True, capture_output=True,
                timeout=20, env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})
            return result, "sha256:" + hashlib.sha256(index.encode()).hexdigest()

    def test_new_version_is_free_to_publish(self):
        result, _ = self.run_script(error="reading manifest 1.0.8: manifest unknown")
        self.assertEqual((result.returncode, result.stdout), (0, "published=false\n"), result.stderr)

    def test_registry_failure_is_not_a_free_version(self):
        for error in ("i/o timeout", "denied: permission_denied", "unauthorized"):
            with self.subTest(error=error):
                result, _ = self.run_script(error=error)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_same_commit_may_repeat_the_attestations(self):
        result, index = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "published=true", f"repository={REPOSITORY}", f"index={index}",
            "amd64=sha256:" + "1" * 64, "arm64=sha256:" + "2" * 64])

    def test_another_commit_or_binary_is_refused(self):
        for change in ({"revision": "b" * 40}, {"binary": b"another agent"}):
            with self.subTest(change=change):
                result, _ = self.run_script(**change)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
