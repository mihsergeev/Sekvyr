"""Quickstart must preserve existing files and take a backup before an upgrade."""

import functools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


OPS = Path(__file__).resolve().parents[1]
INSTALLERS = ("quickstart.sh", "quickstart-ru.sh")


def program(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell required")
class QuickstartSafetyTest(unittest.TestCase):
    def run_quickstart(self, installer, *, database="initialized", query_status=0, backup_status=0):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            panel = root / "panel"
            panel.mkdir()
            (panel / ".git").mkdir()
            env_file = panel / ".env"
            original = "SEKVYR_DOMAIN=panel.example\n"
            env_file.write_text(original)
            (panel / "ops").mkdir()

            program(root / "id", "echo 0\n")
            program(root / "ss", "exit 0\n")
            program(root / "curl", "exit 0\n")
            program(root / "git", 'echo git >> "$TRACE"; exit 42\n')
            program(root / "docker", '''
case "$*" in
    'network inspect caddy --format '* ) echo true;;
    'ps --format '* ) echo caddy-docker-proxy;;
    *pg_isready* ) exit 0;;
    *psql* ) printf '%s\\n' "$DATABASE"; exit "$QUERY_STATUS";;
esac
''')
            if backup_status is not None:
                program(panel / "ops/backup.sh", 'echo backup >> "$TRACE"; exit "$BACKUP_STATUS"\n')
            trace = root / "trace"
            trace.touch()
            result = subprocess.run(
                ["sh", str(OPS / installer), "--dir", str(panel), "--domain", "panel.example", "--no-cron"],
                text=True, capture_output=True, timeout=10, env={
                    **os.environ, "PATH": f"{root}:{os.environ['PATH']}", "TRACE": str(trace),
                    "DATABASE": database, "QUERY_STATUS": str(query_status), "BACKUP_STATUS": str(backup_status),
                },
            )
            self.assertEqual(env_file.read_text(), original)
            self.assertNotEqual(result.returncode, 0)
            return trace.read_text().splitlines()

    def test_database_probe_failure_blocks_both_installers(self):
        for installer in INSTALLERS:
            for database, status in (("", 1), ("empty", 1), ("unexpected", 0)):
                with self.subTest(installer=installer, database=database, status=status):
                    self.assertEqual(self.run_quickstart(installer, database=database, query_status=status), [])

    def test_initialized_database_requires_backup_before_git(self):
        for installer in INSTALLERS:
            with self.subTest(installer=installer):
                self.assertEqual(self.run_quickstart(installer, backup_status=None), [])
                self.assertEqual(self.run_quickstart(installer, backup_status=1), ["backup"])
                self.assertEqual(self.run_quickstart(installer), ["backup", "git"])
                self.assertEqual(self.run_quickstart(installer, database="empty"), ["git"])

    def test_clone_preserves_unrelated_files(self):
        for installer in INSTALLERS:
            for scenario in ("failed", "conflict", "success"):
                with self.subTest(installer=installer, scenario=scenario), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    panel = root / "panel"
                    sibling = root / "panel.tmp"
                    sibling.mkdir()
                    (sibling / "keep").write_text("sibling")
                    if scenario == "success":
                        panel.mkdir()
                    program(root / "id", "echo 0\n")
                    program(root / "ss", "exit 0\n")
                    program(root / "curl", "exit 0\n")
                    program(root / "openssl", "echo synthetic-fixture-value\n")
                    program(root / "docker", '''
case "$*" in
    'network inspect caddy --format '* ) echo true;;
    'ps --format '* ) echo caddy-docker-proxy;;
    *'config --format json') echo '{"services":{}}';;
esac
''')
                    program(root / "git", '''
case "$1" in
    tag) echo v1.0.0; exit 0;;
    show) case "$2" in *check_compose_networks.py) cat "$NETWORK_CHECK";; *) echo '    image: fixture:1';; esac; exit 0;;
    checkout|pull|describe|symbolic-ref) exit 0;;
    clone) ;;
    *) exit 42;;
esac
mkdir -p "$4/.git"
case "$SCENARIO" in
    failed) exit 42;;
    conflict) mkdir "$PANEL"; printf concurrent > "$PANEL/keep";;
    success) cp "$ENV_EXAMPLE" "$4/.env.example";;
esac
''')
                    result = subprocess.run(
                        ["sh", str(OPS / installer), "--dir", str(panel), "--domain", "panel.example", "--no-cron"],
                        capture_output=True, timeout=10, env={
                            **os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                            "PANEL": str(panel), "SCENARIO": scenario, "ENV_EXAMPLE": str(OPS.parent / ".env.example"),
                            "NETWORK_CHECK": str(OPS / "check_compose_networks.py"),
                        },
                    )
                    self.assertEqual(result.returncode == 0, scenario == "success")
                    self.assertEqual((sibling / "keep").read_text(), "sibling")
                    self.assertEqual(list(root.glob(".sekvyr-clone.*")), [])
                    if scenario == "conflict":
                        self.assertEqual((panel / "keep").read_text(), "concurrent")
                    elif scenario == "failed":
                        self.assertFalse(panel.exists())
                    else:
                        self.assertTrue((panel / ".git").is_dir())
                        self.assertIn("SEKVYR_DOMAIN=panel.example\n", (panel / ".env").read_text())


DOCKER = '''#!{python}
"""A stand-in for docker: images in a registry, images on disk, running containers."""
import json, os, re, sys
from pathlib import Path

state = Path(os.environ["DOCKER_STATE"])
data = json.loads(state.read_text())
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["DOCKER_LOG"], "a") as log:
    log.write(line + "\\n")


def done(code=0, out="", err=""):
    state.write_text(json.dumps(data))
    if out:
        print(out)
    if err:
        print(err, file=sys.stderr)
    sys.exit(code)


if args[0] == "ps":
    if "--filter" in args:
        wanted = args[args.index("--filter") + 1]
        done(out="\\n".join(c["dir"] for c in data["containers"] if wanted.endswith("project=" + c["project"])))
    fields = {{"{{{{.Image}}}}": "image", "{{{{.Ports}}}}": "ports", "{{{{.Networks}}}}": "networks"}}
    done(out="\\n".join(" ".join(c[fields[f]] for f in args[args.index("--format") + 1].split()) for c in data["containers"]))
if args[:2] == ["network", "inspect"]:
    done(0 if args[2] in data["networks"] else 1, "true")
if args[:2] == ["network", "create"]:
    data["networks"].append(args[-1])
    done()
if args[:2] == ["image", "inspect"]:
    ref = args[-1]
    done(0 if ref in data["local"] else 1, ref.rsplit(":", 1)[0] + "@sha256:" + "d" * 64)
if args[0] == "pull":
    ref = args[-1]
    if data["offline"]:
        done(1, err="dial tcp: i/o timeout")
    if ref not in data["registry"]:
        done(1, err="Error response from daemon: manifest unknown")
    data["local"].append(ref)
    done()
if args[0] == "compose":
    files = [args[i + 1] for i, a in enumerate(args) if a == "-f"]
    if "up" in args:
        if os.getcwd() == os.environ["SEKVYR_CADDY_DIR"]:
            text = Path("compose.yml").read_text()
            data["containers"].append({{
                "image": re.search("image: (.*)", text)[1], "ports": "0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp",
                "networks": re.search("networks: .(.*).$", text, re.M)[1].replace(" ", ""),
                "project": "caddy", "dir": os.getcwd()}})
        elif "db" not in args:
            data["started"] = re.search("^SEKVYR_IMAGE_TAG=(.*)$", Path(".env").read_text(), re.M)[1]
        done(data.get("up_status", 0))
    if line.endswith("config --format json"):
        done(out=json.dumps({{"services": {{}}}}))
    if line.endswith("config backend frontend"):
        images = {{n: f"ghcr.io/mihsergeev/sekvyr-{{n}}:" + os.environ["SEKVYR_IMAGE_TAG"] for n in ("backend", "frontend")}}
        for f in files:
            for name, ref in re.findall("^  (backend|frontend): {{image: (.*)}}$", Path(f).read_text(), re.M):
                images[name] = ref
        done(out="services:\\n" + "\\n".join(f"  {{n}}:\\n    image: {{ref}}" for n, ref in images.items()))
    if "--status created" in line:
        done(out="0123abcd" if data.get("created", 0) >= sum(" up -d" in l for l in open(os.environ["DOCKER_LOG"])) else "")
    if "psql" in line:
        done(out=data["database"])
    if "'version'" in line:
        done(out=data.get("answers") or data.get("started", ""))
    done()
done(99)
'''

PINNED = "lucaslorentz/caddy-docker-proxy:2.13-alpine@sha256:3e6cf4a6382da0cd14108a69929d7f8cc59e9a59cae4c9795071fa392ffa8036"
PROXY = {"image": "lucaslorentz/caddy-docker-proxy:2.13-alpine", "ports": "0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp",
         "networks": "caddy", "project": "edge", "dir": "/opt/edge"}


def both_installers(test):
    """A fresh fixture for every installer: the two scripts must behave the same."""
    @functools.wraps(test)
    def run(self):
        for installer in INSTALLERS:
            with self.subTest(installer=installer):
                self.doCleanups()
                self.setUp()
                test(self, installer)
    return run


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "POSIX shell and Git required")
class QuickstartReleaseTest(unittest.TestCase):
    """The whole script against a real repository with releases v1.1.0 and v1.2.0."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.panel = self.root / "panel"
        self.caddy = self.root / "srv" / "caddy"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.argv = self.root / "argv"
        self.log = self.root / "docker.log"
        self.log.touch()
        self.state = self.root / "state.json"
        self.data = {"registry": [], "local": [], "networks": [], "containers": [], "offline": False,
                     "database": "initialized"}
        self.ports = ""
        program(self.bin / "id", "echo 0\n")
        program(self.bin / "uname", "echo x86_64\n")
        program(self.bin / "ip", "exit 0\n")
        program(self.bin / "ss", 'cat "$PORTS_FILE"\n')
        program(self.bin / "sleep", "exit 0\n")
        program(self.bin / "curl", 'echo "$*" >> "$DOCKER_LOG"; [ -z "$CURL_ERROR" ] || { echo "$CURL_ERROR" >&2; exit 60; }\n')
        docker = self.bin / "docker"
        docker.write_text(DOCKER.format(python=sys.executable))
        docker.chmod(0o755)
        # Every external program that could receive a secret reports its arguments.
        for name in ("sed", "awk", "tr", "cut", "grep", "cat", "mv", "cp"):
            program(self.bin / name, f'printf "%s\\n" "{name} $*" >> "$ARGV_LOG"\nexec {shutil.which(name)} "$@"\n')
        self.git_env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                        "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        self.origin = self.root / "origin"
        self.origin.mkdir()
        self.git(self.origin, "init", "-q", "-b", "main")
        (self.origin / "ops").mkdir()
        shutil.copyfile(OPS / "check_compose_networks.py", self.origin / "ops/check_compose_networks.py")
        shutil.copyfile(OPS / "check_compose_networks.py", self.origin / "ops/panel-watchdog.sh")
        program(self.origin / "ops/backup.sh", 'echo backup >> "$DOCKER_LOG"; exit "${BACKUP_STATUS:-0}"\n')
        shutil.copyfile(OPS.parent / ".gitignore", self.origin / ".gitignore")
        shutil.copyfile(OPS.parent / ".env.example", self.origin / ".env.example")
        for name in ("compose.yml", "compose.ghcr.yml", "compose.caddy.yml"):
            shutil.copyfile(OPS.parent / name, self.origin / name)
        # The oldest release has no published images at all.
        (self.origin / "compose.ghcr.yml").unlink()
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-q", "-m", "1.0.0")
        self.git(self.origin, "tag", "v1.0.0")
        shutil.copyfile(OPS.parent / "compose.ghcr.yml", self.origin / "compose.ghcr.yml")
        for version in ("1.1.0", "1.2.0"):
            (self.origin / "VERSION").write_text(version)
            self.git(self.origin, "add", "-A")
            self.git(self.origin, "commit", "-q", "-m", version)
            self.git(self.origin, "tag", f"v{version}")

    def git(self, where, *args):
        return subprocess.check_output(["git", "-C", str(where), *args], text=True, env=self.git_env).strip()

    def publish(self, version, *extra):
        self.data["registry"] += ["postgres:18-alpine", *extra,
                                  *(f"ghcr.io/mihsergeev/sekvyr-{name}:{version}" for name in ("backend", "frontend"))]

    def installed(self, version, *, overlay=None):
        subprocess.check_call(["git", "clone", "-q", str(self.origin), str(self.panel)], env=self.git_env)
        self.git(self.panel, "remote", "set-url", "origin", "https://github.com/mihsergeev/Sekvyr.git")
        self.git(self.panel, "checkout", "-q", f"v{version}")
        files = "compose.yml:compose.ghcr.yml:compose.caddy.yml"
        if overlay:
            (self.panel / "site.yml").write_text(overlay)
            files += ":site.yml"
        (self.panel / ".env").write_text(
            f"SEKVYR_DOMAIN=panel.example.invalid\nSEKVYR_ALLOW_IPS=192.0.2.1\nCOMPOSE_FILE={files}\nSEKVYR_IMAGE_TAG={version}\n")
        self.data["containers"] = [dict(PROXY)]
        self.data["networks"] = ["caddy"]
        self.data["started"] = version

    def run_script(self, installer, **env):
        self.state.write_text(json.dumps(self.data))
        (self.root / "ports").write_text("".join(
            f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*\n" for port in self.ports.split()))
        result = subprocess.run(
            ["sh", str(OPS / installer), "--dir", str(self.panel), "--domain", "panel.example.invalid", "--no-cron"],
            text=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL, env={
                **self.git_env, "PATH": f"{self.bin}:{os.environ['PATH']}", "DOCKER_STATE": str(self.state),
                "DOCKER_LOG": str(self.log), "ARGV_LOG": str(self.argv), "PORTS_FILE": str(self.root / "ports"),
                "SEKVYR_CADDY_DIR": str(self.caddy), "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": f"url.{self.origin}.insteadOf",
                "GIT_CONFIG_VALUE_0": "https://github.com/mihsergeev/Sekvyr.git", **env,
            })
        self.data = json.loads(self.state.read_text())
        return result

    def env_value(self, name):
        return re.search(f"^{name}=(.*)$", (self.panel / ".env").read_text(), re.M)[1]

    @both_installers
    def test_new_panel_gets_the_released_caddy_and_its_own_network(self, installer):
        self.publish("1.2.0", "ghcr.io/mihsergeev/sekvyr-caddy:1.2.0")
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        compose = (self.caddy / "compose.yml").read_text()
        self.assertIn(f"image: ghcr.io/mihsergeev/sekvyr-caddy:1.2.0@sha256:{'d' * 64}\n", compose)
        self.assertIn("CADDY_INGRESS_NETWORKS: caddy,sekvyr-edge\n", compose)
        self.assertIn("network create --internal sekvyr-edge", self.log.read_text())
        self.assertEqual(self.env_value("SEKVYR_CADDY_NETWORK"), "sekvyr-edge")
        self.assertEqual(self.env_value("SEKVYR_IMAGE_TAG"), "1.2.0")

    @both_installers
    def test_caddy_without_a_released_image_is_the_pinned_upstream(self, installer):
        self.publish("1.2.0")
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"image: {PINNED}\n", (self.caddy / "compose.yml").read_text())
        self.assertIn("sekvyr-caddy", result.stdout)

    @both_installers
    def test_running_caddy_is_left_alone(self, installer):
        self.publish("1.2.0", "ghcr.io/mihsergeev/sekvyr-caddy:1.2.0")
        self.ports = "80 443"
        self.data.update(containers=[dict(PROXY)], networks=["caddy"])
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.caddy.exists())
        self.assertEqual(self.env_value("SEKVYR_CADDY_NETWORK"), "caddy")
        self.assertNotIn("sekvyr-caddy", self.log.read_text())

    @both_installers
    def test_port_of_another_container_stops_the_installation(self, installer):
        self.publish("1.2.0")
        self.ports = "443"
        # A name that merely mentions the proxy elsewhere must not pass either.
        self.data["containers"] = [
            {"image": "fixture/vpn", "ports": "0.0.0.0:443->443/tcp", "networks": "caddy-docker-proxy",
             "project": "vpn", "dir": "/opt/vpn"},
            {**PROXY, "ports": "0.0.0.0:8080->80/tcp"}]
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("443", result.stderr)
        self.assertFalse(self.panel.exists())
        self.assertFalse(self.caddy.exists())

    @both_installers
    def test_foreign_caddy_directory_is_never_overwritten(self, installer):
        for name in ("compose.yml", "compose.yaml", "docker-compose.yml"):
            self.publish("1.2.0")
            self.caddy.mkdir(parents=True, exist_ok=True)
            theirs = self.caddy / name
            theirs.write_text("services:\n  caddy:\n    image: caddy:2 # was caddy-docker-proxy\n")
            result = self.run_script(installer)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(str(theirs), result.stderr)
            self.assertIn("image: caddy:2 #", theirs.read_text())
            self.assertEqual([p.name for p in self.caddy.iterdir()], [name])
            self.assertNotIn("compose up", self.log.read_text())
            self.assertFalse(self.panel.exists())
            theirs.unlink()

    @both_installers
    def test_foreign_project_with_the_same_name_is_not_replaced(self, installer):
        self.publish("1.2.0")
        self.data["containers"] = [{"image": "caddy:2", "ports": "", "networks": "web",
                                    "project": "caddy", "dir": "/opt/caddy"}]
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("/opt/caddy", result.stderr)
        self.assertFalse(self.caddy.exists())

    @both_installers
    def test_own_stopped_caddy_starts_from_its_file(self, installer):
        self.publish("1.2.0", "ghcr.io/mihsergeev/sekvyr-caddy:1.2.0")
        self.caddy.mkdir(parents=True)
        text = "services:\n  caddy:\n    image: lucaslorentz/caddy-docker-proxy:2.13-alpine\n    networks: [caddy]\n"
        (self.caddy / "compose.yml").write_text(text)
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.caddy / "compose.yml").read_text(), text)
        self.assertEqual(self.env_value("SEKVYR_CADDY_NETWORK"), "caddy")

    @both_installers
    def test_new_panel_takes_the_last_release_with_images(self, installer):
        self.publish("1.1.0")
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.env_value("SEKVYR_IMAGE_TAG"), "1.1.0")
        self.assertEqual((self.panel / "VERSION").read_text(), "1.1.0")

    @both_installers
    def test_release_without_images_of_its_own_is_not_a_choice(self, installer):
        self.data["registry"] = ["postgres:18-alpine"]
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.panel / ".env").exists())

    @both_installers
    def test_unreachable_registry_is_not_taken_for_a_missing_release(self, installer):
        self.publish("1.1.0")
        self.data["offline"] = True
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("i/o timeout", result.stderr)
        self.assertFalse((self.panel / ".env").exists())
        self.assertFalse(self.caddy.exists())

    @both_installers
    def test_rerun_keeps_its_release_until_the_new_images_exist(self, installer):
        self.installed("1.1.0")
        self.publish("1.1.0")
        before = (self.panel / ".env").read_text()
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.panel / ".env").read_text(), before)
        self.assertEqual((self.panel / "VERSION").read_text(), "1.1.0")
        self.data["offline"] = True
        self.data["local"] = []
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.panel / ".env").read_text(), before)
        self.assertEqual((self.panel / "VERSION").read_text(), "1.1.0")

    @both_installers
    def test_rerun_updates_once_the_images_are_published(self, installer):
        self.installed("1.1.0")
        self.publish("1.2.0")
        result = self.run_script(installer, BACKUP_STATUS="74")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.env_value("SEKVYR_IMAGE_TAG"), "1.2.0")
        self.assertEqual((self.panel / "VERSION").read_text(), "1.2.0")
        log = self.log.read_text()
        self.assertLess(log.index("backup"), log.index("pull -q"))

    @both_installers
    def test_overlay_that_pins_the_images_stops_the_rerun(self, installer):
        pin = f"ghcr.io/mihsergeev/sekvyr-backend@sha256:{'a' * 64}"
        self.installed("1.1.0", overlay=f"services:\n  backend: {{image: {pin}}}\n")
        self.publish("1.2.0")
        before = (self.panel / ".env").read_text()
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(pin, result.stderr)
        self.assertEqual((self.panel / ".env").read_text(), before)
        self.assertEqual((self.panel / "VERSION").read_text(), "1.1.0")

    @both_installers
    def test_panel_answering_with_another_version_is_not_a_success(self, installer):
        self.installed("1.1.0")
        self.publish("1.2.0")
        self.data["answers"] = "1.1.0"
        result = self.run_script(installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("1.1.0", result.stderr)

    @both_installers
    def test_panel_without_a_certificate_is_not_called_ready(self, installer):
        self.installed("1.1.0")
        self.publish("1.1.0")
        ready = {"quickstart.sh": "The panel is ready", "quickstart-ru.sh": "Панель готова"}[installer]
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(ready, result.stdout)
        result = self.run_script(installer, CURL_ERROR="curl: (35) tlsv1 alert internal error")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(ready, result.stdout)
        self.assertIn("tlsv1 alert internal error", result.stdout)
        self.assertIn("443", result.stdout)

    @both_installers
    def test_address_is_the_last_line_without_a_comment(self, installer):
        self.installed("1.1.0")
        self.publish("1.1.0")
        env_file = self.panel / ".env"
        env_file.write_text("SEKVYR_DOMAIN=old.example.invalid\n" + env_file.read_text().replace(
            "=panel.example.invalid", '="panel.example.invalid"  # ours'))
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("old.example.invalid", result.stdout + self.log.read_text())
        self.assertIn("https://panel.example.invalid/api/v1/machine/install.sh", self.log.read_text())

    @both_installers
    def test_backups_do_not_wait_for_the_certificate(self, installer):
        script = (OPS / installer).read_text()
        self.assertLess(script.index("$CRON_NAME-watchdog"), script.index('CHECK="https://$DOMAIN'))

    @both_installers
    def test_env_with_windows_line_ends_keeps_the_own_overlay(self, installer):
        self.installed("1.1.0", overlay="services: {}\n")
        self.publish("1.1.0")
        env_file = self.panel / ".env"
        env_file.write_bytes(env_file.read_bytes().replace(b"\n", b"\r\n"))
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.env_value("COMPOSE_FILE").endswith(":site.yml"))
        self.assertNotIn(b"\r", env_file.read_bytes())

    @both_installers
    def test_container_left_created_by_an_interrupted_run_is_started(self, installer):
        self.installed("1.1.0")
        self.publish("1.1.0")
        self.run_script(installer)
        once = self.log.read_text().count(" up -d")
        self.log.write_text("")
        self.data["created"] = once
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.log.read_text().count(" up -d"), once + 1)

    @both_installers
    def test_directory_that_cron_could_not_run_is_refused(self, installer):
        for name in ("my panel", "100%", "a;b", "a$b", "it's"):
            with self.subTest(name=name):
                self.panel = self.root / name
                result = self.run_script(installer)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--dir", result.stderr)
                self.assertFalse(self.panel.exists())
        self.assertEqual(self.log.read_text(), "")

    @both_installers
    def test_secrets_stay_out_of_every_command_line(self, installer):
        self.publish("1.2.0")
        result = self.run_script(installer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        seen = self.argv.read_text()
        for name in ("SEKVYR_ADMIN_PASSWORD", "SEKVYR_JWT_SECRET", "SEKVYR_DB_PASSWORD"):
            value = self.env_value(name)
            self.assertGreaterEqual(len(value), 24)
            self.assertNotIn(value, seen)
        self.assertEqual((self.panel / ".env").stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(self.panel.glob(".env.n*")))
