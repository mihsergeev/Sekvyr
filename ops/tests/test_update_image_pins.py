"""The updater must stop before pulling images when the requested tag is overridden."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


UPDATE = Path(__file__).resolve().parents[1] / "update.sh"


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell required")
class UpdateImagePinsTest(unittest.TestCase):
    def run_update(self, backend, frontend, *, config_status=0, pull_status=42, backup_status=0, created=""):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ops").mkdir()
            shutil.copyfile(UPDATE.with_name("check_compose_networks.py"), root / "ops/check_compose_networks.py")
            (root / ".env").write_text("COMPOSE_FILE=compose.yml:compose.ghcr.yml\nSEKVYR_IMAGE_TAG=1.1.0\n")
            (root / "compose.yml").touch()
            backup = root / "ops/backup.sh"
            backup.write_text(f"#!/bin/sh\nexit {backup_status}\n")
            backup.chmod(0o755)
            git = root / "git"
            git.write_text('''#!/bin/sh
case "$1" in
    rev-parse) case "$*" in *HEAD*) echo before;; *) echo target;; esac;;
    diff|fetch|checkout) exit 0;;
    describe|merge-base|show-ref) exit 1;;
    *) exit 99;;
esac
''')
            docker = root / "docker"
            docker.write_text('''#!/bin/sh
case "$*" in
    'compose ps') exit 0;;
    'compose config --format json') printf '%s\n' '{"services":{}}';;
    'compose config backend frontend') cat compose-rendered.yml; exit "$CONFIG_STATUS";;
    'compose pull backend frontend') touch pull-was-called; exit "$PULL_STATUS";;
    'compose up -d --pull missing') echo up >> ups; test "$SEKVYR_IMAGE_TAG" = 1.2.0;;
    'compose ps -q backend') echo running;;
    'compose ps -a --status created -q') [ -z "$CREATED" ] || [ "$(wc -l < ups)" -gt 1 ] || echo 0123abcd;;
    'compose exec -T backend python -c '*) exit 0;;
    *) exit 99;;
esac
''')
            for program in (git, docker):
                program.chmod(0o755)
            (root / "compose-rendered.yml").write_text(
                f"services:\n  backend:\n    image: {backend}\n"
                f"  db:\n    image: db@sha256:{'a' * 64}\n"
                f"  frontend:\n    image: {frontend}\n"
            )
            result = subprocess.run(
                ["sh", str(UPDATE), "v1.2.0"], cwd=root, text=True,
                capture_output=True, timeout=10, env={
                    **os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                    "SEKVYR_APP": str(root), "SEKVYR_LANG": "en", "CONFIG_STATUS": str(config_status),
                    "PULL_STATUS": str(pull_status), "SEKVYR_IMAGE_TAG": "1.1.0", "CREATED": created,
                },
            )
            self.ups = (root / "ups").read_text().count("up") if (root / "ups").exists() else 0
            return result, (root / "pull-was-called").exists()

    def test_fixed_digest_and_old_tag_both_stop_the_upgrade(self):
        for frontend, message in (
            (f"frontend@sha256:{'b' * 64}", "pinned by digest"),
            ("frontend:1.1.0", "do not use the requested tag"),
        ):
            with self.subTest(frontend=frontend):
                result, pulled = self.run_update("backend:1.2.0", frontend)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(pulled)

    def test_both_matching_tags_proceed_even_with_a_digest_pinned_database(self):
        result, pulled = self.run_update("backend:1.2.0", "frontend:1.2.0")
        self.assertTrue(pulled)
        self.assertIn("could not be pulled", result.stderr)

    def test_failed_render_is_not_treated_as_a_valid_config(self):
        result, pulled = self.run_update("backend:1.2.0", "frontend:1.2.0", config_status=7)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("both panel images must be present", result.stderr)
        self.assertFalse(pulled)

    def test_launch_uses_verified_tag_even_with_stale_exported_tag(self):
        result, pulled = self.run_update("backend:1.2.0", "frontend:1.2.0", pull_status=0)
        self.assertTrue(pulled)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_container_left_created_by_an_interrupted_run_is_started(self):
        for created, ups in (("", 1), ("1", 2)):
            with self.subTest(created=created):
                result, _ = self.run_update("backend:1.2.0", "frontend:1.2.0", pull_status=0, created=created)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.ups, ups)

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_unreadable_repository_is_named_as_it_is(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ops").mkdir()
            shutil.copyfile(UPDATE.with_name("check_compose_networks.py"), root / "ops/check_compose_networks.py")
            (root / "compose.yml").touch()
            (root / "docker").write_text("#!/bin/sh\necho '{\"services\":{}}'\n")
            (root / "git").write_text("#!/bin/sh\necho 'fatal: detected dubious ownership' >&2\nexit 128\n")
            for name in ("docker", "git"):
                (root / name).chmod(0o755)
            result = subprocess.run(["sh", str(UPDATE)], cwd=root, text=True, capture_output=True, timeout=10,
                                    env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                                         "SEKVYR_APP": str(root), "SEKVYR_LANG": "en"})
            self.assertEqual(result.returncode, 1)
            self.assertIn("detected dubious ownership", result.stderr)
            self.assertNotIn("git stash", result.stderr)

    def test_missing_offsite_copy_warns_and_a_missing_backup_stops(self):
        result, _ = self.run_update("backend:1.2.0", "frontend:1.2.0", pull_status=0, backup_status=74)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("did not reach the other machine", result.stderr)
        result, _ = self.run_update("backend:1.2.0", "frontend:1.2.0", pull_status=0, backup_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the update is cancelled", result.stderr)

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_failed_start_names_the_way_back_on_every_attempt(self):
        # An earlier run may also have been cut off after the checkout or after .env.
        for cut in ("", "checkout", "env"):
            with self.subTest(cut=cut):
                self.failed_start(cut)

    def failed_start(self, cut):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True, stderr=subprocess.DEVNULL).strip()

            git("init", "-b", "installed")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Fixture")
            (root / "ops").mkdir()
            shutil.copyfile(UPDATE.with_name("check_compose_networks.py"), root / "ops/check_compose_networks.py")
            (root / "compose.yml").write_text("services: {}\n")
            backup = root / "ops/backup.sh"
            backup.write_text('''#!/bin/sh
n=$(($(cat backups 2>/dev/null || echo 0) + 1)); echo $n > backups
echo "/backups/fixture-$n.sealed" > "$SEKVYR_BACKUP_RESULT"
''')
            backup.chmod(0o755)
            git("add", "compose.yml", "ops")
            git("commit", "-m", "installed version")
            before = git("rev-parse", "--short", "HEAD")
            git("tag", "v1.1.0")
            git("commit", "--allow-empty", "-m", "release")
            git("tag", "v1.2.0")
            git("tag", "sekvyr-agent-v9.0.0")
            git("checkout", "--detach", "v1.1.0")
            (root / ".env").write_text("COMPOSE_FILE=compose.yml:compose.ghcr.yml\nSEKVYR_IMAGE_TAG=1.1.0\n")
            docker = root / "docker"
            docker.write_text('''#!/bin/sh
case "$CUT $*" in
    'checkout compose config backend frontend')
        [ "$(git rev-parse HEAD)" != "$(git rev-parse v1.2.0)" ] || kill -9 "$(cat pid)";;
    'env compose config --format json') ! grep -q TAG=1.2.0 .env || kill -9 "$(cat pid)";;
esac
case "$*" in
    'compose ps') exit 0;;
    'compose config --format json') printf '%s\n' '{"services":{}}';;
    'compose config backend frontend') printf 'services:\n  backend:\n    image: b:%s\n  frontend:\n    image: f:%s\n' "$SEKVYR_IMAGE_TAG" "$SEKVYR_IMAGE_TAG";;
    'compose pull backend frontend') exit 0;;
    'compose ps -q backend') [ -z "$ANSWERS" ] || echo "$ANSWERS";;
    'compose exec -T backend python -c '*) [ -n "$ANSWERS" ] || exit "$UP_STATUS";;
    'compose up -d --pull missing') echo 'port is already allocated' >&2; exit "$UP_STATUS";;
    'compose ps -a --status created -q') ;;
    *) exit 99;;
esac
''')
            docker.chmod(0o755)
            # The fixture repository is its own origin.
            git("remote", "add", "origin", str(root))

            def update(up_status, cut="", answers=""):
                return subprocess.run(
                    ["sh", "-c", 'echo $$ > pid; exec sh "$0" v1.2.0', str(UPDATE)], cwd=root, text=True, capture_output=True, timeout=20,
                    env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "SEKVYR_APP": str(root),
                         "SEKVYR_LANG": "en", "UP_STATUS": str(up_status), "CUT": cut, "ANSWERS": answers})

            if cut:
                self.assertEqual(update(1, cut, "1").returncode, -9)
                self.assertEqual(git("rev-parse", "HEAD"), git("rev-parse", "v1.2.0"))
            for attempt in (1, 2):
                with self.subTest(attempt=attempt):
                    # The previous version still answers after a run that was cut off.
                    result = update(1, answers="1" if cut else "")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("the new version did not start", result.stderr)
                    self.assertIn(f"git checkout --detach {before}, SEKVYR_IMAGE_TAG=1.1.0 in .env, "
                                  "docker compose up -d, docker compose stop backend, then", result.stderr)
                    if cut:
                        # No migration has run while the old container answers: the newest backup.
                        self.assertIn(f"ops/restore.sh /backups/fixture-{attempt + 1}.sealed", result.stderr)
                        self.assertNotIn("before the first attempt", result.stderr)
                    else:
                        # The backup from before the migrations, and where the later data is.
                        self.assertIn("ops/restore.sh /backups/fixture-1.sealed", result.stderr)
                        self.assertEqual("is only in /backups/fixture-2.sealed" in result.stderr, attempt == 2)
            if not cut:
                # Repaired by hand: another container answers, and the old record is out of date.
                result = update(1, answers="2")
                self.assertNotIn("fixture-1.sealed", result.stderr)
            result = update(0)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((root / ".update-undo").exists())

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_checkout_that_ran_out_of_space_leaves_the_previous_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            panel, stubs = root / "panel", root / "bin"
            (panel / "ops").mkdir(parents=True)
            stubs.mkdir()

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=panel, text=True, stderr=subprocess.DEVNULL).strip()

            git("init", "-b", "installed")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Fixture")
            shutil.copyfile(UPDATE.with_name("check_compose_networks.py"), panel / "ops/check_compose_networks.py")
            (panel / "compose.yml").write_text("services: {}\n")
            (panel / "ops/backup.sh").write_text("#!/bin/sh\nexit 0\n")
            (panel / "ops/backup.sh").chmod(0o755)
            (panel / ".gitignore").write_text(".env\n")
            git("add", "-A")
            git("commit", "-m", "installed version")
            git("tag", "v1.1.0")
            (panel / "compose.yml").write_text("services: {}  # new\n")
            (panel / "added.txt").write_text("new")
            git("add", "-A")
            git("commit", "-m", "release")
            git("tag", "v1.2.0")
            git("checkout", "--detach", "v1.1.0")
            git("remote", "add", "origin", str(panel))
            env_file = panel / ".env"
            env_file.write_text("COMPOSE_FILE=compose.yml:compose.ghcr.yml\nSEKVYR_IMAGE_TAG=1.1.0\n")
            (panel / "own.yml").write_text("mine")
            (stubs / "git").write_text(f'''#!/bin/sh
case "$*" in 'checkout --quiet --detach '*)
    echo new > added.txt; echo cut > compose.yml
    echo 'fatal: cannot create file: No space left on device' >&2; exit 128;;
esac
exec {shutil.which("git")} "$@"
''')
            (stubs / "docker").write_text('''#!/bin/sh
case "$*" in
    'compose config --format json') echo '{"services":{}}';;
    'compose config backend frontend') printf 'services:\\n  backend:\\n    image: b:%s\\n  frontend:\\n    image: f:%s\\n' "$SEKVYR_IMAGE_TAG" "$SEKVYR_IMAGE_TAG";;
    'compose up '*) touch up-was-called;;
esac
''')
            for name in ("git", "docker"):
                (stubs / name).chmod(0o755)
            result = subprocess.run(
                ["sh", str(UPDATE), "v1.2.0"], cwd=panel, text=True, capture_output=True, timeout=20,
                env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}", "SEKVYR_APP": str(panel),
                     "SEKVYR_LANG": "en"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Restored the previous code", result.stderr)
            self.assertEqual(git("status", "--porcelain"), "?? own.yml")
            self.assertIn("SEKVYR_IMAGE_TAG=1.1.0", env_file.read_text())

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_new_checkout_cannot_replace_the_preflighted_images(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(
                    ["git", *args], cwd=root, text=True, stderr=subprocess.DEVNULL,
                ).strip()

            git("init", "-b", "installed")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Fixture")
            compose = root / "compose.yml"
            compose.write_text(
                "services:\n  backend:\n    image: backend:IMAGE_TAG\n"
                "  frontend:\n    image: frontend:IMAGE_TAG\n"
            )
            env_file = root / ".env"
            initial_env = "COMPOSE_FILE=compose.yml:compose.ghcr.yml\nSEKVYR_IMAGE_TAG=1.1.0\n"
            env_file.write_text(initial_env)
            (root / "ops").mkdir()
            backup = root / "ops/backup.sh"
            shutil.copyfile(UPDATE.with_name("check_compose_networks.py"), root / "ops/check_compose_networks.py")
            backup.write_text("#!/bin/sh\ntouch backup-was-called\n")
            backup.chmod(0o755)
            git("add", "compose.yml", "ops/backup.sh", "ops/check_compose_networks.py")
            git("commit", "-m", "installed version")
            before = git("rev-parse", "HEAD")
            git("tag", "v1.1.0")
            git("switch", "-c", "release")
            compose.write_text(compose.read_text().replace("frontend:IMAGE_TAG", "frontend:1.1.0"))
            git("commit", "-am", "pin an old frontend image")
            git("tag", "v1.2.0")
            git("switch", "installed")
            docker = root / "docker"
            docker.write_text('''#!/bin/sh
case "$*" in
    'compose ps') exit 0;;
    'compose config --format json') printf '%s\n' '{"services":{}}';;
    'compose config backend frontend') sed "s/IMAGE_TAG/$SEKVYR_IMAGE_TAG/g" compose.yml;;
    'compose pull backend frontend') touch pull-was-called;;
    'compose up -d --pull missing') touch up-was-called; exit 1;;
    *) exit 99;;
esac
''')
            docker.chmod(0o755)
            for colliding_branch in (False, True):
                with self.subTest(colliding_branch=colliding_branch):
                    if colliding_branch:
                        git("branch", "v1.2.0")
                    for marker in ("pull-was-called", "backup-was-called", "up-was-called"):
                        (root / marker).unlink(missing_ok=True)
                    result = subprocess.run(
                        ["sh", str(UPDATE), "v1.2.0"], cwd=root, text=True,
                        capture_output=True, timeout=10, env={
                            **os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                            "SEKVYR_APP": str(root), "SEKVYR_LANG": "en",
                        },
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("changes the Compose image references", result.stderr)
                    self.assertTrue((root / "pull-was-called").exists())
                    self.assertTrue((root / "backup-was-called").exists())
                    self.assertFalse((root / "up-was-called").exists())
                    self.assertEqual(git("rev-parse", "HEAD"), before)
                    self.assertEqual(git("branch", "--show-current"), "installed")
                    self.assertEqual(env_file.read_text(), initial_env)
