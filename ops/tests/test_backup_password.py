"""Check backup initialization through the same script used by cron."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


BACKUP = Path(__file__).resolve().parents[1] / "backup.sh"
RESTORE = BACKUP.with_name("restore.sh")
FIXTURE_PASSWORD = "synthetic-backup-test-material"


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell required")
class BackupPasswordTest(unittest.TestCase):
    def run_backup(self, root, openssl, docker=None, *, settings="", offsite="", rsync="exit 99"):
        (root / "compose.yml").touch()
        (root / ".env").write_text("SEKVYR_LANG=en\n" + settings)
        for name, script in {
            "openssl": openssl,
            "chown": "exit 0",
            "chcon": 'echo "$1" > chcon-called',
            "rsync": rsync,
            "docker": docker or '''case "$*" in
    'compose ps') exit 0;;
    'compose exec -T db pg_dump '*) printf 'fixture dump';;
    'compose run --rm --no-deps -T --entrypoint python backend -m app.cli seal '*)
        cat >/dev/null
        test -s secret/backup.pass || exit 9
        head -c 8192 /dev/zero;;
    *) exit 99;;
esac''',
        }.items():
            executable = root / name
            executable.write_text(f"#!/bin/sh\n{script}\n")
            executable.chmod(0o755)
        return subprocess.run(
            ["sh", str(BACKUP)], cwd=root, capture_output=True, text=True, timeout=10,
            env={**os.environ, "SEKVYR_APP": str(root), "SEKVYR_LANG": "en",
                 "SEKVYR_BACKUP_DIR": str(root / "backups"), "SEKVYR_BACKUP_OFFSITE": offsite,
                 "SEKVYR_BACKUP_RESULT": str(root / "result"),
                 "PATH": f"{root}:{os.environ['PATH']}"},
        )

    def test_first_backup_keeps_generated_password_out_of_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}")
            output = result.stdout + result.stderr
            # A file moved from /tmp keeps its SELinux label, and the container could not open it.
            self.assertEqual((root / "chcon-called").read_text().strip(), f"--reference={root}/secret")
            self.assertEqual(result.returncode, 0, output)
            self.assertNotIn(FIXTURE_PASSWORD, output)
            path = root / "secret/backup.pass"
            self.assertIn(str(path), output)
            self.assertEqual(path.read_text(), FIXTURE_PASSWORD)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(list((root / "backups").glob("*.sql.sealed"))), 1)

    def test_full_disk_is_named_as_the_reason(self):
        # The error texts go to the same full disk and come out empty.
        docker = '''case "$*" in
    'compose ps') exit 0;;
    'compose exec -T db pg_dump '*) printf 'fixture dump';;
    'compose run '*) cat >/dev/null; exit 1;;
    *) exit 99;;
esac'''
        for free, expected in ((12, "no space left on the disk"), (900000, "no reason was recorded")):
            with self.subTest(free=free), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "df").write_text(f"#!/bin/sh\necho head\necho 'disk 1 1 {free} 99% /'\n")
                (root / "df").chmod(0o755)
                result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}", docker)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertNotIn("==>", result.stderr)
                state = json.loads((root / "data/backup.json").read_text())
                self.assertFalse(state["ok"])
                self.assertIn(expected, state["detail"])

    def test_seals_in_the_running_backend(self):
        # A site may pin the backend to a fixed address. `compose run` then
        # cannot start a second copy on the same network, and every nightly
        # backup failed with "Address already in use".
        docker = '''case "$*" in
    'compose ps') exit 0;;
    'compose ps --status running --format {{.Health}} backend') echo healthy;;
    'compose exec -T db pg_dump '*) printf 'fixture dump';;
    'compose exec -T backend python -m app.cli seal '*)
        cat >/dev/null
        test -s secret/backup.pass || exit 9
        head -c 8192 /dev/zero;;
    'compose run '*) echo "Address already in use" >&2; exit 1;;
    *) exit 99;;
esac'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}", docker)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(len(list((root / "backups").glob("*.sql.sealed"))), 1)

    def test_restarting_backend_is_not_used_for_sealing(self):
        # Old code on a newer schema restarts in a loop: for a moment it runs,
        # and the command inside it dies with the container.
        # Between two starts it has no health state at all.
        docker = '''case "$*" in
    'compose ps') exit 0;;
    'compose ps --status running --format {{.Health}} backend') echo "$HEALTH";;
    'compose exec -T db pg_dump '*) printf 'fixture dump';;
    'compose exec -T backend '*) exit 137;;
    'compose run --rm --no-deps -T --entrypoint python backend -m app.cli seal '*)
        cat >/dev/null
        head -c 8192 /dev/zero;;
    *) exit 99;;
esac'''
        for health in ("starting", ""):
            with self.subTest(health=health), tempfile.TemporaryDirectory() as directory:
                result = self.run_backup(Path(directory), f"echo {FIXTURE_PASSWORD}", f"HEALTH={health}\n{docker}")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_two_panels_in_the_same_second_do_not_share_a_file_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copies = root / "copies"
            copies.mkdir()
            (root / "date").write_text("#!/bin/sh\necho 20260908-031700\n")
            (root / "date").chmod(0o755)
            for name in ("one", "two"):
                panel = root / name
                panel.mkdir()
                shutil.copy(root / "date", panel / "date")
                result = self.run_backup(panel, f"echo {FIXTURE_PASSWORD}", offsite=str(copies),
                                         rsync='while [ $# -gt 2 ]; do shift; done; cp "$1" "$2"')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(len(list(copies.glob("sekvyr-20260908-031700-*.sql.sealed"))), 2)

    @unittest.skipUnless(shutil.which("flock"), "flock required")
    def test_leftover_of_a_killed_backup_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "backups").mkdir()
            (root / "backups/sekvyr-20260908-031700.sql.sealed.part").touch()
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(list((root / "backups").glob("*.part")), [])

    def test_rotation_keeps_the_backup_of_a_failed_update(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "backups").mkdir()
            old = [root / f"backups/sekvyr-2026090{day}-031700.sql.sealed" for day in (1, 2, 3)]
            for age, path in enumerate(reversed(old)):
                path.touch()
                os.utime(path, (1e9 - age, 1e9 - age))
            (root / ".update-undo").write_text(f"from=abc\nbackup={old[0]}\n")
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}", settings="SEKVYR_BACKUP_KEEP=1\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual([path.exists() for path in old], [True, False, False])

    def test_settings_are_read_as_compose_reads_them(self):
        lines = {"K=14": "14", "K= 14": "14", "K =14": "14", "  K=14": "14", "export K=14": "14", "K=14\r": "14",
                 "K=1\nK=2": "2", 'K="a #b"  # ours': "a #b", "K='a \"b\"'": 'a "b"', "K=a#b": "a#b", "K=a # b": "a",
                 "K=a=b": "a=b", "XK=1": "none", "K=": "none", "#K=1": "none"}
        for line, value in lines.items():
            with self.subTest(line=line), tempfile.TemporaryDirectory() as directory:
                (Path(directory) / ".env").write_bytes(line.encode() + b"\n")
                got = subprocess.check_output(["sh", "-c", '. "$0"; setting K none', str(BACKUP.with_name("host-io.sh"))],
                                              text=True, env={"PATH": os.environ["PATH"], "APP": directory})
                self.assertEqual(got, value)

    def test_missing_offsite_copy_is_not_a_missing_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}", offsite="backup@backup.example.invalid:/srv",
                                     rsync="echo 'Permission denied (publickey).' >&2; exit 255")
            self.assertEqual(result.returncode, 74, result.stdout + result.stderr)
            sealed, = (root / "backups").glob("*.sql.sealed")
            self.assertEqual((root / "result").read_text().strip(), str(sealed))
            mark = json.loads((root / "data/backup.json").read_text())
            self.assertFalse(mark["ok"])
            self.assertEqual(mark["size"], 8192)
            self.assertIn("Permission denied", mark["detail"])

    def test_database_names_are_read_as_compose_reads_them(self):
        docker = '''case "$*" in
    'compose ps') exit 0;;
    'compose exec -T db pg_dump -U panel_user -d panel_db --clean --if-exists') printf 'fixture dump';;
    'compose exec -T db pg_dump '*) echo "wrong name: $*" >&2; exit 1;;
    'compose run --rm --no-deps -T --entrypoint python backend -m app.cli seal '*)
        cat >/dev/null
        head -c 8192 /dev/zero;;
esac'''
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_backup(Path(directory), f"echo {FIXTURE_PASSWORD}", docker,
                                     settings="SEKVYR_DB_USER=\nSEKVYR_DB_USER='panel_user'\nSEKVYR_DB_NAME=\"panel_db\"  # ours\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_interrupted_restore_cleans_up_and_starts_the_backend(self):
        dump = "-- fixture\n-- PostgreSQL database dump complete\n"
        for name, number in (("HUP", signal.SIGHUP), ("INT", signal.SIGINT), ("TERM", signal.SIGTERM)):
            for stage in ("safety", "stop", "load"):
                with self.subTest(signal=name, stage=stage), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    (root / "compose.yml").touch()
                    (root / ".env").write_text("SEKVYR_DB_NAME=\"panel_db\"\n")
                    (root / "tmp").mkdir()
                    (root / "fixture.sql").write_text(dump)
                    docker = root / "docker"
                    docker.write_text(f'''#!/bin/sh
echo "$*" >> calls
case "$*" in
    'compose exec -T db pg_dump '*) [ {stage} = safety ] && {{ touch reached; sleep 3; }}; printf 'fixture dump';;
    'compose stop backend') [ {stage} != stop ] || [ -e reached ] || {{ touch reached; sleep 3; }};;
    'compose exec -T db psql '*) touch reached; sleep 3; cat >/dev/null;;
esac
''')
                    docker.chmod(0o755)
                    with open(root / "output", "w") as output:
                        process = subprocess.Popen(
                            ["sh", str(RESTORE), str(root / "fixture.sql")], cwd=root, stdin=subprocess.PIPE, text=True,
                            stdout=output, stderr=output, start_new_session=True,
                            env={**os.environ, "SEKVYR_APP": str(root), "SEKVYR_LANG": "en", "TMPDIR": str(root / "tmp"),
                                 "PATH": f"{root}:{os.environ['PATH']}"})
                        process.stdin.write("panel_db\n")
                        process.stdin.close()
                        deadline = time.monotonic() + 10
                        while not (root / "reached").exists() and time.monotonic() < deadline:
                            time.sleep(0.05)
                        self.assertTrue((root / "reached").exists())
                        # A closed terminal and Ctrl-C reach the whole group.
                        os.killpg(process.pid, number)
                        code = process.wait(timeout=20)
                    text = (root / "output").read_text()
                    self.assertEqual(code, 128 + number, text)
                    self.assertIn("interrupted", text)
                    self.assertEqual(list((root / "tmp").iterdir()), [])
                    self.assertEqual(list((root / "backups").glob("*.part")), [])
                    calls = (root / "calls").read_text().splitlines()
                    if stage != "safety":
                        # An interrupted stop still finishes in the daemon: start has to come after it.
                        self.assertEqual(calls[-2:], ["compose stop backend", "compose start backend"])
                    else:
                        self.assertNotIn("compose stop backend", calls)

    def test_restore_over_a_damaged_database_names_the_way_around(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "compose.yml").touch()
            (root / ".env").write_text("SEKVYR_DB_NAME=panel_db\n")
            (root / "fixture.sql").write_text("-- fixture\n-- PostgreSQL database dump complete\n")
            docker = root / "docker"
            docker.write_text('''#!/bin/sh
echo "$*" >> calls
case "$*" in 'compose exec -T db pg_dump '*) echo 'invalid page in block 0' >&2; exit 1;; esac
''')
            docker.chmod(0o755)
            result = subprocess.run(["sh", str(RESTORE), str(root / "fixture.sql")], cwd=root, input="panel_db\n", text=True,
                                    capture_output=True, timeout=20,
                                    env={**os.environ, "SEKVYR_APP": str(root), "SEKVYR_LANG": "en",
                                         "PATH": f"{root}:{os.environ['PATH']}"})
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("mv data/postgres data/postgres.bad", result.stderr)
            self.assertNotIn("compose stop backend", (root / "calls").read_text())

    def test_failed_generator_leaves_no_password_or_completed_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_backup(root, "exit 1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("could not generate the backup password", result.stderr)
            self.assertFalse((root / "secret/backup.pass").exists())
            self.assertFalse(list((root / "backups").glob("*.sql.sealed")))

    def test_status_write_does_not_follow_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canary = root / "host-canary"
            canary.write_text("keep\n")
            data = root / "data"
            data.mkdir()
            status = data / "backup.json"
            status.symlink_to(canary)
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(canary.read_text(), "keep\n")
            self.assertFalse(status.is_symlink())

    def test_rejects_a_symlink_as_password_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canary = root / "host-canary"
            canary.write_text("keep\n")
            (root / "secret").mkdir()
            (root / "secret/backup.pass").symlink_to(canary)
            result = self.run_backup(root, f"echo {FIXTURE_PASSWORD}")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("backup password file must be a regular file", result.stderr)
            self.assertEqual(canary.read_text(), "keep\n")
            self.assertFalse(list((root / "backups").glob("*.sql.sealed")))

    def test_restore_never_sends_a_symlink_target_to_the_container(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "compose.yml").touch()
            (root / ".env").touch()
            canary = root / "host-canary"
            canary.write_text("synthetic host-only content\n")
            (root / "secret").mkdir()
            (root / "secret/backup.pass").symlink_to(canary)
            sealed = root / "fixture.sql.sealed"
            sealed.write_text("SEKVYR-SEALED\n")
            docker = root / "docker"
            docker.write_text('''#!/bin/sh
[ "$*" != 'compose ps' ] || exit 0
IFS= read -r password
printf '%s\n' "$password" >> forwarded
cat >/dev/null
exit 1
''')
            docker.chmod(0o755)
            result = subprocess.run(
                ["sh", str(RESTORE), str(sealed)], cwd=root, input="sekvyr\nmanual\n",
                capture_output=True, text=True, timeout=10,
                env={**os.environ, "SEKVYR_APP": str(root), "SEKVYR_LANG": "en",
                     "PATH": f"{root}:{os.environ['PATH']}"},
            )
            self.assertNotEqual(result.returncode, 0)
            forwarded = root / "forwarded"
            self.assertFalse(forwarded.exists(), "Restore forwarded a host-only file to Docker")
            self.assertIn("backup password file must be a regular file", result.stderr)
