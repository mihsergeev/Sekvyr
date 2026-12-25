"""Run the host watchdog against an isolated heartbeat and HTTP receiver."""

import http.server
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs


WATCHDOG = Path(__file__).resolve().parents[1] / "panel-watchdog.sh"


@unittest.skipUnless(os.name == "posix" and shutil.which("curl"), "Linux and curl required")
class WatchdogTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.heartbeat = self.data / "heartbeat"
        self.state = self.data / "watchdog.state"
        self.env = {}

    def receiver(self, statuses):
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                requests.append((self.path, body))
                self.send_response(statuses[min(len(requests), len(statuses)) - 1])
                self.end_headers()
                self.wfile.write(b"synthetic receipt")

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}", requests

    def run_watchdog(self, **values):
        fields = {"ts": int(time.time()), "sealed": 1, **values}
        self.heartbeat.write_text("".join(f"{key}={value}\n" for key, value in fields.items()))
        return subprocess.run(
            ["sh", str(WATCHDOG)], capture_output=True, text=True, timeout=7,
            env={**os.environ, "SEKVYR_APP": str(self.root), "SEKVYR_WATCHDOG_STATE": str(self.state),
                 "SEKVYR_WATCHDOG_SPARE": str(self.root / "spare"), "SEKVYR_HEARTBEAT": str(self.heartbeat), "SEKVYR_LANG": "en", "SEKVYR_WD_STRIKES": "1",
                 **self.env},
        )

    def test_state_write_does_not_follow_symlink(self):
        canary = self.root / "host-canary"
        canary.write_text("keep\n")
        self.state.symlink_to(canary)
        result = self.run_watchdog()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(canary.read_text(), "keep\n")
        self.assertFalse(self.state.is_symlink())

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root required")
    def test_dead_panel_is_reported_when_the_state_cannot_be_written(self):
        receiver, requests = self.receiver([200])
        state = self.state
        self.state = Path("/proc/sekvyr-test/watchdog.state")
        self.env = {"SEKVYR_WD_STRIKES": "2", "SEKVYR_ALERT_WEBHOOK": receiver}
        for expected in (0, 1, 1):
            self.assertEqual(self.run_watchdog(ts=1, webhook=receiver).returncode in (0, 1), True)
            self.assertEqual(len(requests), expected)
        # The disk is back: the state moves back too, and the news is not repeated.
        shutil.copyfile(self.root / "spare", state)
        self.state = state
        self.run_watchdog(ts=1, webhook=receiver)
        self.assertEqual(len(requests), 1)
        self.assertIn("problem", state.read_text())

    def test_heartbeat_from_the_future_is_silence(self):
        receiver, requests = self.receiver([200])
        self.env = {"SEKVYR_ALERT_WEBHOOK": receiver}
        self.run_watchdog(ts=int(time.time()) + 300, sealed=0, webhook=receiver)
        self.assertEqual(requests, [])
        self.run_watchdog(ts=int(time.time()) + 7200, sealed=0, webhook=receiver)
        self.assertEqual(len(requests), 1)
        self.assertIn(b"from the future", requests[0][1])

    def test_heartbeat_cannot_supply_curl_options(self):
        receiver, requests = self.receiver([200])
        canary = self.root / "host-canary"
        canary.write_text("keep\n")
        config = self.data / "curl-config"
        config.write_text(f'url = "{receiver}/injected"\noutput = "{canary}"\n')
        result = self.run_watchdog(webhook=f"-K{config}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(canary.read_text(), "keep\n")
        self.assertEqual(requests, [])

    def test_retries_failed_delivery_then_deduplicates(self):
        receiver, requests = self.receiver([503, 200, 200])
        (self.root / ".env").write_text(f'SEKVYR_ALERT_WEBHOOK="{receiver}/hook"  # ours\n')
        for _ in range(3):
            result = self.run_watchdog(webhook=f"{receiver}/hook")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([path for path, _ in requests], ["/hook", "/hook"])
        self.assertIn(b"SEALED", requests[-1][1])

    def test_telegram_retries_recovery_until_receiver_accepts_it(self):
        receiver, requests = self.receiver([200, 302, 200])
        (self.root / ".env").write_text(f"SEKVYR_ALERT_TELEGRAM_API={receiver}/\n")
        telegram = {"tg_api": receiver, "tg_token": "synthetic:fixture", "tg_chat": "test room"}
        self.assertEqual(self.run_watchdog(**telegram).returncode, 0)
        for _ in range(3):
            self.assertEqual(self.run_watchdog(sealed=0, **telegram).returncode, 0)
        self.assertEqual([path for path, _ in requests], ["/botsynthetic:fixture/sendMessage"] * 3)
        forms = [parse_qs(body.decode()) for _, body in requests]
        self.assertTrue(all(form["chat_id"] == ["test room"] for form in forms))
        self.assertIn("SEALED", forms[0]["text"][0])
        self.assertIn("back to normal", forms[-1]["text"][0])

    def test_heartbeat_cannot_aim_the_host_at_an_internal_address(self):
        receiver, requests = self.receiver([200])
        port = receiver.rsplit(":", 1)[1]
        # The owner has a webhook of his own, and the heartbeat names others.
        (self.root / ".env").write_text("SEKVYR_ALERT_WEBHOOK=http://192.0.2.1/own\n")
        for fields in ({"webhook": f"{receiver}/hook"},
                       {"webhook": f"http://localhost:{port}/hook"},
                       {"webhook": f"https://127.0.0.1:{port}/hook"},
                       {"webhook": f"https://user@127.0.0.1:{port}/hook"},
                       {"tg_api": receiver, "tg_token": "synthetic:fixture", "tg_chat": "1"}):
            with self.subTest(fields=fields):
                result = self.run_watchdog(**fields)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("the alert was not sent", result.stderr)
                self.assertEqual(self.state.read_text().splitlines()[0], "ok")
        self.assertEqual(requests, [])

    def curl_config(self, url, addresses):
        """What curl is told for a channel the owner did not put in .env."""
        programs = self.root / "bin"
        programs.mkdir(exist_ok=True)
        for name, body in {
            "getent": "".join(f"echo '{address}  STREAM fixture'\n" for address in addresses) or "exit 2\n",
            "curl": f"cat > {self.root}/curl-config; printf 200\n",
        }.items():
            (programs / name).write_text("#!/bin/sh\n" + body)
            (programs / name).chmod(0o755)
        (self.root / "curl-config").unlink(missing_ok=True)
        self.state.unlink(missing_ok=True)
        self.env = {"PATH": f"{programs}:{os.environ['PATH']}"}
        self.run_watchdog(webhook=url)
        path = self.root / "curl-config"
        return path.read_text() if path.exists() else ""

    def test_public_channel_is_pinned_to_the_checked_addresses(self):
        config = self.curl_config("https://hooks.example.invalid:8443/a?b=1", ["1.1.1.1", "2606:4700::1111"])
        self.assertIn('resolve = "hooks.example.invalid:8443:1.1.1.1,[2606:4700::1111]"\n', config)
        self.assertIn('url = "https://hooks.example.invalid:8443/a?b=1"\n', config)

    def test_one_internal_address_of_a_name_is_enough_to_refuse(self):
        internal = ["0.0.0.0", "10.0.0.1", "100.64.0.1", "100.100.100.200", "127.0.0.1", "169.254.169.254",
                    "172.16.0.1", "172.31.255.1", "192.168.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255",
                    "::1", "::ffff:127.0.0.1", "fe80::1", "fd00:ec2::254", "ff02::1", "2002:7f00:1::", "64:ff9b::7f00:1"]
        for address in internal:
            with self.subTest(address=address):
                self.assertNotIn("url", self.curl_config("https://hooks.example.invalid/a", ["1.1.1.1", address]))
        self.assertNotIn("url", self.curl_config("https://hooks.example.invalid/a", []))
        for address in ("100.63.0.1", "100.128.0.1", "172.15.0.1", "172.32.0.1", "11.0.0.1", "223.1.1.1"):
            with self.subTest(address=address):
                self.assertIn("url", self.curl_config("https://hooks.example.invalid/a", [address]))


if __name__ == "__main__":
    unittest.main()
