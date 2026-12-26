"""Settings of the host that must not break the panel: a proxy of the Docker client, SELinux."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ("compose.yml", "ops/update.sh", "ops/restore.sh", "ops/quickstart.sh", "ops/quickstart-ru.sh")


class HostSettingsTest(unittest.TestCase):
    def test_health_checks_do_not_go_through_a_proxy(self):
        # compose hands the proxies of ~/.docker/config.json to every container.
        class Health(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"version": "1.2.3"}')

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Health)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        proxy = "http://127.0.0.1:9"
        for name in SCRIPTS:
            text = (ROOT / name).read_text(encoding="utf-8")
            probes = re.findall(r'"(import [^"]*/api/health[^"]*)"', text)
            self.assertEqual(len(probes), text.count(":8000/api/health"), name)
            for probe in probes:
                with self.subTest(file=name, probe=probe):
                    code = re.sub(r"(localhost|127\.0\.0\.1):8000", f"127.0.0.1:{server.server_port}", probe)
                    subprocess.run([sys.executable, "-c", code], check=True, timeout=20, capture_output=True,
                                   env={**os.environ, "http_proxy": proxy, "HTTP_PROXY": proxy, "no_proxy": ""})
        self.assertIn('"wget", "-q", "-Y", "off"', (ROOT / "compose.yml").read_text(encoding="utf-8"))

    def test_bind_mounts_carry_the_shared_selinux_label(self):
        mounts = re.findall(r"^ +- (\./\S+:/\S+)$", (ROOT / "compose.yml").read_text(encoding="utf-8"), re.M)
        self.assertEqual(len(mounts), 3)
        for mount in mounts:
            self.assertTrue(mount.endswith(":z"), mount)
        for name in ("ops/quickstart.sh", "ops/quickstart-ru.sh", "docs/install.md", "docs/install.ru.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("- ./data:/data:z\n", text, name)
            self.assertIn('security_opt: ["label=disable"]', text, name)

    def test_files_of_a_private_checkout_are_readable_in_the_images(self):
        # COPY keeps the modes: under umask 077 the panel could not read its own files.
        for name, folders in (("backend/Dockerfile", ["app", "alembic"]), ("frontend/Dockerfile", [])):
            text = (ROOT / name).read_text(encoding="utf-8")
            final = text[text.rindex("\nFROM "):]
            normalized = re.search(r"^RUN chmod -R a\+rX,go-w (.*?) &&", final, re.M)
            self.assertEqual(normalized[1].split() if normalized else [], folders, name)
            for line in re.findall(r"^COPY .*$", final, re.M):
                if "--from=" in line or line.split()[-1] in [f"./{folder}" for folder in folders]:
                    continue
                self.assertIn("--chmod=", line, name)
        self.assertIn("chmod -R a+rX dist", (ROOT / "frontend/Dockerfile").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
