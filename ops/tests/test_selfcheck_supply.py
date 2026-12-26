"""The supply-chain rules of selfcheck must notice the change they are written for."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sekvyr_selfcheck_supply", ROOT / "ops/selfcheck.py")
selfcheck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selfcheck)


class SupplyRules(unittest.TestCase):
    def problems(self, check, path="", old="", new=""):
        def read(name):
            text = (ROOT / name).read_text(encoding="utf-8")
            if path and Path(name) == Path(path):
                self.assertIn(old, text)
                text = text.replace(old, new, 1)
            return text

        selfcheck.PROBLEMS.clear()
        self.addCleanup(selfcheck.PROBLEMS.clear)
        with patch.object(selfcheck, "read", side_effect=read), patch.object(selfcheck.os, "listdir", return_value=["ci.yml"]):
            check()
        return list(selfcheck.PROBLEMS)

    def test_repository_is_clean(self):
        for check in (selfcheck.check_workflows, selfcheck.check_base_images, selfcheck.check_python_hashes,
                      selfcheck.check_machine_readonly):
            self.assertEqual(self.problems(check), [], check.__name__)

    def test_each_weakening_is_noticed(self):
        machine = "backend/app/api/machine.py"
        for check, path, old, new in (
            (selfcheck.check_workflows, ".github/workflows/ci.yml", "\npermissions:", "\npermissions: write-all\nx:"),
            (selfcheck.check_workflows, ".github/workflows/ci.yml", "\non:", "\non:\n  pull_request_target:"),
            (selfcheck.check_base_images, "frontend/Dockerfile", "\nEXPOSE", "\nCOPY --from=alpine:latest /a /b\nEXPOSE"),
            (selfcheck.check_python_hashes, "backend/Dockerfile", "\nWORKDIR /srv\n",
             "\nWORKDIR /srv\nRUN pip install extra\n"),
            (selfcheck.check_machine_readonly, machine, "\nrouter = ",
             '\n@router.delete(\n    "/secrets"\n)\nrouter = '),
            (selfcheck.check_machine_readonly, machine, "\nrouter = ", '\n@router.api_route("/secrets")\nrouter = '),
            (selfcheck.check_machine_readonly, "backend/app/api/e2e2.py", "\nmachine_router = ",
             '\n@machine_router.put("/e2e2/any")\nmachine_router = '),
        ):
            with self.subTest(new=new):
                self.assertNotEqual(self.problems(check, path, old, new), [])


if __name__ == "__main__":
    unittest.main()
