"""Regression tests for the documented fresh-deployment auth contract."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


class DeploymentAuthContractTests(unittest.TestCase):
    @staticmethod
    def screenshot_capture_module():
        path = ROOT / ".cursor/skills/agtsmith-screenshots/scripts/capture.py"
        spec = importlib.util.spec_from_file_location("screenshot_capture_contract", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_product_screenshot_targets_require_normal_authentication(self) -> None:
        capture = self.screenshot_capture_module()
        manifest = capture.load_manifest(ROOT / ".cursor/skills/agtsmith-screenshots/manifest.yaml")
        for target in manifest["targets"]:
            if target["url"].startswith("http://127.0.0.1:8787") and target["id"] != "login":
                with self.subTest(target=target["id"]):
                    self.assertEqual(target.get("auth"), "agtsmith")

    def test_protected_screenshot_never_saves_login_or_setup_as_product_proof(self) -> None:
        capture = self.screenshot_capture_module()
        for route in ("/login", "/setup/first-run"):
            with self.subTest(route=route), tempfile.TemporaryDirectory() as output:
                page = mock.Mock()
                page.url = "http://127.0.0.1:8787" + route
                page.locator.return_value.count.return_value = 0
                target = {"id": "investigation", "url": "http://127.0.0.1:8787/",
                          "auth": "agtsmith", "skip_if_unreachable": True}
                with mock.patch.object(capture, "agtsmith_login"), self.assertRaises(capture.AuthenticationError):
                    capture.capture_target(page, target, Path(output), "contract")
                page.screenshot.assert_not_called()
                self.assertEqual(list(Path(output).iterdir()), [])

    def test_deploy_compose_does_not_enable_seed_auth(self) -> None:
        compose = (ROOT / "docker-compose.deploy.yml").read_text(encoding="utf-8")
        self.assertNotIn("AGTSMITH_DEV_SEED_AUTH: \"1\"", compose)

    def test_deploy_compose_keeps_config_private_to_named_volume(self) -> None:
        compose = (ROOT / "docker-compose.deploy.yml").read_text(encoding="utf-8")
        self.assertIn("agtsmith_deploy_config:/app/config", compose)
        self.assertIn("agtsmith_deploy_config:", compose)
        self.assertNotIn("./config/ui.env:/app/config/ui.env", compose)

    def test_example_config_leaves_ui_credentials_for_first_run(self) -> None:
        example = (ROOT / "config" / "ui.env.example").read_text(encoding="utf-8")
        self.assertIn("SOC_UI_AUTH_INITIALIZED=0", example)
        self.assertNotRegex(example, r"(?m)^SOC_UI_AUTH_(USERNAME|PASSWORD)=")
        self.assertNotIn("change" + "me", example.lower())

    def test_make_deploy_uses_ui_first_run_and_named_volume_lifecycle(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        deploy_target = makefile.split("\ndocker-deploy-up:\n", 1)[1].split(
            "\ndocker-deploy-hotpatch:\n", 1
        )[0]
        self.assertIn("/setup/first-run", deploy_target)
        self.assertIn("private named config volume", deploy_target)
        self.assertIn("restart persistence", deploy_target)
        self.assertIn("reset auth", deploy_target)
        self.assertNotIn("config/ui.env", deploy_target)
        self.assertNotIn("bind-mounted", deploy_target)
        self.assertNotIn("admin / " + "change" + "me", makefile)
        self.assertNotIn("docker-deploy-reset-auth", makefile)

    def test_local_ui_env_workflow_remains_explicit(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        helper = (ROOT / "scripts" / "setup_local_ui_env.sh").read_text(encoding="utf-8")
        self.assertIn("setup-local-ui-env", makefile)
        self.assertIn("bash ./scripts/setup_local_ui_env.sh", makefile)
        self.assertIn("config/ui.env", helper)

    def test_explicit_seed_path_requires_runtime_password(self) -> None:
        helper = (ROOT / "scripts" / "ui_auth_docker.py").read_text(encoding="utf-8")
        self.assertIn("AGTSMITH_DEV_SEED_PASSWORD", helper)
        self.assertNotIn("DEFAULT_DEV_" + "PASSWORD", helper)
        self.assertNotIn("DEFAULT_E2E_" + "PASSWORD", helper)

    def test_first_run_route_and_gate_remain_available(self) -> None:
        server = (ROOT / "scripts" / "web_ui_server.py").read_text(encoding="utf-8")
        self.assertIn("def _first_run_setup_required", server)
        self.assertIn('"/setup/first-run"', server)
        self.assertNotIn('<input id=\\"login-username\\" name=\\"username\\" autocomplete=\\"username\\" value=\\"admin\\"', server)
        self.assertNotIn('<input id=\\"login-password\\" type=\\"password\\" name=\\"password\\" autocomplete=\\"current-password\\" value=\\"changeme\\"', server)


if __name__ == "__main__":
    unittest.main()
