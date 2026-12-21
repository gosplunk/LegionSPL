"""Exercise the customer profile Make target with isolated, synthetic credentials."""
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("injected", "saved", "expected"),
    [
        ("site-injected", None, "site-injected"),
        (None, "site-saved", "site-saved"),
        ("obsolete", "site-saved", "site-saved"),
        ("site-injected", "", "site-injected"),
    ],
)
def test_profile_make_target_uses_effective_connector(tmp_path, monkeypatch, injected, saved, expected):
    # An independent installation must not read the development checkout's saved settings.
    scripts = tmp_path / "scripts"
    (scripts / "lab_data").mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts/lab_data/run_lab_data.py", scripts / "lab_data/run_lab_data.py")
    monkeypatch.delenv("SPLUNK_LAB_BEARER_TOKEN", raising=False)
    if injected:
        monkeypatch.setenv("SPLUNK_LAB_BEARER_TOKEN", injected)
    monkeypatch.setenv("SPLUNK_MCP_URL", "http://saved.example" if saved == "" else "http://injected.example")
    if saved is not None:
        (tmp_path / "config").mkdir()
        (tmp_path / "config/ui.env").write_text(
            f"SPLUNK_MCP_URL=http://saved.example\nSPLUNK_LAB_BEARER_TOKEN={saved}\n"
        )
    monkeypatch.setenv("EXPECTED_TEST_TOKEN", expected)
    monkeypatch.setenv("EXPECTED_TEST_URL", "http://saved.example" if saved is not None else "http://injected.example")
    (scripts / "build_environment_profile.py").write_text(
        'import os\n'
        'assert os.environ.get("SPLUNK_LAB_BEARER_TOKEN") == os.environ["EXPECTED_TEST_TOKEN"]\n'
        'assert os.environ.get("SPLUNK_MCP_URL") == os.environ["EXPECTED_TEST_URL"]\n'
    )
    completed = subprocess.run(
        ["make", "--no-print-directory", "-f", str(ROOT / "Makefile"), "env-profile-build", f"PYTHON_BIN={sys.executable}"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert expected not in completed.stdout + completed.stderr


def test_lab_command_still_discards_unconfigured_deployment_secrets(tmp_path, monkeypatch):
    from scripts.lab_data.run_lab_data import build_env

    monkeypatch.setenv("SPLUNK_LAB_BEARER_TOKEN", "test-lab-credential")
    assert "SPLUNK_LAB_BEARER_TOKEN" not in build_env(tmp_path / "missing.env")


def test_new_saved_endpoint_never_receives_another_sites_injected_token(tmp_path, monkeypatch):
    from scripts.lab_data.run_lab_data import build_env

    monkeypatch.setenv("SPLUNK_MCP_URL", "http://old-site.example")
    monkeypatch.setenv("SPLUNK_LAB_BEARER_TOKEN", "test-old-site-token")
    saved = tmp_path / "ui.env"
    saved.write_text("SPLUNK_MCP_URL=http://new-site.example\n")
    result = build_env(saved, runtime_credentials=True)
    assert result["SPLUNK_MCP_URL"] == "http://new-site.example"
    assert not result.get("SPLUNK_LAB_BEARER_TOKEN")
