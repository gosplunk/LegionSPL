"""The offline installation must reject a corrupt/mismatched kit before starting a site."""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2] / "packaging" / "customer"
spec = importlib.util.spec_from_file_location("portable_customer_installer", ROOT / "install.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


@pytest.fixture
def kit(tmp_path):
    names = ("image.tar.gz", "install.py", "compose.yaml", "START_HERE.md")
    for name in names:
        (tmp_path / name).write_text(name)
    rev = "a" * 40
    manifest = {"format": 1, "revision": rev, "image_id": "sha256:" + "b" * 64,
                "image": f"legionspl-investigation:{rev}-arm64", "platform": "linux/arm64",
                "sha256": {k: hashlib.sha256(k.encode()).hexdigest() for k in names}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    return tmp_path, manifest


def test_integrity_before_loading_or_starting(kit):
    directory, manifest = kit
    assert installer.load_manifest(directory) == manifest
    (directory / "image.tar.gz").write_bytes(b"broken")
    with pytest.raises(ValueError, match="Integrity check failed for image"):
        installer.load_manifest(directory)


def test_manifest_rejects_other_service_and_paths(kit):
    directory, manifest = kit
    manifest["sha256"]["../site-secrets"] = ""
    (directory / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="expected files"):
        installer.load_manifest(directory)
    manifest["image"] = "other:latest"
    (directory / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="Unrecognized"):
        installer.load_manifest(directory)


def test_architecture_and_release_identity(kit, monkeypatch):
    _, manifest = kit
    assert installer.platform_name("linux", "aarch64") == "linux/arm64"
    assert installer.platform_name("linux", "x86_64") == "linux/amd64"
    with pytest.raises(ValueError, match="Unsupported"):
        installer.platform_name("windows", "amd64")
    image = {"Config": {"Labels": {"org.opencontainers.image.revision": manifest["revision"],
                                    "io.legionspl.edition": "investigation"}},
             "Id": manifest["image_id"], "Os":"linux", "Architecture":"arm64"}
    monkeypatch.setattr(installer, "capture", lambda *unused: json.dumps([image]))
    installer.verify_image(manifest)
    image["Id"] = "different"
    with pytest.raises(ValueError, match="identity"):
        installer.verify_image(manifest)


def test_release_checkout_rejects_dirty_packaging_bytes(tmp_path, monkeypatch):
    import subprocess
    monkeypatch.syspath_prepend(str(ROOT))
    builder_spec = importlib.util.spec_from_file_location("portable_customer_builder", ROOT / "build.py")
    release_builder = importlib.util.module_from_spec(builder_spec)
    builder_spec.loader.exec_module(release_builder)
    for name in release_builder.INPUTS:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("reviewed\n")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()
    git("init", "--quiet")
    git("add", "--all")
    git("-c", "user.name=fixture", "-c", "user.email=fixture@localhost", "commit", "-qm", "fixture")
    revision = git("rev-parse", "HEAD")
    release_builder.verify_release_checkout(tmp_path, revision)
    (tmp_path / "packaging/customer/install.py").write_text("changed\n")
    with pytest.raises(ValueError, match="Release input differs"):
        release_builder.verify_release_checkout(tmp_path, revision)
