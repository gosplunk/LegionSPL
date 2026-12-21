"""Meaningful local-asset safety and identity fallback coverage; no network."""
from __future__ import annotations
import copy
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
import pytest
from scripts import visual_identity_assets as visuals
from scripts.inference_nodes import RUNNER_PROVIDERS


def test_all_supported_runners_have_reviewed_local_identity():
    for runner in RUNNER_PROVIDERS:
        icon = visuals.provider_identity(runner)
        assert icon["asset_key"] == "provider." + runner
        assert icon["logo_url"].startswith("/assets/legion/identities/")
        assert icon["classification"] in {"official-provider", "original"}
        assert icon["license_usage"]
        if icon["classification"] == "official-provider":
            assert icon["source_url"].startswith("https://")
            assert icon["terms_url"].startswith("https://")


def test_all_bundled_bytes_validate_and_match_manifest():
    report = visuals.audit_assets()
    assert report["changes"] == []
    assert report["network_requests"] == 0
    for key, asset in visuals.asset_manifest()["assets"].items():
        content = (visuals.ROOT / asset["local_path"]).read_bytes()
        assert hashlib.sha256(content).hexdigest() == asset["sha256"], key
        assert asset["retrieved_on"]
        assert asset["association"]


def test_unknown_provider_does_not_borrow_a_brand():
    icon = visuals.provider_identity("custom-bonsai-not-an-integration")
    assert icon["asset_key"] == "provider.openai_compatible"
    assert icon["classification"] == "original"
    assert visuals.hardware_identity("not-detected")["asset_key"] == "hardware.unknown"
    assert visuals.asset_identity("fictional.official")["asset_key"] == "model.unknown"


def test_identity_data_cannot_mutate_manifest():
    data = visuals.asset_identity("hardware.gpu")
    data["association"] = "fake"
    assert visuals.asset_identity("hardware.gpu")["association"] != "fake"


@pytest.mark.parametrize("payload", [
    '<script>alert(1)</script>',
    '<foreignObject><p xmlns="http://www.w3.org/1999/xhtml">HTML</p></foreignObject>',
    '<image href="https://attacker/image.png"/>',
    '<use xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="https://attacker/file.svg#x"/>',
    '<rect onload="alert(1)"/>',
    '<rect style="fill:url(https://attacker)"/>',
    '<rect fill="url(https://attacker)"/>',
    '<rect fill="url(#missing)"/>',
    '<rect fill="uRl( data:image/svg+xml;base64,aaa )"/>',
    '<rect fill="url(\\23 missing)"/>',
    '<g id="same"/><g id="same"/>',
])
def test_active_or_external_svg_is_rejected(payload):
    content = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">' + payload + '</svg>').encode()
    with pytest.raises(ValueError):
        visuals.validate_svg(content)


@pytest.mark.parametrize("prefix", [
    '<!DOCTYPE svg [<!ENTITY attack SYSTEM "file:///etc/passwd">]>',
    '<?xml-stylesheet href="https://attacker/style.css" type="text/css"?>',
    '<?xml-stylesheet href="file:///etc/passwd"?>',
])
def test_svg_entities_and_processing_instructions_rejected(prefix):
    with pytest.raises(ValueError):
        visuals.validate_svg((prefix + '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>').encode())


@pytest.mark.parametrize("viewbox", ["0 0 999999 1", "0 0 NaN 1", "0 0 -1 1", "0 0 0 1", "bad"])
def test_svg_geometry_bounded(viewbox):
    with pytest.raises(ValueError):
        visuals.validate_svg(('<svg xmlns="http://www.w3.org/2000/svg" viewBox="'+viewbox+'"/>').encode())


def test_local_gradient_and_clipping_are_supported():
    data = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g"><stop stop-color="#abc"/></linearGradient><clipPath id="c"><rect width="40" height="40"/></clipPath></defs><rect fill="url(#g)" clip-path="url(#c)" width="64" height="64"/></svg>'
    assert visuals.validate_svg(data)["width"] == 64


def test_png_rejects_corrupt_bytes_and_trailing_payload():
    content = (visuals.ROOT / visuals.asset_identity("provider.vllm")["local_path"]).read_bytes()
    assert visuals.validate_asset(content, ".png")["format"] == "png"
    for corrupted in [content[:-5], content+b'<script>', content[:45]+b'broken'+content[51:]]:
        with pytest.raises(ValueError):
            visuals.validate_asset(corrupted, ".png")


def test_refresh_dry_run_is_read_only_and_preserves_curated_terms(tmp_path):
    manifest = visuals.asset_manifest()
    manifest["assets"]["hardware.gpu"]["sha256"] = "old"
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(manifest))
    original = target.read_bytes()
    with patch.object(visuals, "MANIFEST", target):
        assert len(visuals.refresh_asset_manifest(dry_run=True)["changes"]) == 1
        assert target.read_bytes() == original
        assert len(visuals.refresh_asset_manifest(dry_run=False)["changes"]) == 1
        after = json.loads(target.read_text())
        for key in manifest["assets"]:
            assert after["assets"][key]["license_usage"] == manifest["assets"][key]["license_usage"]
            assert after["assets"][key]["source_url"] == manifest["assets"][key]["source_url"]
        assert visuals.refresh_asset_manifest(dry_run=False)["changes"] == []


def test_refresh_rejects_path_traversal_before_write(tmp_path):
    data = copy.deepcopy(visuals.asset_manifest())
    data["assets"]["hardware.gpu"]["local_path"] = "../outside.svg"
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(data))
    original = target.read_bytes()
    with patch.object(visuals, "MANIFEST", target), pytest.raises(ValueError):
        visuals.refresh_asset_manifest(dry_run=False)
    assert target.read_bytes() == original


@pytest.mark.parametrize("kind,asset", [("gpu_nvidia","gpu"),("gpu_amd","gpu"),("gpu_intel","gpu"),("multi_gpu","gpu"),("integrated_gpu","integrated"),("apple_silicon","unified"),("shared_memory","memory"),("hybrid_cpu_gpu","hybrid"),("cpu_only","cpu"),("remote_host","host"),("multiple_endpoints","endpoints"),("manual","unknown")])
def test_existing_telemetry_keys_reuse_composable_pictograms(kind, asset):
    assert visuals.hardware_identity(kind)["asset_key"] == "hardware." + asset
