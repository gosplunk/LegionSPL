"""The approved Gemma artwork stays family-scoped with an official fallback."""
import hashlib
import json
import struct
import zipfile
from copy import deepcopy
from unittest.mock import patch

import pytest

from scripts import model_library_metadata as metadata
from scripts import model_logo_catalog as logos


APPROVED_SHA256 = "437d85dc83a422d80324a97c44281db6d500a4a27989d77b05248bbf6e54a88c"


def test_gemma_exact_approved_pixels_and_family_scope():
    record = metadata.model_family_metadata("gemma")
    content = metadata.local_model_icon_path(record["logo_path"]).read_bytes()
    assert content == (logos.ROOT / "assets/model-logo-gaps-20261023/gemma.png").read_bytes()
    assert hashlib.sha256(content).hexdigest() == APPROVED_SHA256
    assert struct.unpack(">IIBB", content[16:26]) == (256, 256, 8, 6)
    assert record["icon_asset_key"] == "model.custom_gemma"
    assert record["icon_identity_level"] == "custom_family"
    assert record["icon_classification"] == "user-approved-ai-reinterpretation"
    assert record["icon_is_official"] is False
    assert record["publisher_id"] == "google_deepmind"
    assert record["parent_company_id"] == "google"
    for publisher in ("google", "google_deepmind"):
        assert metadata.model_publisher_metadata(publisher)["icon_asset_key"] != "model.custom_gemma"


@pytest.mark.parametrize("native", [
    "gemma3:4b", "gemma4:e4b-it-qat", "gemma4:31b-it-q4_K_M", "codegemma:2b",
    "embeddinggemma:300m", "google/gemma-3-4b-it", "hf.co/google/gemma-3-4b-it",
])
def test_recognized_gemma_variants_preserve_exact_id(native):
    record = metadata.model_library_metadata(native)
    assert record["model_id"] == native
    assert record["family"] == "gemma"
    assert record["icon_asset_key"] == "model.custom_gemma"


def test_gemma_missing_custom_asset_uses_unchanged_official_candidate():
    selected = metadata.model_family_metadata("gemma")
    original = metadata.local_model_icon_path
    with patch.object(metadata, "local_model_icon_path", side_effect=lambda path:
                      None if path == selected["logo_path"] else original(path)):
        fallback = metadata.model_family_metadata("gemma")
    assert fallback["icon_asset_key"] == "model.gemma"
    assert fallback["icon_identity_level"] == "official_family"
    assert fallback["logo_path"] == "/brand/models/gemma.svg"
    assert original(fallback["logo_path"]).is_file()


def test_gemini_is_unchanged_and_loose_matches_remain_neutral():
    catalog = deepcopy(metadata._catalog())
    gemini_before = metadata.model_family_metadata("gemini")
    catalog["families"]["gemma"]["custom_artwork_candidates"] = []
    with patch.object(metadata, "_catalog", return_value=catalog):
        assert metadata.model_family_metadata("gemini") == gemini_before
    assert gemini_before["icon_asset_key"] == "model.custom_gemini"
    for native in ("customer/gemma3:4b", "my-gemma3:4b", "gemma3-unverified:4b", "gemini"):
        assert metadata.model_library_metadata(native)["icon_asset_key"] != "model.custom_gemma"


def test_offline_gallery_includes_approval_and_original():
    records = logos.catalog_records()
    gemma = next(r for r in records["families"] if r["catalog_id"] == "gemma")
    assert gemma["icon_asset_key"] == "model.custom_gemma"
    assert any(r["asset_key"] == "model.gemma" for r in records["retained_source_artwork"])
    rendered = logos.gallery_html(records).decode()
    assert 'data-asset-key="model.gemma"' in rendered
    assert "identities/models/gemma.png" in rendered
    manifest = json.loads((logos.ROOT / logos.MANIFEST).read_text())
    approval = logos.ROOT / manifest["assets"]["model.custom_gemma"]["approval_manifest_file"]
    assert json.loads(approval.read_text())["assets"]["gemma.png"]["sha256"] == APPROVED_SHA256


def test_portable_export_keeps_custom_bytes_original_and_approval(tmp_path):
    out = tmp_path / "gemma-catalog.zip"
    logos.export_catalog(out)
    manifest = json.loads((logos.ROOT / logos.MANIFEST).read_text())
    custom = manifest["assets"]["model.custom_gemma"]
    with zipfile.ZipFile(out) as archive:
        assert hashlib.sha256(archive.read(custom["local_path"])).hexdigest() == APPROVED_SHA256
        assert archive.read(custom["approval_manifest_file"])
        assert archive.read(custom["notice_file"])
        assert archive.read(manifest["assets"]["model.gemma"]["local_path"])
