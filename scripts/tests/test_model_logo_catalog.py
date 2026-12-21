"""Offline catalog portability, completeness and asset/path protection."""
from __future__ import annotations

import copy
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

from scripts import model_logo_catalog as logos

SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#123456"/></svg>'


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    root = tmp_path / "project"
    def write(name, content):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    catalog = {"version": 1, "publishers": {"example": {"display_name": "Example Publisher", "parent_company_id": "parent", "source_url": "https://example.invalid/publisher"}, "parent": {"display_name": "Parent Company", "source_url": "https://example.invalid/parent"}},
               "families": {"unknown": {"display_name": "Unknown", "publisher": "", "logo_path": "/brand/models/unknown.svg"},
                            "not_installed": {"display_name": "Catalog <only>", "publisher": "Example Publisher", "publisher_id": "example", "parent_company_id": "parent", "source_url": "https://example.invalid/models", "logo_path": "/brand/models/unknown.svg"}},
               "aliases": {"org/Exact:Q4_K_M": {"family": "not_installed"}}, "rules": []}
    asset = {"local_path": "assets/legion/models/unknown.svg", "sha256": hashlib.sha256(SVG).hexdigest(), "dimensions": [64.0, 64.0], "byte_size": len(SVG), "classification": "fallback", "license_usage": "Original test artwork", "license_file": "assets/legion/identities/licenses/required.txt"}
    manifest = {"schema_version": 1, "assets": {"model.unknown": asset}}
    write(logos.CATALOG, json.dumps(catalog))
    write(logos.MANIFEST, json.dumps(manifest))
    write(logos.SOURCES, json.dumps({"assets": {"unknown.svg": {"license_file": "LICENSE-Example.txt", "notice_file": "NOTICE-Example.txt"}}}))
    write(asset["local_path"], SVG)
    write("assets/legion/identities/licenses/required.txt", "Conditional test terms; do not discard.")
    write("assets/legion/models/LICENSE-Example.txt", "Example license")
    write("assets/legion/models/NOTICE-Example.txt", "Required attribution")
    write("LICENSE", "Repository license")
    for filename in logos.DOCUMENTS:
        write(filename, "{}" if filename.endswith(".json") else "Offline identity documentation")
    for filename in logos.EVIDENCE:
        write(filename, "{}")
    for filename in logos.IMPLEMENTATION:
        write(filename, (logos.ROOT / filename).read_bytes())
    def family(key):
        return {**catalog["families"][key], "family": key, "icon_asset_key": "model.unknown", "icon_identity_level": "fallback", "icon_classification": "fallback", "icon_fallback_reason": "No reviewed reusable artwork", "icon_source_url": "https://example.invalid/source", "icon_license": "Original test artwork"}
    monkeypatch.setattr(logos.metadata, "model_family_metadata", family, raising=False)
    monkeypatch.setattr(logos.metadata, "model_library_metadata", lambda key, **_: {**family(catalog["aliases"][key]["family"]), "model_id": key})
    monkeypatch.setattr(logos.metadata, "model_publisher_metadata", lambda key: {
        **family("unknown"), **catalog["publishers"][key], "publisher_id": key,
        "publisher": catalog["publishers"][key]["display_name"],
        "icon_fallback_reason": "Publisher artwork permission has not been established.",
    })
    return root, catalog, manifest, write


@pytest.fixture
def custom_bundle(bundle, monkeypatch):
    root, catalog, manifest, write = bundle
    approval_path = "assets/legion/identities/licenses/approved-reinterpretations-manifest.json"
    notice_path = "assets/legion/identities/licenses/approved-reinterpretations-README.md"
    asset = {**manifest["assets"]["model.unknown"],
             "local_path": "assets/legion/models/custom.svg", "classification": logos.CUSTOM_ARTWORK,
             "family_id": "not_installed", "approved_by": "user", "is_official": False,
             "approved_source_sha256": hashlib.sha256(SVG).hexdigest(),
             "approval_manifest_file": approval_path, "approval_asset_name": "example.svg",
             "notice_file": notice_path,
             "license_usage": "User-approved unofficial AI reinterpretation; no publisher permission claimed."}
    manifest["assets"]["model.custom"] = asset
    catalog["families"]["not_installed"]["custom_artwork_candidates"] = ["model.custom"]
    write("assets/legion/models/custom.svg", SVG)
    write(approval_path, json.dumps({"assets": {"example.svg": {"sha256": asset["sha256"]}}}))
    write(notice_path, "User-approved unofficial AI-generated artwork, not official publisher assets.")
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    original = logos.metadata.model_family_metadata
    def resolve(key):
        record = original(key)
        if key == "not_installed":
            record.update(logo_path="/brand/models/custom.svg", icon_asset_key="model.custom",
                          icon_classification=logos.CUSTOM_ARTWORK, icon_identity_level="custom_family",
                          icon_is_official=False, icon_approved_by="user",
                          icon_artwork_origin="user-approved AI-generated reinterpretation",
                          icon_approved_source_sha256=asset["approved_source_sha256"],
                          icon_approval_manifest_file=approval_path, icon_notice_file=notice_path,
                          icon_official_artwork_gap="Official publisher artwork permission was not established.",
                          icon_official_artwork_review_url="https://example.invalid/artwork-review")
        return record
    monkeypatch.setattr(logos.metadata, "model_family_metadata", resolve)
    monkeypatch.setattr(logos.metadata, "model_library_metadata", lambda key, **_: {
        **resolve(catalog["aliases"][key]["family"]), "model_id": key,
    })
    return bundle


@pytest.fixture
def custom_publisher_bundle(custom_bundle, monkeypatch):
    root, catalog, manifest, write = custom_bundle
    asset = manifest["assets"]["model.custom"]
    asset.pop("family_id")
    asset.update(identity_scope="publisher", publisher_id="example")
    catalog["families"]["not_installed"].pop("custom_artwork_candidates")
    catalog["publishers"]["example"]["custom_artwork_candidates"] = ["model.custom"]
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    original_family = logos.metadata.model_family_metadata
    original_publisher = logos.metadata.model_publisher_metadata
    def family(key):
        record = original_family(key)
        if key == "not_installed": record["icon_identity_level"] = "custom_publisher"
        return record
    def publisher(key):
        record = original_publisher(key)
        if key == "example":
            source = family("not_installed")
            record.update({key: value for key, value in source.items() if key.startswith("icon_") or key == "logo_path"})
        return record
    monkeypatch.setattr(logos.metadata, "model_family_metadata", family)
    monkeypatch.setattr(logos.metadata, "model_publisher_metadata", publisher)
    monkeypatch.setattr(logos.metadata, "model_library_metadata", lambda key, **_: {
        **family(catalog["aliases"][key]["family"]), "model_id": key,
    })
    return custom_bundle


def test_custom_publisher_retains_publisher_identity_in_family_gallery_and_export(custom_publisher_bundle, tmp_path):
    root, _, _, _ = custom_publisher_bundle
    report = logos.validate_catalog(root)
    assert report["identity_level_counts"]["custom_publisher"] == 1
    assert report["publisher_identity_level_counts"]["custom_publisher"] == 1
    records = logos.catalog_records(root)
    publisher = next(item for item in records["publisher_identities"] if item["catalog_id"] == "example")
    assert publisher["icon_identity_level"] == "custom_publisher" and publisher["icon_is_official"] is False
    page = logos.gallery_html(records).decode()
    assert "custom publisher · unofficial AI reinterpretation" in page
    assert "Approved identity scope" in page
    assert "Official publisher artwork permission was not established." in page
    archive_path = tmp_path / "publisher.zip"
    logos.export_catalog(archive_path, root=root)
    with zipfile.ZipFile(archive_path) as archive:
        assert archive.read(publisher["icon_notice_file"])
        assert archive.read(publisher["icon_approval_manifest_file"])
        exported = json.loads(archive.read("provenance.json"))
        assert exported["aliases"][0]["icon_identity_level"] == "custom_publisher"
        assert exported["publishers"]["example"]["custom_artwork_candidates"] == ["model.custom"]


def test_superseded_official_artwork_remains_visible_in_appendix_and_portable_export(custom_publisher_bundle, tmp_path):
    root, catalog, manifest, write = custom_publisher_bundle
    official = {**manifest["assets"]["model.unknown"], "local_path": "assets/legion/models/official.svg",
                "classification": "official-publisher", "association": "Example official publisher",
                "source_url": "https://example.invalid/official-art",
                "notice_file": "assets/legion/identities/licenses/required.txt"}
    manifest["assets"]["model.official"] = official
    catalog["publishers"]["example"]["artwork_candidates"] = ["model.official"]
    write(official["local_path"], SVG)
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    records = logos.catalog_records(root)
    assert [item["asset_key"] for item in records["retained_source_artwork"]] == ["model.official"]
    publisher = next(record for record in records["publisher_identities"] if record["catalog_id"] == "example")
    assert publisher["icon_asset_key"] == "model.custom"
    html = logos.gallery_html(records).decode()
    assert html.count('<article ') == 4
    assert 'class="retained-artwork-item" data-asset-key="model.official"' in html
    assert 'src="assets/legion/models/official.svg"' in html
    assert "Retained source artwork" in html and official["source_url"] in html
    assert official["notice_file"] in html and official["license_usage"] in html
    out = tmp_path / "retained.zip"
    logos.export_catalog(out, root=root)
    with zipfile.ZipFile(out) as archive:
        assert archive.read(official["local_path"]) == SVG
        exported = json.loads(archive.read("provenance.json"))
        assert exported["retained_source_artwork"][0]["asset_key"] == "model.official"
        assert exported["publishers"]["example"]["artwork_candidates"] == ["model.official"]


@pytest.mark.parametrize("change,match", [
    ("family_candidate", "approved family scope"), ("other_publisher", "approved publisher scope"),
    ("dual_binding", "both family and publisher"), ("unknown_scope", "family or publisher identity scope"),
    ("unknown_publisher", "registered explicit publisher"), ("missing_proof", "approval manifest and notice"),
    ("wrong_hash", "approval manifest"), ("false_official", "unofficial status"),
])
def test_custom_publisher_scope_and_proof_fail_closed(custom_publisher_bundle, change, match):
    root, catalog, manifest, write = custom_publisher_bundle
    asset = manifest["assets"]["model.custom"]
    if change == "family_candidate": catalog["families"]["not_installed"]["custom_artwork_candidates"] = ["model.custom"]
    elif change == "other_publisher": catalog["publishers"]["parent"]["custom_artwork_candidates"] = ["model.custom"]
    elif change == "dual_binding": asset["family_id"] = "not_installed"
    elif change == "unknown_scope":
        asset["identity_scope"] = "parent"
        catalog["publishers"]["example"].pop("custom_artwork_candidates")
    elif change == "unknown_publisher":
        asset["publisher_id"] = "unregistered"
        catalog["publishers"]["example"].pop("custom_artwork_candidates")
    elif change == "missing_proof": asset.pop("approval_manifest_file")
    elif change == "wrong_hash": write(asset["approval_manifest_file"], json.dumps({"assets": {"example.svg": {"sha256": "0" * 64}}}))
    else: asset["is_official"] = True
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    with pytest.raises(ValueError, match=match): logos.validate_catalog(root)


def test_custom_publisher_is_not_implicitly_parent_artwork(custom_publisher_bundle):
    _, catalog, manifest, _ = custom_publisher_bundle
    catalog["publishers"]["child"] = {"parent_company_id": "example"}
    catalog["families"]["child_family"] = {"publisher_id": "child", "parent_company_id": "example"}
    for kind, key in (("publisher", "child"), ("family", "child_family")):
        neutral = {"record_kind": kind, "catalog_id": key, "icon_asset_key": "model.unknown", "icon_identity_level": "fallback"}
        logos._validate_resolution(catalog, manifest["assets"], neutral)
        with pytest.raises(ValueError, match="priority or identity level"):
            logos._validate_resolution(catalog, manifest["assets"], {
                **neutral, "icon_asset_key": "model.custom", "icon_identity_level": "custom_publisher",
            })


def test_official_family_precedes_custom_publisher(custom_publisher_bundle):
    _, catalog, manifest, _ = custom_publisher_bundle
    manifest["assets"]["model.official"] = {**manifest["assets"]["model.unknown"], "classification": "official-family"}
    catalog["families"]["not_installed"]["artwork_candidates"] = ["model.official"]
    family = {"record_kind": "family", "catalog_id": "not_installed", "icon_asset_key": "model.official", "icon_identity_level": "official_family"}
    logos._validate_resolution(catalog, manifest["assets"], family)
    with pytest.raises(ValueError, match="priority or identity level"):
        logos._validate_resolution(catalog, manifest["assets"], {**family, "icon_asset_key": "model.custom", "icon_identity_level": "custom_publisher"})


@pytest.fixture
def custom_parent_bundle(custom_publisher_bundle, monkeypatch):
    root, catalog, manifest, write = custom_publisher_bundle
    catalog["publishers"]["child"] = {
        "display_name": "Child Research", "source_url": "https://example.invalid/child",
        "parent_company_id": "example", "custom_parent_artwork_candidates": ["model.custom"],
    }
    catalog["families"]["not_installed"].update(
        publisher_id="child", parent_company_id="example", custom_parent_artwork_candidates=["model.custom"])
    write(logos.CATALOG, json.dumps(catalog))
    original_family = logos.metadata.model_family_metadata
    original_publisher = logos.metadata.model_publisher_metadata
    def family(key):
        result = original_family(key)
        if key == "not_installed":
            result.update(publisher_id="child", publisher="Child Research", parent_company_id="example",
                          icon_identity_level="custom_parent_company")
        return result
    def publisher(key):
        result = original_publisher(key)
        if key == "child":
            source = family("not_installed")
            result.update({key: value for key, value in source.items() if key.startswith("icon_") or key == "logo_path"})
        return result
    monkeypatch.setattr(logos.metadata, "model_family_metadata", family)
    monkeypatch.setattr(logos.metadata, "model_publisher_metadata", publisher)
    monkeypatch.setattr(logos.metadata, "model_library_metadata", lambda key, **_: {
        **family(catalog["aliases"][key]["family"]), "model_id": key,
    })
    return custom_publisher_bundle


def test_explicit_custom_parent_is_labeled_and_exported_without_falsifying_publisher(custom_parent_bundle, tmp_path):
    root, _, _, _ = custom_parent_bundle
    report = logos.validate_catalog(root)
    assert report["identity_level_counts"]["custom_parent_company"] == 1
    assert report["publisher_identity_level_counts"]["custom_parent_company"] == 1
    records = logos.catalog_records(root)
    family = next(item for item in records["families"] if item["catalog_id"] == "not_installed")
    assert family["publisher_id"] == "child" and family["parent_company_id"] == "example"
    html = logos.gallery_html(records).decode()
    assert "custom parent company · unofficial AI reinterpretation" in html
    assert "publisher (explicit parent company)" in html
    out = tmp_path / "parent.zip"
    logos.export_catalog(out, root=root)
    with zipfile.ZipFile(out) as archive:
        exported = json.loads(archive.read("provenance.json"))
        assert exported["aliases"][0]["icon_identity_level"] == "custom_parent_company"
        assert archive.read(family["icon_approval_manifest_file"])


@pytest.mark.parametrize("change", ["wrong_parent", "no_parent", "family_scoped_asset", "no_asset", "duplicate", "malformed"])
def test_explicit_custom_parent_scope_must_match_registered_parent(custom_parent_bundle, change):
    root, catalog, manifest, write = custom_parent_bundle
    subject = catalog["families"]["not_installed"]
    if change == "wrong_parent": subject["parent_company_id"] = "parent"
    elif change == "no_parent": subject.pop("parent_company_id")
    elif change == "family_scoped_asset": manifest["assets"]["model.custom"]["identity_scope"] = "family"
    elif change == "no_asset": subject["custom_parent_artwork_candidates"] = ["model.missing"]
    elif change == "duplicate": subject["custom_parent_artwork_candidates"] = ["model.custom", "model.custom"]
    else: subject["custom_parent_artwork_candidates"] = "model.custom"
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    with pytest.raises(ValueError, match="[Cc]ustom (parent|artwork)"):
        logos.validate_catalog(root)


def test_custom_parent_requires_each_consuming_entity_to_opt_in(custom_parent_bundle):
    root, catalog, _, write = custom_parent_bundle
    catalog["families"]["not_installed"].pop("custom_parent_artwork_candidates")
    write(logos.CATALOG, json.dumps(catalog))
    with pytest.raises(ValueError, match="approved identity scope"):
        logos.validate_catalog(root)


def test_custom_parent_follows_official_publisher_but_precedes_official_parent(custom_parent_bundle):
    _, catalog, manifest, _ = custom_parent_bundle
    for key in ("publisher.child", "publisher.example"):
        manifest["assets"][key] = {**manifest["assets"]["model.unknown"], "classification": "official-publisher"}
    catalog["publishers"]["example"]["artwork_candidates"] = ["publisher.example"]
    custom = {"record_kind": "family", "catalog_id": "not_installed", "icon_asset_key": "model.custom", "icon_identity_level": "custom_parent_company"}
    logos._validate_resolution(catalog, manifest["assets"], custom)
    catalog["publishers"]["child"]["artwork_candidates"] = ["publisher.child"]
    logos._validate_resolution(catalog, manifest["assets"], {**custom, "icon_asset_key": "publisher.child", "icon_identity_level": "publisher"})


def test_user_approved_custom_family_keeps_unofficial_identity_and_original_gap(custom_bundle, tmp_path):
    root, _, _, _ = custom_bundle
    report = logos.validate_catalog(root)
    assert report["identity_level_counts"]["custom_family"] == 1
    assert report["publisher_identity_level_counts"] == {"fallback": 2}
    records = logos.catalog_records(root)
    family = next(item for item in records["families"] if item["catalog_id"] == "not_installed")
    assert family["icon_is_official"] is False and family["icon_approved_by"] == "user"
    assert family["icon_official_artwork_gap"] == "Official publisher artwork permission was not established."
    page = logos.gallery_html(records).decode()
    assert "custom family · unofficial AI reinterpretation" in page
    assert "User approval does not establish publisher permission or endorsement." in page
    assert family["icon_official_artwork_gap"] in page
    out = tmp_path / "custom.zip"
    logos.export_catalog(out, root=root)
    with zipfile.ZipFile(out) as archive:
        assert archive.read(family["icon_approval_manifest_file"])
        assert archive.read(family["icon_notice_file"])
        assert archive.read(family["local_asset_path"]) == SVG
        assert json.loads(archive.read("provenance.json"))["aliases"][0]["icon_identity_level"] == "custom_family"


@pytest.mark.parametrize("change,match", [
    ("approval_user", "user approval"), ("official", "unofficial status"),
    ("source_hash", "approved source SHA256"), ("wrong_source_hash", "approved source SHA256"),
    ("approval_hash", "approval manifest"), ("missing_manifest", "approval manifest and notice"),
    ("missing_notice", "approval manifest and notice"), ("wrong_family", "explicitly approved family"),
    ("approval_secret", "outside reviewed notice locations"), ("asset_filename", "exact approved asset filename"),
    ("publisher_scope", "explicitly approved publisher scope"), ("official_candidate", "reviewed official classification"),
    ("unapproved_candidate", "user-approved reinterpretation classification"),
])
def test_unapproved_or_wrongly_scoped_custom_artwork_is_blocked(custom_bundle, change, match):
    root, catalog, manifest, write = custom_bundle
    asset = manifest["assets"]["model.custom"]
    if change == "approval_user": asset["approved_by"] = "publisher"
    elif change == "official": asset["is_official"] = True
    elif change == "source_hash": asset["approved_source_sha256"] = ""
    elif change == "wrong_source_hash": asset["approved_source_sha256"] = "0" * 64
    elif change == "approval_hash":
        write(asset["approval_manifest_file"], json.dumps({"assets": {"example.svg": {"sha256": "0" * 64}}}))
    elif change == "missing_manifest": asset.pop("approval_manifest_file")
    elif change == "missing_notice": asset.pop("notice_file")
    elif change == "wrong_family": asset["family_id"] = "unknown"
    elif change == "approval_secret":
        write("config/ui.env", "DO_NOT_EXPORT")
        asset["approval_manifest_file"] = "config/ui.env"
    elif change == "asset_filename": asset["approval_asset_name"] = "../example.svg"
    elif change == "publisher_scope": catalog["publishers"]["example"]["custom_artwork_candidates"] = ["model.custom"]
    elif change == "official_candidate": catalog["families"]["not_installed"]["artwork_candidates"] = ["model.custom"]
    else: catalog["families"]["not_installed"]["custom_artwork_candidates"] = ["model.unknown"]
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    with pytest.raises(ValueError, match=match):
        logos.validate_catalog(root)


def test_custom_precedes_official_but_cannot_spread_to_publisher_or_other_family(custom_bundle):
    _, catalog, manifest, _ = custom_bundle
    manifest["assets"]["model.official"] = {**manifest["assets"]["model.unknown"], "classification": "official-family"}
    catalog["families"]["not_installed"]["artwork_candidates"] = ["model.official"]
    custom = {"record_kind": "family", "catalog_id": "not_installed", "icon_asset_key": "model.custom",
              "icon_identity_level": "custom_family"}
    logos._validate_resolution(catalog, manifest["assets"], custom)
    with pytest.raises(ValueError, match="priority or identity level"):
        logos._validate_resolution(catalog, manifest["assets"], {**custom, "icon_asset_key": "model.official", "icon_identity_level": "official_family"})
    catalog["families"]["not_installed"].pop("custom_artwork_candidates")
    logos._validate_resolution(catalog, manifest["assets"], {**custom, "icon_asset_key": "model.official", "icon_identity_level": "official_family"})
    for kind, key in (("publisher", "example"), ("family", "unknown")):
        logos._validate_resolution(catalog, manifest["assets"], {"record_kind": kind, "catalog_id": key,
                                  "icon_asset_key": "model.unknown", "icon_identity_level": "fallback"})


@pytest.mark.parametrize("approval", [[], {"assets": []}, {"assets": {"example.svg": "not a reviewed hash entry"}}])
def test_custom_approval_manifest_structure_is_validated(custom_bundle, approval):
    root, _, manifest, write = custom_bundle
    write(manifest["assets"]["model.custom"]["approval_manifest_file"], json.dumps(approval))
    with pytest.raises(ValueError, match="approval manifest"):
        logos.validate_catalog(root)


@pytest.mark.parametrize("field,value", [("icon_identity_level", "official_family"), ("icon_is_official", True), ("icon_approved_by", "publisher")])
def test_custom_resolver_cannot_misrepresent_approval_as_official(custom_bundle, monkeypatch, field, value):
    root, _, _, _ = custom_bundle
    original = logos.metadata.model_family_metadata
    monkeypatch.setattr(logos.metadata, "model_family_metadata", lambda key: {
        **original(key), **({field: value} if key == "not_installed" else {})
    })
    with pytest.raises(ValueError, match="Custom (artwork|resolver)"):
        logos.validate_catalog(root)


def test_all_families_include_not_installed_and_future_parent_metadata(bundle):
    root, _, _, _ = bundle
    records = logos.catalog_records(root)
    assert {item["catalog_id"] for item in records["families"]} == {"unknown", "not_installed"}
    item = next(item for item in records["families"] if item["catalog_id"] == "not_installed")
    assert item["parent_company_id"] == "parent"
    assert records["publishers"]["example"]["parent_company_id"] == "parent"
    assert {item["catalog_id"] for item in records["publisher_identities"]} == {"example", "parent"}
    assert all(item["record_kind"] == "publisher" for item in records["publisher_identities"])
    assert records["aliases"][0]["model_id"] == "org/Exact:Q4_K_M"
    assert records["catalog_only"] is True
    assert logos.validate_catalog(root)["network_requests"] == 0


@pytest.mark.parametrize("mutation,match", [
    ("missing", "Missing bundled file"), ("hash", "hash"),
    ("dimensions", "dimensions"), ("unsafe_svg", "SVG element"),
    ("notice", "Missing bundled file"), ("unregistered_family", "not registered"),
])
def test_bad_assets_and_required_notices_fail_closed(bundle, mutation, match):
    root, catalog, manifest, write = bundle
    record = manifest["assets"]["model.unknown"]
    if mutation == "missing":
        (root / record["local_path"]).unlink()
    elif mutation == "hash":
        record["sha256"] = "0" * 64
    elif mutation == "dimensions":
        record["dimensions"] = [1, 1]
    elif mutation == "unsafe_svg":
        write(record["local_path"], SVG.replace(b"<rect", b"<script/><rect"))
    elif mutation == "notice":
        (root / "assets/legion/models/NOTICE-Example.txt").unlink()
    else:
        catalog["families"]["not_installed"]["logo_path"] = "https://external.invalid/image.svg"
        write(logos.CATALOG, json.dumps(catalog))
    write(logos.MANIFEST, json.dumps(manifest))
    with pytest.raises(ValueError, match=match):
        logos.validate_catalog(root)


@pytest.mark.parametrize("path", ["/etc/passwd", "../outside.svg", "assets/legion/../../config/ui.env", "assets\\legion\\models\\logo.svg", "assets//legion/logo.svg"])
def test_manifest_path_cannot_read_unrelated_files(bundle, path):
    root, _, manifest, write = bundle
    manifest["assets"]["model.unknown"]["local_path"] = path
    write(logos.MANIFEST, json.dumps(manifest))
    with pytest.raises(ValueError):
        logos.validate_catalog(root)


def test_symlink_asset_is_rejected_even_if_target_stays_inside_root(bundle):
    root, _, manifest, write = bundle
    path = root / manifest["assets"]["model.unknown"]["local_path"]
    path.unlink()
    write("config/private.svg", SVG)
    path.symlink_to(root / "config/private.svg")
    with pytest.raises(ValueError, match="symlinks"):
        logos.validate_catalog(root)


@pytest.mark.parametrize("field", ["license_file", "notice_file", "terms_file"])
@pytest.mark.parametrize("path", ["config/ui.env", ".git/config", "output/private.txt", "README.md", "/etc/passwd"])
def test_manifest_notice_cannot_export_unrelated_files(bundle, tmp_path, field, path):
    root, _, manifest, write = bundle
    if not path.startswith("/"):
        write(path, "PRIVATE_DO_NOT_EXPORT")
    manifest["assets"]["model.unknown"][field] = path
    write(logos.MANIFEST, json.dumps(manifest))
    out = tmp_path / "unsafe.zip"
    with pytest.raises(ValueError, match="outside reviewed notice locations"):
        logos.validate_catalog(root)
    with pytest.raises(ValueError, match="outside reviewed notice locations"):
        logos.export_catalog(out, root=root)
    assert not out.exists()


def test_root_license_and_notice_are_permitted_artwork_notices(bundle):
    root, _, manifest, write = bundle
    write("NOTICE", "Reviewed repository attribution")
    manifest["assets"]["model.unknown"].update(license_file="LICENSE", notice_file="NOTICE")
    write(logos.MANIFEST, json.dumps(manifest))
    files = logos.bundle_files(root)
    assert files["LICENSE"] == b"Repository license"
    assert files["NOTICE"] == b"Reviewed repository attribution"


def test_gallery_has_only_local_image_links_and_escaped_metadata(bundle, tmp_path):
    root, _, _, _ = bundle
    out = tmp_path / "gallery"
    logos.write_gallery(out, root=root)
    class Images(HTMLParser):
        def __init__(self):
            super().__init__(); self.sources = []
        def handle_starttag(self, tag, attrs):
            if tag in {"img", "script", "link", "iframe"}:
                self.sources.extend(value for key, value in attrs if key in {"src", "href"})
    text = (out / "index.html").read_text()
    parser = Images(); parser.feed(text)
    assert parser.sources == ["assets/legion/models/unknown.svg"] * 4
    assert text.count('data-kind="family"') == 2
    assert text.count('data-kind="publisher"') == 2
    assert "Publishers &amp; parent companies" in text or "Publishers & parent companies" in text
    assert "2 families · 2 publishers/parents" in text
    assert "Catalog &lt;only&gt;" in text
    assert "https://example.invalid/source" in text  # provenance text is retained
    assert all((out / name).is_file() for name in parser.sources)
    assert "No reviewed reusable artwork" in text


def test_export_is_deterministic_complete_and_does_not_contain_runtime_state(bundle, tmp_path):
    root, _, manifest, write = bundle
    write("config/ui.env", "PRIVATE_DO_NOT_EXPORT")
    first, second = tmp_path / "first.zip", tmp_path / "second.zip"
    report = logos.export_catalog(first, root=root)
    logos.export_catalog(second, root=root)
    assert first.read_bytes() == second.read_bytes()
    assert hashlib.sha256(first.read_bytes()).hexdigest() == report["sha256"]
    with zipfile.ZipFile(first) as archive:
        names = archive.namelist()
        assert names == sorted(names)
        required = {logos.CATALOG, logos.MANIFEST, logos.SOURCES, *logos.IMPLEMENTATION, *logos.DOCUMENTS, *logos.EVIDENCE,
                    "LICENSE", "provenance.json", "index.html", "BUNDLE-README.txt", "scripts/__init__.py",
                    "assets/legion/identities/licenses/required.txt", "assets/legion/models/LICENSE-Example.txt",
                    "assets/legion/models/NOTICE-Example.txt"}
        assert required <= set(names)
        assert all(item["local_path"] in names for item in manifest["assets"].values())
        assert all(not name.startswith("config/") and ".." not in Path(name).parts for name in names)
        assert b"PRIVATE_DO_NOT_EXPORT" not in b"".join(archive.read(name) for name in names)
        assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in archive.infolist())
        provenance = json.loads(archive.read("provenance.json"))
        assert len(provenance["families"]) == 2 and len(provenance["publisher_identities"]) == 2
        assert provenance["publishers"]["example"]["parent_company_id"] == "parent"


def test_dry_run_writes_nothing_and_gallery_is_idempotent(bundle, tmp_path):
    root, _, _, _ = bundle
    gallery, archive = tmp_path / "gallery", tmp_path / "export.zip"
    logos.write_gallery(gallery, root=root, dry_run=True)
    logos.export_catalog(archive, root=root, dry_run=True)
    assert not gallery.exists() and not archive.exists()
    logos.write_gallery(gallery, root=root)
    before = {path.relative_to(gallery): (path.read_bytes(), path.stat().st_mtime_ns) for path in gallery.rglob("*") if path.is_file()}
    logos.write_gallery(gallery, root=root)
    after = {path.relative_to(gallery): (path.read_bytes(), path.stat().st_mtime_ns) for path in gallery.rglob("*") if path.is_file()}
    assert before == after


def test_export_refuses_source_and_configuration_destinations(bundle):
    root, _, _, _ = bundle
    for name in ("assets/overwrite.zip", "scripts/overwrite.zip", "config/overwrite.zip"):
        with pytest.raises(ValueError, match="Output may not"):
            logos.export_catalog(root / name, root=root)


def test_existing_output_symlink_cannot_redirect_gallery_writes(bundle, tmp_path):
    root, _, _, _ = bundle
    gallery = tmp_path / "gallery"
    gallery.mkdir()
    (gallery / "assets").symlink_to(root / "assets", target_is_directory=True)
    with pytest.raises(ValueError, match="escapes"):
        logos.write_gallery(gallery, root=root)


def test_real_export_runs_shared_resolver_without_source_checkout_imports(tmp_path):
    """The distributable works in isolated Python, not via the caller's PYTHONPATH."""
    archive_path = tmp_path / "catalog.zip"
    logos.export_catalog(archive_path)
    extracted = tmp_path / "extracted"
    with zipfile.ZipFile(archive_path) as archive:
        archive.extractall(extracted)
    result = subprocess.run(
        [sys.executable, "-I", "scripts/model_logo_catalog.py", "validate"],
        cwd=extracted, capture_output=True, text=True, timeout=20, check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["ok"] is True and report["family_count"] > 0 and report["publisher_count"] > 0
    assert report["network_requests"] == 0 and report["runtime_configuration_read"] is False


@pytest.mark.parametrize("problem,match", [
    ("publisher", "publisher_id"), ("parent", "parent_company_id"),
    ("cycle", "cycle"), ("candidate_missing", "Unknown artwork candidate"),
    ("candidate_duplicate", "Duplicate artwork candidate"),
    ("candidate_unreviewed", "reviewed official"),
])
def test_broken_publisher_relationships_and_candidates_are_rejected(bundle, problem, match):
    root, catalog, _, write = bundle
    family = catalog["families"]["not_installed"]
    if problem == "publisher":
        family["publisher_id"] = "unregistered"
    elif problem == "parent":
        family["parent_company_id"] = "unregistered"
    elif problem == "cycle":
        catalog["publishers"]["parent"]["parent_company_id"] = "example"
    elif problem == "candidate_missing":
        family["artwork_candidates"] = ["model.not_registered"]
    elif problem == "candidate_duplicate":
        family["artwork_candidates"] = ["model.unknown", "model.unknown"]
    else:
        family["artwork_candidates"] = ["model.unknown"]
    write(logos.CATALOG, json.dumps(catalog))
    with pytest.raises(ValueError, match=match):
        logos.validate_catalog(root)


def test_validator_checks_shared_resolver_priority_not_just_asset_existence(bundle):
    root, catalog, manifest, write = bundle
    manifest["assets"]["model.specific"] = {
        **manifest["assets"]["model.unknown"], "local_path": "assets/legion/models/specific.svg",
        "classification": "official-family",
    }
    catalog["families"]["not_installed"]["artwork_candidates"] = ["model.specific"]
    write("assets/legion/models/specific.svg", SVG)
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    # The fixture's resolver deliberately keeps returning its old neutral result.
    with pytest.raises(ValueError, match="priority or identity level"):
        logos.validate_catalog(root)


def test_export_cannot_overwrite_repository_license(bundle):
    root, _, _, _ = bundle
    before = (root / "LICENSE").read_bytes()
    with pytest.raises(ValueError, match="zip filename"):
        logos.export_catalog(root / "LICENSE", root=root)
    assert (root / "LICENSE").read_bytes() == before


def test_publisher_own_artwork_priority_is_audited(bundle):
    root, catalog, manifest, write = bundle
    manifest["assets"]["publisher.example"] = {
        **manifest["assets"]["model.unknown"], "local_path": "assets/legion/models/publisher.svg",
        "classification": "official-publisher",
    }
    catalog["publishers"]["example"]["artwork_candidates"] = ["publisher.example"]
    write("assets/legion/models/publisher.svg", SVG)
    write(logos.CATALOG, json.dumps(catalog)); write(logos.MANIFEST, json.dumps(manifest))
    record = {"catalog_id": "example", "record_kind": "publisher", "icon_asset_key": "publisher.example",
              "icon_identity_level": "publisher"}
    logos._validate_resolution(catalog, manifest["assets"], record)
    record["icon_identity_level"] = "official_family"
    with pytest.raises(ValueError, match="priority or identity level"):
        logos._validate_resolution(catalog, manifest["assets"], record)
    # The fixture deliberately returns neutral art rather than the declared publisher art.
    with pytest.raises(ValueError, match="priority or identity level"):
        logos.validate_catalog(root)


@pytest.mark.parametrize("field,value,match", [
    ("source_url", "", "authoritative source"),
    ("icon_fallback_reason", "", "specific fallback"),
])
def test_standalone_publishers_need_source_and_specific_fallback(bundle, monkeypatch, field, value, match):
    root, _, _, _ = bundle
    original = logos.metadata.model_publisher_metadata
    monkeypatch.setattr(logos.metadata, "model_publisher_metadata", lambda key: {
        **original(key), **({field: value} if key == "parent" else {})
    })
    with pytest.raises(ValueError, match=match):
        logos.validate_catalog(root)


def test_declared_parent_artwork_is_audited_without_borrowing_family_marks(bundle):
    _, catalog, manifest, _ = bundle
    catalog["publishers"]["parent"]["artwork_candidates"] = ["publisher.parent"]
    manifest["assets"]["publisher.parent"] = {
        **manifest["assets"]["model.unknown"], "classification": "official-publisher",
    }
    record = {"catalog_id": "example", "record_kind": "publisher", "icon_asset_key": "publisher.parent",
              "icon_identity_level": "parent_company"}
    logos._validate_resolution(catalog, manifest["assets"], record)
    record["icon_identity_level"] = "publisher"
    with pytest.raises(ValueError, match="priority or identity level"):
        logos._validate_resolution(catalog, manifest["assets"], record)


@pytest.mark.parametrize("field,value,match", [
    ("source_url", "", "authoritative source"),
    ("icon_fallback_reason", "", "specific fallback"),
    ("icon_fallback_reason", "No verified reusable artwork or established identity.", "specific fallback"),
])
def test_recognized_family_requires_source_and_specific_fallback(bundle, monkeypatch, field, value, match):
    root, _, _, _ = bundle
    original = logos.metadata.model_family_metadata
    monkeypatch.setattr(logos.metadata, "model_family_metadata", lambda key: {
        **original(key), **({field: value} if key == "not_installed" else {})
    })
    with pytest.raises(ValueError, match=match):
        logos.validate_catalog(root)


def test_linked_gallery_uses_shared_local_assets_and_writes_only_two_files(bundle):
    root, _, _, _ = bundle
    before = {path.relative_to(root): (path.read_bytes(), path.stat().st_mtime_ns)
              for path in root.rglob("*") if path.is_file()}
    out = root / "docs/reference/model-logo-catalog"
    report = logos.write_gallery(out, root=root, link_existing_assets=True)
    assert report["files"] == 2 and report["linked_assets"] is True
    assert {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()} == {"index.html", "provenance.json"}
    text = (out / "index.html").read_text()
    class Links(HTMLParser):
        def __init__(self):
            super().__init__(); self.images = []; self.links = []
        def handle_starttag(self, tag, attrs):
            for key, value in attrs:
                if tag == "img" and key == "src": self.images.append(value)
                if tag == "a" and key == "href": self.links.append(value)
    links = Links(); links.feed(text)
    assert links.images == ["../../../assets/legion/models/unknown.svg"] * 4
    assert "../../model-logo-catalog.md" in links.links
    assert all((out / value).is_file() for value in links.images + links.links)
    assert all(not value.startswith(("http:", "https:", "//")) for value in links.images + links.links)
    assert all((root / name).read_bytes() == content and (root / name).stat().st_mtime_ns == stamp
               for name, (content, stamp) in before.items())
    provenance = json.loads((out / "provenance.json").read_text())
    assert provenance["asset_base_relative_to_gallery"] == "../../.."
    assert provenance["aliases"][0]["model_id"] == "org/Exact:Q4_K_M"


def test_linked_gallery_dry_run_and_output_guards(bundle, tmp_path):
    root, _, _, _ = bundle
    out = tmp_path / "reference"
    report = logos.write_gallery(out, root=root, dry_run=True, link_existing_assets=True)
    assert report["files"] == 2 and not out.exists()
    with pytest.raises(ValueError, match="Output may not"):
        logos.write_gallery(root / "assets/reference", root=root, link_existing_assets=True)
    out.mkdir()
    (out / "index.html").symlink_to(root / "LICENSE")
    with pytest.raises(ValueError, match="escapes"):
        logos.write_gallery(out, root=root, link_existing_assets=True)
    assert (root / "LICENSE").read_text() == "Repository license"


def test_link_existing_assets_is_not_silently_ignored_by_export(tmp_path):
    with pytest.raises(SystemExit) as error:
        logos.main(["export", "--out", str(tmp_path / "unused.zip"), "--link-existing-assets"])
    assert error.value.code == 2
    assert not (tmp_path / "unused.zip").exists()


def test_checked_in_reference_covers_every_bundled_model_identity_asset():
    """Art is selected or visibly retained as an official source-art alternative."""
    records = logos.catalog_records()
    identities = records["families"] + records["publisher_identities"]
    represented = {record["icon_asset_key"] for record in identities}
    manifest = json.loads((logos.ROOT / logos.MANIFEST).read_text())
    retained_official = {asset["asset_key"] for asset in records["retained_source_artwork"]}
    for key in retained_official:
        asset = manifest["assets"][key]
        assert asset["classification"] in {"official-family", "official-publisher", "official-parent-company"}
        assert logos._safe_file(logos.ROOT, asset["local_path"]).is_file()
    assert {key for key in manifest["assets"] if key.startswith("model.")} <= represented | retained_official
    assert represented.isdisjoint(retained_official)
    openai = next(record for record in identities if record["record_kind"] == "publisher" and record["catalog_id"] == "openai")
    assert openai["icon_asset_key"] == "model.custom_openai"
    assert "model.openai" in openai["artwork_candidates"] and "model.openai" in retained_official
    granite = next(record for record in identities if record["record_kind"] == "family" and record["catalog_id"] == "granite")
    assert "model.granite" in granite["artwork_candidates"] and "model.granite" in retained_official
    assert "model.custom_granite" in represented
    rendered = logos.gallery_html(records).decode()
    assert 'data-asset-key="model.granite"' in rendered
    assert 'data-asset-key="model.openai"' in rendered
    assert manifest["assets"]["model.openai"]["local_path"] in rendered
