"""Discovery metadata cannot manufacture installation, lineage, or compatibility."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import model_library_metadata as metadata
from scripts import refresh_model_identities as refresh


def fixture_listing():
    return [{"id": f"publisher/model-{rank}", "author": "publisher", "private": False,
             "downloads": 1000 - rank, "pipeline_tag": "text-generation" if rank % 2 else "image-classification",
             "cardData": {"license": "apache-2.0"}, "config": {"model_type": "test_architecture"}}
            for rank in range(100)]


def provenance():
    return {"url": refresh.API_URL, "retrieved_at": "2026-10-21T00:00:00Z", "response_sha256": "f" * 64}


class ModelIdentityCatalogTests(unittest.TestCase):
    def tearDown(self):
        metadata._snapshot.cache_clear()
        metadata._catalog.cache_clear()

    def test_live_snapshot_is_exact_public_top100_not_chat_filtered(self):
        snapshot = json.loads(metadata.SNAPSHOT_PATH.read_text())
        self.assertEqual(snapshot["record_count"], 100)
        self.assertEqual(snapshot["query"], refresh.QUERY)
        self.assertFalse(snapshot["filters"]["chat_only"])
        self.assertEqual(len({r["repository_id"] for r in snapshot["records"]}), 100)
        self.assertEqual([r["rank"] for r in snapshot["records"]], list(range(1, 101)))
        self.assertTrue(any(r.get("pipeline_tag") != "text-generation" for r in snapshot["records"]))
        self.assertEqual(snapshot["query"]["sort"], "downloads")
        self.assertEqual(snapshot["query"]["direction"], "-1")
        downloads = [r["downloads"] for r in snapshot["records"]]
        self.assertEqual(downloads, sorted(downloads, reverse=True))
        for record in snapshot["records"]:
            with self.subTest(repository=record["repository_id"]):
                self.assertTrue(record["catalog_only"])
                self.assertFalse(record["recommendation_eligible"])
                self.assertEqual(record["installation_state"], "not_checked")
                self.assertEqual(record["compatibility_state"], "not_qualified")
                self.assertTrue(metadata.local_model_icon_path(record["logo_path"]).is_file())
                if record["icon_identity_level"] == "fallback":
                    self.assertTrue(record["icon_fallback_reason"])

    def test_publisher_artwork_uses_exact_namespace_and_keeps_project_distinct_from_architecture(self):
        known = metadata.model_library_metadata("sentence-transformers/all-MiniLM-L6-v2")
        collision = metadata.model_library_metadata("unknown/sentence-transformers-all-MiniLM-L6-v2")
        self.assertEqual(known["icon_identity_level"], "publisher")
        self.assertEqual(known["publisher"], "sentence-transformers")
        self.assertEqual(known["family"], "bert")
        self.assertEqual(known["icon_asset_key"], "model.sentence_transformers")
        self.assertEqual(collision["icon_identity_level"], "fallback")
        self.assertIsNone(metadata.local_model_icon_path("https://external.example/logo.svg"))
        self.assertIsNone(metadata.local_model_icon_path("/assets/legion/identities/../../../config/ui.env"))

    def test_current_aliases_have_local_icons_and_never_rewrite_native_ids(self):
        catalog = json.loads(metadata.CATALOG_PATH.read_text())
        for native_id in catalog["aliases"]:
            with self.subTest(native_id=native_id):
                result = metadata.model_library_metadata(native_id)
                self.assertEqual(result["model_id"], native_id)
                self.assertTrue(metadata.local_model_icon_path(result["logo_path"]).is_file())
                self.assertIn(result["icon_identity_level"], {"official_family", "publisher", "custom_family", "custom_publisher", "custom_parent_company", "fallback"})
        known = metadata.model_library_metadata("google/gemma-4-26B-A4B-it")
        unknown = metadata.model_library_metadata("custom/google/gemma-4-26B-A4B-it")
        self.assertNotEqual(known["family"], "unknown")
        self.assertEqual(unknown["family"], "unknown")
        self.assertEqual(metadata.model_library_metadata("Qwen/Qwen3-0.6B")["publisher"], "Qwen Team")
        self.assertEqual(metadata.model_library_metadata("someone/Qwen3-0.6B")["publisher"], "")

    def test_bounded_offline_catalog_search_pagination_and_mutation_isolation(self):
        page = metadata.imported_model_catalog(page_size=500)
        self.assertEqual(len(page["records"]), 48)
        self.assertEqual(page["catalog_total"], 100)
        self.assertEqual(page["pages"], 3)
        task = page["tasks"][0]
        filtered = metadata.imported_model_catalog(task=task, page_size=1)
        self.assertTrue(all(r["pipeline_tag"] == task for r in filtered["records"]))
        self.assertEqual(metadata.imported_model_catalog(query="no-such-repository-example")["records"], [])
        first = metadata.imported_model_catalog(page_size=1)["records"][0]["repository_id"]
        page["records"][0]["repository_id"] = "mutated"
        self.assertEqual(metadata.imported_model_catalog(page_size=1)["records"][0]["repository_id"], first)
        with patch("urllib.request.urlopen", side_effect=AssertionError("network disabled")):
            self.assertEqual(metadata.imported_model_catalog()["catalog_total"], 100)

    def test_snapshot_validation_rejects_incomplete_private_duplicate_or_unsorted(self):
        listing = fixture_listing()
        for invalid in (listing[:99], listing + [listing[0]], [{**listing[0], "private": True}] + listing[1:],
                        [listing[0], listing[0]] + listing[2:], list(reversed(listing))):
            with self.subTest(first_id=invalid[0]["id"]):
                with self.assertRaises(ValueError):
                    refresh.make_snapshot(invalid, provenance())

    def test_upstream_license_never_licenses_a_logo_or_implies_compatibility(self):
        snapshot = refresh.make_snapshot(fixture_listing(), provenance())
        for record in snapshot["records"]:
            self.assertEqual(record["license"], "apache-2.0")
            self.assertEqual(record["icon_identity_level"], "fallback")
            self.assertIn("not verified", record["icon_fallback_reason"])
            self.assertEqual(record["logo_path"], "/brand/models/unknown.svg")

    def test_lineage_comes_from_explicit_model_card_not_loose_names(self):
        listing = fixture_listing()
        listing[0].update(id="converter/customer-model", author="converter",
                          cardData={"base_model": "google/gemma-3-4b-it"})
        listing[1].update(id="unrelated/my-gemma-model", author="unrelated")
        snapshot = refresh.make_snapshot(listing, provenance())
        derived, unrelated = snapshot["records"][:2]
        self.assertEqual(derived["family"], "gemma")
        self.assertEqual(derived["publisher"], "converter")
        self.assertEqual(derived["converter"], "")
        self.assertEqual(derived["derivative_publisher"], "converter")
        self.assertEqual(derived["derivation_kind"], "declared_lineage")
        self.assertTrue(derived["is_derived"])
        self.assertEqual(unrelated["icon_identity_level"], "fallback")

    def test_cached_refresh_is_idempotent_and_dry_run_preserves_snapshot_and_curated(self):
        listing = fixture_listing()
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "cache"
            cache.mkdir()
            cache_file = cache / (hashlib.sha256(refresh.API_URL.encode()).hexdigest() + ".json")
            cache_file.write_text(json.dumps({**provenance(), "response": listing}))
            response, evidence = refresh.fetch_listing(cache, offline=True)
            snapshot = refresh.make_snapshot(response, evidence)
            self.assertEqual(snapshot, refresh.make_snapshot(*refresh.fetch_listing(cache, offline=True)))
            target = Path(directory) / "snapshot.json"
            target.write_text(json.dumps(snapshot))
            curated_before = metadata.CATALOG_PATH.read_bytes()
            before = target.read_bytes()
            with patch.object(refresh, "SNAPSHOT_PATH", target):
                self.assertEqual(refresh.main(["--offline", "--dry-run", "--cache-dir", str(cache)]), 0)
                self.assertEqual(target.read_bytes(), before)
                self.assertEqual(refresh.main(["--offline", "--cache-dir", str(cache)]), 0)
                self.assertEqual(target.read_bytes(), before)
            self.assertEqual(metadata.CATALOG_PATH.read_bytes(), curated_before)

    def test_http_auth_failure_is_not_retried_and_transient_retries_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            error = HTTPError(refresh.API_URL, 401, "unauthorized", {}, None)
            with patch.object(refresh, "urlopen", side_effect=error) as request, patch.object(refresh.time, "sleep"):
                with self.assertRaises(HTTPError):
                    refresh.fetch_listing(Path(directory))
                self.assertEqual(request.call_count, 1)
            error = HTTPError(refresh.API_URL, 429, "rate limited", {"Retry-After": "1"}, None)
            with patch.object(refresh, "urlopen", side_effect=error) as request, patch.object(refresh.time, "sleep") as sleep:
                with self.assertRaises(HTTPError):
                    refresh.fetch_listing(Path(directory))
                self.assertEqual(request.call_count, 3)
                self.assertEqual(sleep.call_count, 2)

    def test_unrecognized_identifiers_are_not_claimed_to_be_custom_models(self):
        for model_id in ("new-publisher/official-release", "hf.co/converter/unreviewed-GGUF:Q4_K_M",
                         "granite4.2:8b", "local-name:latest"):
            with self.subTest(model_id=model_id):
                result = metadata.model_library_metadata(model_id)
                self.assertFalse(result["is_custom"])
                self.assertFalse(result["is_derived"])
        catalog = deepcopy(metadata._catalog())
        catalog["aliases"]["explicitly-custom:latest"] = {"family": "unknown", "provenance": "local_custom"}
        with patch.object(metadata, "_catalog", return_value=catalog):
            self.assertTrue(metadata.model_library_metadata("explicitly-custom:latest")["is_custom"])

    def test_observed_library_coverage_keeps_inventory_separate_from_identity(self):
        report_path = metadata.CATALOG_PATH.parents[3] / "docs" / "inference-identity-catalog-coverage.json"
        report = json.loads(report_path.read_text())
        self.assertEqual(sum(r["discovered"] for r in report["records"]), report["installed_or_discovered_count"])
        self.assertEqual(sum(r["saved_library_entry"] for r in report["records"]), report["saved_library_entry_count"])
        for record in report["records"]:
            with self.subTest(model_id=record["model_id"]):
                resolved = metadata.model_library_metadata(record["model_id"])
                self.assertEqual(resolved["model_id"], record["model_id"])
                self.assertTrue(metadata.local_model_icon_path(resolved["logo_path"]).is_file())
                self.assertFalse(resolved["is_custom"])
                if record["icon_identity_level"] == "fallback":
                    self.assertTrue(record["fallback_reason"])
        foundation = metadata.model_library_metadata("hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF:latest")
        self.assertEqual(foundation["publisher"], "Cisco Foundation AI")
        self.assertEqual(foundation["icon_identity_level"], "publisher")
        self.assertFalse(metadata.model_library_metadata("granite4.2:8b")["is_custom"])
        self.assertEqual(metadata.model_library_metadata("ornith35b:latest")["family"], "ornith")
        self.assertEqual(metadata.model_library_metadata("qwen3827b:latest")["family"], "qwen")

    def test_missing_imported_asset_replaces_all_logo_provenance_consistently(self):
        fake = {"records": [{"repository_id": "custom/public-repository", "logo_path": "/brand/models/absent.svg",
                             "icon_asset_key": "model.absent", "icon_identity_level": "official_family", "icon_sha256": "stale"}]}
        with patch.object(metadata, "_snapshot", return_value=fake):
            resolved = metadata.model_library_metadata("custom/public-repository")
        fallback = metadata.model_library_metadata("", include_imported=False)
        self.assertEqual(resolved["logo_path"], fallback["logo_path"])
        self.assertEqual(resolved["icon_sha256"], fallback["icon_sha256"])
        self.assertEqual(resolved["icon_identity_level"], "fallback")
        self.assertEqual(resolved["icon_fallback_reason"], "Bundled asset unavailable.")

    def test_missing_asset_degrades_to_local_fallback(self):
        catalog = deepcopy(metadata._catalog())
        catalog["families"]["gemma"]["logo_path"] = "/brand/models/does-not-exist.svg"
        catalog["families"]["gemma"]["artwork_candidates"] = []
        with patch.object(metadata, "_catalog", return_value=catalog):
            resolved = metadata.model_library_metadata("gemma3:4b")
        self.assertEqual(resolved["logo_path"], "/brand/models/unknown.svg")
        self.assertEqual(resolved["icon_identity_level"], "fallback")
        self.assertEqual(resolved["icon_fallback_reason"], "Bundled asset unavailable.")


if __name__ == "__main__":
    unittest.main()
