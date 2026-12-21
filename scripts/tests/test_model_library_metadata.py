"""Model labels are an offline catalog, never an availability assertion."""
import json
import unittest
from unittest.mock import patch

from scripts.model_library_metadata import CATALOG_PATH, model_library_metadata, model_library_metadata_map


class ModelLibraryMetadataTests(unittest.TestCase):
    def test_known_aliases_and_publisher_namespaces(self):
        cases = {
            "granite4:3b": ("granite", "IBM"),
            "gemma3:4b": ("gemma", "Google DeepMind"),
            "mistralai/Ministral-3-3B-Reasoning-2512": ("ministral", "Mistral AI"),
            "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:latest": ("foundation_sec", "Cisco Foundation AI"),
            "meta-llama/Llama-3.2-3B-Instruct": ("llama", "Meta"),
        }
        for model, expected in cases.items():
            with self.subTest(model=model):
                result = model_library_metadata(model)
                self.assertEqual((result["family"], result["publisher"]), expected)
                self.assertEqual(result["model_id"], model)
                self.assertNotIn("active", result)
                self.assertNotIn("available", result)

    def test_known_conversions_credit_upstream_without_implying_affiliation(self):
        for model in (
            "TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M",
            "hf.co/EnlistedGhost/Ministral-3-3B-Reasoning-2512-GGUF:Q5_K_M",
        ):
            result = model_library_metadata(model)
            self.assertEqual(result["family"], "ministral")
            self.assertEqual(result["provenance"], "third_party_conversion")
            self.assertIn("not the upstream publisher", result["conversion_note"])
        official = model_library_metadata("fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF")
        self.assertEqual(official["provenance"], "publisher_namespace")
        self.assertEqual(official["conversion_note"], "")

    def test_unknown_identifiers_are_never_substring_guessed(self):
        for model in ("my-granite:3b", "customer/gemma3:4b", "evil/mistralai/Ministral-3-3B-Reasoning-2512",
                      "meta-llama/Llama-3.2-3B-Instruct-unverified", "google/gemma-3-4b-it\n",
                      "somebody/Foundation-Sec-8B", "hf.co/ornith/legionspl", "", "x" * 5000):
            with self.subTest(model=model[:100]):
                result = model_library_metadata(model)
                self.assertEqual(result["family"], "unknown")
                self.assertEqual(result["publisher"], "")
                self.assertEqual(result["logo_path"], "/brand/models/unknown.svg")

    def test_metadata_maps_are_independent_and_do_not_modify_ids(self):
        model = 'org/Exact:ID,"native"'
        result = model_library_metadata_map([model, model, "", None])
        self.assertEqual(list(result), [model])
        result[model]["display_name"] = "mutated"
        self.assertNotEqual(model_library_metadata(model)["display_name"], "mutated")

    def test_llama_uses_only_explicitly_approved_family_reinterpretation(self):
        result = model_library_metadata("llama3.1:8b")
        self.assertEqual(result["publisher"], "Meta")
        self.assertEqual(result["logo_path"], "/assets/legion/identities/models/meta-llama.png")
        self.assertEqual(result["icon_identity_level"], "custom_publisher")
        self.assertFalse(result["icon_is_official"])

    def test_catalog_assets_are_local_passive_bounded_images(self):
        from scripts.model_library_metadata import local_model_icon_path
        from scripts.visual_identity_assets import validate_asset
        catalog = json.loads(CATALOG_PATH.read_text())
        for family in catalog["families"].values():
            with self.subTest(family=family["display_name"]):
                path = local_model_icon_path(family["logo_path"])
                self.assertIsNotNone(path)
                self.assertTrue(path.is_file())
                dimensions = validate_asset(path.read_bytes(), path.suffix)
                self.assertGreater(dimensions["width"], 0)
                self.assertGreater(dimensions["height"], 0)

    def test_manifest_drives_publisher_classification_and_readable_surface(self):
        with patch("scripts.model_library_metadata._visual_manifest", return_value={"assets": {
            "model.mistral": {"classification": "official-publisher", "presentation_surface": "light",
                              "local_path": "assets/legion/models/mistral.svg"}
        }}):
            result = model_library_metadata("ministral-3:3b")
        self.assertEqual(result["icon_identity_level"], "publisher")
        self.assertEqual(result["icon_presentation_surface"], "light")
        self.assertEqual(result["model_id"], "ministral-3:3b")

    def test_imported_identity_surface_does_not_inherit_neutral_fallback_surface(self):
        imported = {"records": [{"repository_id": "public/imported-project", "family": "sentence_transformers",
                                "logo_path": "/assets/legion/identities/models/sentence_transformers.svg",
                                "icon_asset_key": "model.sentence_transformers", "icon_identity_level": "publisher"}]}
        with patch("scripts.model_library_metadata._snapshot", return_value=imported):
            resolved = model_library_metadata("public/imported-project")
        self.assertEqual(resolved["icon_presentation_surface"], "light")
        self.assertEqual(resolved["icon_identity_level"], "publisher")

    def test_observed_artifact_aliases_have_exact_digest_lineage(self):
        for alias, target, publisher in (
            ("ornith35b:latest", "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M", "Ornith AI"),
            ("qwen3827b:latest", "qwen3.8:27b-q4_K_M", "Qwen Team"),
        ):
            result = model_library_metadata(alias)
            self.assertEqual(result["model_id"], alias)
            self.assertEqual(result["artifact_alias_of"], target)
            self.assertEqual(result["publisher"], publisher)
            self.assertEqual(result["lineage_evidence"]["method"], "identical_endpoint_artifact_digest")
            self.assertRegex(result["lineage_evidence"]["sha256_digest"], r"^[0-9a-f]{64}$")
            self.assertIn("another endpoint", result["conversion_note"])
        for collision in ("ornith35b:custom", "customer/ornith35b:latest", "qwen3827b:other"):
            self.assertEqual(model_library_metadata(collision)["publisher"], "")

    def test_verified_conversion_keeps_upstream_publisher_and_converter_separate(self):
        cases = (
            ("hf.co/EchoLabs33/Zamba2-2.7B-Instruct-v2-GGUF:Q4_0", "Zyphra", "EchoLabs33"),
            ("hf.co/mattjoyce/antares-1b-GGUF:Q4_K_M", "Cisco Foundation AI", "mattjoyce"),
            ("hf.co/MaziyarPanahi/Qwen3-30B-A3B-Instruct-2507-GGUF:Q4_K_M", "Qwen Team", "MaziyarPanahi"),
        )
        for model, publisher, converter in cases:
            result = model_library_metadata(model)
            self.assertEqual(result["publisher"], publisher)
            self.assertEqual(result["converter"], converter)
            self.assertTrue(result["base_models"])
            self.assertEqual(result["metadata_evidence"]["declared_base_models"], result["base_models"])
            self.assertTrue(result["is_derived"])
        antares = model_library_metadata(cases[1][0])
        self.assertEqual(antares["family"], "foundation_ai")
        self.assertEqual(antares["icon_identity_level"], "publisher")
        self.assertNotEqual(antares["family"], "foundation_sec")
        guardian = model_library_metadata("hf.co/ibm-research/granite-guardian-3.2-5b-GGUF:Q4_K_M")
        self.assertEqual(guardian["publisher"], "IBM")
        self.assertEqual(guardian["converter"], "IBM Research")
        self.assertEqual(guardian["provenance"], "publisher_namespace")
        self.assertTrue(guardian["is_derived"])

    def test_extended_exact_aliases_reuse_known_family_without_changing_task(self):
        cases = {
            "granite4.2:8b": "granite", "granite4:3b-h": "granite",
            "gemma4:e4b-it-qat": "gemma", "codegemma:2b": "gemma",
            "embeddinggemma:300m": "gemma", "devstral-small-2:24b-instruct-2512-q4_K_M": "mistral",
        }
        for model, family in cases.items():
            resolved = model_library_metadata(model)
            self.assertEqual(resolved["family"], family)
            self.assertEqual(resolved["model_id"], model)
            self.assertNotEqual(resolved["icon_identity_level"], "fallback")
        embedding = model_library_metadata("embeddinggemma:300m")
        self.assertEqual(embedding["pipeline_tag"], "sentence-similarity")
        self.assertNotIn("recommended", embedding)
        for collision in ("my-granite4.2:8b", "customer/codegemma:2b"):
            self.assertEqual(model_library_metadata(collision)["family"], "unknown")

    def test_six_approved_reinterpretations_preserve_source_bytes_and_classification(self):
        import hashlib
        import struct
        from scripts.model_library_metadata import model_family_metadata, local_model_icon_path
        approved = CATALOG_PATH.parents[2] / "model-logo-reinterpretations-20261022"
        sources = json.loads((approved / "manifest.json").read_text())["assets"]
        expected_hashes = {record["sha256"] for record in sources.values()}
        for family in ("qwen", "llama", "nemotron", "phi", "command", "arctic"):
            with self.subTest(family=family):
                record = model_family_metadata(family)
                image = local_model_icon_path(record["logo_path"]).read_bytes()
                self.assertIn(hashlib.sha256(image).hexdigest(), expected_hashes)
                self.assertEqual(struct.unpack(">IIBB", image[16:26]), (256, 256, 8, 6))
                self.assertEqual(record["icon_identity_level"], {"llama": "custom_publisher", "command": "custom_parent_company"}.get(family, "custom_family"))
                self.assertEqual(record["icon_classification"], "user-approved-ai-reinterpretation")
                self.assertFalse(record["icon_is_official"])
                self.assertEqual(record["icon_presentation_surface"], "transparent")
                self.assertIn("unofficial", record["icon_represents"].lower())

    def test_custom_family_art_does_not_change_artifact_lineage_or_publisher_identity(self):
        from scripts.model_library_metadata import model_family_metadata, model_publisher_metadata
        exact = "hf.co/MaziyarPanahi/Qwen3-30B-A3B-Instruct-2507-GGUF:Q4_K_M"
        converted = model_library_metadata(exact)
        self.assertEqual(converted["model_id"], exact)
        self.assertEqual(converted["publisher"], "Qwen Team")
        self.assertEqual(converted["converter"], "MaziyarPanahi")
        self.assertTrue(converted["is_derived"])
        self.assertEqual(converted["icon_identity_level"], "custom_family")
        for family in ("qwen", "llama", "nemotron", "phi", "command", "arctic"):
            publisher = model_publisher_metadata(model_family_metadata(family)["publisher_id"])
            self.assertNotEqual(publisher["icon_identity_level"], "custom_family")
        for model in ("someone/Qwen3-0.6B", "custom/nvidia-nemotron-fixture", "my-org/not-official-llama",
                      "dphn/dolphin-2.9.1-yi-1.5-34b"):
            self.assertEqual(model_library_metadata(model)["icon_identity_level"], "fallback")
        for family in ("neural_chat", "zamba", "laguna"):
            self.assertEqual(model_family_metadata(family)["icon_identity_level"], "custom_family")

    def test_missing_custom_art_reverts_to_existing_publisher_or_neutral_identity(self):
        from scripts import model_library_metadata as metadata
        original = metadata.local_model_icon_path
        def available(path):
            if any(filename in path for filename in ("qwen.png", "meta-llama.png")):
                return None
            return original(path)
        with patch.object(metadata, "local_model_icon_path", side_effect=available):
            for native_id in ("qwen3.8:27b-q4_K_M", "llama3.1:8b"):
                resolved = metadata.model_library_metadata(native_id)
                self.assertNotEqual(resolved["icon_identity_level"], "custom_family")
                self.assertTrue(original(resolved["logo_path"]).is_file())

    def test_settings_payload_includes_configured_missing_and_active_ids(self):
        from scripts.model_provider_settings import provider_payload
        roles = {"writer": {"connection_id": "a", "model": "granite4:3b"}}
        active = {"writer": {"connection_id": "b", "model": "missing-assignment"}}
        with patch("scripts.model_provider_settings.role_descriptors", side_effect=[roles, active]), \
             patch("scripts.model_provider_settings.public_connections", return_value=[
                 {"id": "a", "model_ids": ["gemma3:4b"]}, {"id": "b", "model_ids": ["gemma3:4b"]}]):
            payload = provider_payload({})
        self.assertEqual(set(payload["model_library_metadata"]), {"granite4:3b", "gemma3:4b", "missing-assignment"})
        self.assertNotEqual(payload["role_assignments"], payload["active_role_assignments"])
        self.assertNotIn("api_key", json.dumps(payload))


if __name__ == "__main__":
    unittest.main()
