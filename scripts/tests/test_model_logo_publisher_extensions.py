"""Approved publisher art is scoped identity, not model lineage or endpoint state."""
import hashlib
import json
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import model_library_metadata as metadata


class PublisherExtensionTests(unittest.TestCase):
    def test_five_additional_images_are_exact_approved_rgba_sources(self):
        approved = metadata.CATALOG_PATH.parents[2] / "model-logo-reinterpretations-20261022/additional"
        hashes = {v["sha256"] for v in json.loads((approved / "manifest.json").read_text())["assets"].values()}
        for family in ("claude", "grok", "gemini", "kimi", "gpt_oss"):
            with self.subTest(family=family):
                result = metadata.model_family_metadata(family)
                image = metadata.local_model_icon_path(result["logo_path"]).read_bytes()
                self.assertIn(hashlib.sha256(image).hexdigest(), hashes)
                self.assertEqual(struct.unpack(">IIBB", image[16:26]), (256, 256, 8, 6))
                self.assertFalse(result["icon_is_official"])
                self.assertEqual(result["icon_classification"], "user-approved-ai-reinterpretation")
                self.assertEqual(result["icon_presentation_surface"], "transparent")
                self.assertIn("unofficial", result["icon_represents"].lower())

    def test_muse_and_llama_share_meta_publisher_without_collapsing_families(self):
        llama = metadata.model_family_metadata("llama")
        muse = metadata.model_family_metadata("muse")
        publisher = metadata.model_publisher_metadata("meta")
        self.assertEqual(llama["family"], "llama")
        self.assertEqual(muse["family"], "muse")
        self.assertEqual(muse["publisher_id"], "meta")
        self.assertEqual(muse["publisher"], "Meta")
        self.assertEqual(muse["icon_identity_level"], "custom_publisher")
        self.assertEqual(llama["icon_identity_level"], "custom_publisher")
        self.assertEqual(muse["logo_path"], llama["logo_path"])
        self.assertEqual(muse["logo_path"], publisher["logo_path"])
        self.assertIn("Meta", muse["icon_represents"])
        self.assertNotIn("Llama family", muse["icon_represents"])
        for family in ("neural_chat", "laguna", "zamba", "unknown"):
            self.assertNotEqual(metadata.model_family_metadata(family)["logo_path"], muse["logo_path"])

    def test_command_and_north_keep_distinct_families_and_explicit_cohere_parent(self):
        command = metadata.model_family_metadata("command")
        north = metadata.model_family_metadata("north")
        self.assertEqual(command["family"], "command")
        self.assertEqual(north["family"], "north")
        for result in (command, north):
            self.assertEqual(result["publisher_id"], "cohere_labs")
            self.assertEqual(result["icon_identity_level"], "custom_parent_company")
            self.assertIn("Cohere", result["icon_represents"])
            self.assertIn("parent", result["icon_represents"].lower())
        self.assertEqual(command["logo_path"], north["logo_path"])
        self.assertEqual(command["logo_path"], metadata.model_publisher_metadata("cohere")["logo_path"])
        self.assertNotIn("Command family", north["icon_represents"])

    def test_openai_custom_display_keeps_existing_official_asset_and_identity_evidence(self):
        result = metadata.model_library_metadata("gpt-oss:20b")
        self.assertEqual(result["family"], "gpt_oss")
        self.assertEqual(result["publisher"], "OpenAI")
        self.assertEqual(result["icon_identity_level"], "custom_publisher")
        self.assertIn("OpenAI", result["icon_represents"])
        manifest = metadata._visual_manifest()["assets"]
        self.assertTrue(metadata.local_model_icon_path("/assets/legion/identities/models/openai.svg").is_file())
        self.assertEqual(manifest["model.openai"]["classification"], "official-publisher")
        self.assertNotEqual(result["icon_asset_key"], "model.openai")
        self.assertEqual(result["model_id"], "gpt-oss:20b")
        self.assertNotIn("active", result)
        self.assertNotIn("installed", result)

    def test_new_family_identity_is_bounded_and_gemini_does_not_replace_gemma(self):
        aliases = metadata._catalog()["aliases"]
        for family, publisher in (("claude", "anthropic"), ("grok", "x_ai"),
                                  ("gemini", "google_deepmind"), ("kimi", "moonshot_ai")):
            record = metadata.model_family_metadata(family)
            self.assertEqual(record["publisher_id"], publisher)
            self.assertEqual(record["icon_identity_level"], "custom_family")
            native = next(k for k, value in aliases.items() if value["family"] == family)
            resolved = metadata.model_library_metadata(native)
            self.assertEqual(resolved["model_id"], native)
            self.assertEqual(resolved["logo_path"], record["logo_path"])
            self.assertEqual(metadata.model_library_metadata("customer/" + native)["icon_identity_level"], "fallback")
        self.assertNotEqual(metadata.model_family_metadata("gemini")["logo_path"],
                            metadata.model_family_metadata("gemma")["logo_path"])
        self.assertEqual(metadata.model_library_metadata("granite4:3b")["icon_identity_level"], "custom_family")
        for collision in ("my-muse:30b", "custom/meta-llama/Llama-3.2-3B-Instruct", "my-north:1b",
                          "unknown/openai-gpt-oss", "my-gemini", "dphn/dolphin-2.9.1-yi-1.5-34b"):
            self.assertEqual(metadata.model_library_metadata(collision)["icon_identity_level"], "fallback")

    def test_missing_custom_publisher_asset_has_safe_local_noncustom_fallback(self):
        original = metadata.local_model_icon_path
        unavailable = {metadata.model_family_metadata(family)["logo_path"] for family in ("llama", "muse", "gpt_oss", "north")}
        with patch.object(metadata, "local_model_icon_path", side_effect=lambda p: None if p in unavailable else original(p)):
            for family in ("llama", "muse", "gpt_oss", "north"):
                result = metadata.model_family_metadata(family)
                self.assertFalse(result["icon_identity_level"].startswith("custom_"))
                self.assertTrue(original(result["logo_path"]).is_file())


if __name__ == "__main__":
    unittest.main()
