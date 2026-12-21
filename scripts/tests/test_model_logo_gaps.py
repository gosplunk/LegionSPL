"""Four family-only approved images preserve publishers and safe original fallbacks."""
import hashlib
import json
import struct
import unittest
from unittest.mock import patch
from scripts import model_library_metadata as metadata


class ModelLogoGapTests(unittest.TestCase):
    def test_four_exact_originals_are_transparent_family_scoped_assets(self):
        source=metadata.CATALOG_PATH.parents[2]/"model-logo-gaps-20261023"
        approved=json.loads((source/"manifest.json").read_text())["assets"]
        for family,name,publisher in (("neural_chat","intel-neuralchat.png","intel"),
                                      ("zamba","zyphra-zamba.png","zyphra"),
                                      ("laguna","poolside-laguna.png","poolside"),
                                      ("granite","ibm-granite.png","ibm")):
            with self.subTest(family=family):
                record=metadata.model_family_metadata(family)
                data=metadata.local_model_icon_path(record["logo_path"]).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(),approved[name]["sha256"])
                self.assertEqual(data,(source/name).read_bytes())
                self.assertEqual(struct.unpack(">IIBB",data[16:26]),(256,256,8,6))
                self.assertEqual(record["icon_identity_level"],"custom_family")
                self.assertEqual(record["icon_classification"],"user-approved-ai-reinterpretation")
                self.assertFalse(record["icon_is_official"])
                self.assertEqual(record["icon_presentation_surface"],"transparent")
                self.assertEqual(record["publisher_id"],publisher)
                self.assertEqual(metadata.model_publisher_metadata(publisher)["icon_identity_level"],"fallback")

    def test_granite_custom_display_has_original_official_fallback(self):
        selected=metadata.model_family_metadata("granite")
        original=metadata.local_model_icon_path
        with patch.object(metadata,"local_model_icon_path",side_effect=lambda path: None if path==selected["logo_path"] else original(path)):
            fallback=metadata.model_family_metadata("granite")
        self.assertEqual(fallback["icon_asset_key"],"model.granite")
        self.assertEqual(fallback["icon_identity_level"],"official_family")
        self.assertEqual(fallback["logo_path"],"/brand/models/granite.svg")
        self.assertTrue(original(fallback["logo_path"]).is_file())

    def test_loose_names_do_not_borrow_new_family_artwork(self):
        for native in ("my-neural-chat:7b","customer/granite4:3b","my-zamba","custom/laguna-xs.2.1",
                       "unknown/intel-neuralchat","evil/Zyphra/Zamba2-7B-instruct"):
            with self.subTest(native=native):
                self.assertEqual(metadata.model_library_metadata(native)["icon_identity_level"],"fallback")
        for native in ("granite4:3b","granite4:3b-h","granite4.2:8b"):
            record=metadata.model_library_metadata(native)
            self.assertEqual(record["model_id"],native)
            self.assertEqual(record["family"],"granite")
            self.assertEqual(record["icon_identity_level"],"custom_family")


if __name__=="__main__":
    unittest.main()
