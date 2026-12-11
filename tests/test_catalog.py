"""Check catalog digests and bounded offline model controls."""

import unittest

from scripts.verify_catalog import verify_catalog


class CatalogTests(unittest.TestCase):
    def test_catalog_and_offline_model_controls(self):
        result = verify_catalog(self_check=True)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["artifact_count"], 9)
        self.assertEqual(result["category_count"], 5)
        self.assertEqual(result["bundle_variant_count"], 4)


if __name__ == "__main__":
    unittest.main()
