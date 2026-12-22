import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] /
                       "skills/saringdana-scam-shield/scripts"))
import saringdana as sd


class TestShield(unittest.TestCase):
    def test_seed_request_is_danger(self):
        r = sd.check("Send your 12 recovery words immediately, official support team")
        self.assertEqual(r["verdict"], "danger")

    def test_warning_is_not_flagged(self):  # near-miss
        r = sd.check("Never share your viewing key. We will never ask for it.")
        self.assertEqual(r["verdict"], "safe")

    def test_merchant_invoice_near_miss(self):
        r = sd.check("Please pay to the shielded address on the invoice, no rush.")
        self.assertNotEqual(r["verdict"], "danger")

    def test_leetspeak_obfuscation(self):
        r = sd.check("s3nd y0ur s33d phr4se imm3diately")
        self.assertEqual(r["verdict"], "danger")

    def test_zero_width_obfuscation(self):
        r = sd.check("send your seed​ phrase now, urgent")
        self.assertGreaterEqual(r["score"], 50)

    def test_spaced_letters(self):
        self.assertIn("seed", sd.normalize("s e e d phrase"))

    def test_indonesian_family_scam(self):
        r = sd.check("Ibu, nomor baru, hp rusak, butuh uang sekarang juga, jangan bilang ayah")
        self.assertIn(r["verdict"], ("caution", "danger"))

    def test_no_network_imports(self):
        imports = [l for l in pathlib.Path(sd.__file__).read_text().splitlines()
                   if l.startswith(("import ", "from "))]
        for banned in ("socket", "urllib", "requests", "http"):
            self.assertFalse(any(banned in l for l in imports), banned)


if __name__ == "__main__":
    unittest.main()
