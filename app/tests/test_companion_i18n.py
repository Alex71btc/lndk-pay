import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class CompanionLocalizationTests(unittest.TestCase):
    def test_five_complete_native_locales_and_english_default(self):
        resource_root = ROOT / "android-companion" / "app" / "src" / "main" / "res"

        def read(folder):
            elements = ET.parse(resource_root / folder / "strings.xml").getroot()
            keys = [element.attrib["name"] for element in elements]
            self.assertEqual(len(keys), len(set(keys)), f"Duplicate key in {folder}")
            values = {element.attrib["name"]: element.text for element in elements}
            self.assertTrue(all(values.values()), f"Empty translation in {folder}")
            return values

        english = read("values")
        self.assertEqual(english, read("values-en"))
        self.assertEqual(english["save_server"], "Save server")
        self.assertEqual(english["push_method_amp"], "AMP Payment Received")
        web_english = json.loads((ROOT/'app/i18n/pay/en.json').read_text())
        for key in ('push_onchain_private_title','push_onchain_channel_description','push_onchain_private_body'):
            self.assertEqual(english[key],web_english['notice.onchain.private'])
        for lang in ("de", "es", "fr", "pl"):
            with self.subTest(lang=lang):
                translated = read(f"values-{lang}")
                self.assertIn("AMP", translated["push_method_amp"])
                if lang == "de":
                    self.assertEqual(translated["push_method_amp"], "AMP-Zahlung erhalten")
                self.assertEqual(set(english), set(translated))
                for key in english:
                    self.assertEqual(sorted(re.findall(r'%\d+\$[sdf]', english[key])),
                                     sorted(re.findall(r'%\d+\$[sdf]', translated[key])), key)
                self.assertNotEqual(english["safety_note"], translated["safety_note"])
                web = json.loads((ROOT/f'app/i18n/pay/{lang}.json').read_text())
                for key in ('push_onchain_private_title','push_onchain_channel_description','push_onchain_private_body'):
                    self.assertEqual(translated[key],web['notice.onchain.private'])


if __name__ == "__main__":
    unittest.main()
