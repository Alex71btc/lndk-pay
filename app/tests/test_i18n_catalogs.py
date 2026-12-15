"""Reject incomplete catalogs before a browser can silently fall back to English."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build_i18n


class CatalogValidationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.scope = Path(temp.name)
        for lang in build_i18n.LANGUAGES:
            self.write(lang, {"status.wait": "Wait {seconds}s"})

    def write(self, lang, values):
        (self.scope / f"{lang}.json").write_text(json.dumps(values), encoding="utf-8")

    def test_duplicates_fail_before_json_overwrites_a_value(self):
        (self.scope / "es.json").write_text('{"status.wait":"A","status.wait":"B"}')
        with self.assertRaisesRegex(ValueError, "Duplicate translation key"):
            build_i18n.load_scope(self.scope)

    def test_missing_keys_and_extra_keys_fail(self):
        for catalog in ({}, {"status.wait": "Wait {seconds}s", "extra": "Value"}):
            with self.subTest(catalog=catalog):
                self.write("pl", catalog)
                with self.assertRaisesRegex(ValueError, "missing=.*extra="):
                    build_i18n.load_scope(self.scope)

    def test_interpolation_requires_matching_names_in_every_locale(self):
        self.write("fr", {"status.wait": "Patienter {secondes}s"})
        with self.assertRaisesRegex(ValueError, "placeholder mismatch"):
            build_i18n.load_scope(self.scope)

    def test_empty_text_and_html_are_rejected(self):
        for value in (" ", "<b>{seconds}</b>"):
            with self.subTest(value=value):
                self.write("de", {"status.wait": value})
                with self.assertRaises(ValueError):
                    build_i18n.load_scope(self.scope)

    def test_products_match_the_reviewed_sources(self):
        check = subprocess.run(
            [sys.executable, str(ROOT / "scripts/build_i18n.py"), "--check"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


class DnssecNoticeTests(unittest.TestCase):
    GUIDE = "https://github.com/Alex71btc/lndk-pay#dnssec-setup-for-bip353-addresses"
    KEYS = ("dnssec.notice.title", "dnssec.notice.body", "dnssec.notice.guide", "dnssec.notice.policy")

    def test_notice_catalogs_match_across_manager_and_wallet(self):
        for lang in build_i18n.LANGUAGES:
            with self.subTest(lang=lang):
                values = []
                for scope in ("console", "pay"):
                    catalog = build_i18n.read_catalog(ROOT / "app" / "i18n" / scope / f"{lang}.json")
                    values.append([catalog[key] for key in self.KEYS])
                self.assertEqual(values[0], values[1])
        en = build_i18n.read_catalog(ROOT / "app/i18n/pay/en.json")
        self.assertEqual(en[self.KEYS[1]], "DNSSEC must be enabled at your DNS provider for secure BIP353 payments. Direct BOLT12 offers work without DNSSEC.")

    def test_readme_anchor_and_notice_in_private_surfaces(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("## DNSSEC setup for BIP353 addresses\n", readme)
        self.assertIn("## Cloudflare Tunnel on UmbrelOS 2.0", readme)
        self.assertIn("dnssec-with-external-name-servers/", readme)
        for filename, count in (("frontend/public/index.html", 2),
                                ("frontend/admin/index.html", 2),
                                ("assets/wallet.js", 1)):
            with self.subTest(filename=filename):
                source = (ROOT / "app" / filename).read_text()
                self.assertEqual(source.count('href="' + self.GUIDE + '" target="_blank" rel="noopener noreferrer"'), count)
                for key in self.KEYS:
                    self.assertEqual(source.count('data-i18n="' + key + '"'), count)

    def test_compact_notice_position_and_independent_setup_settings(self):
        manager = (ROOT / "app/frontend/public/index.html").read_text()
        wallet = (ROOT / "app/assets/wallet.js").read_text()
        self.assertLess(manager.index('id="aliasList"'), manager.rindex('class="hint dnssecNotice"'))
        self.assertLess(wallet.index('id="receiveBip353Create"'), wallet.index('class="small dnssecNotice"'))
        self.assertLess(manager.index('id="setupBolt12Address"'), manager.index('id="setupPrivacyForm"'))
        mode = manager.index('id="setupPaymentModeGroup" open hidden')
        self.assertLess(manager.index('id="setupBackendGroup"'), mode)
        self.assertLess(mode, manager.index('id="setupBaseDomain"'))
        self.assertLess(mode, manager.index('id="setupPrivacyForm"'))
        self.assertEqual(manager.count('name="paymentMode"'), 2)
        self.assertIn('data-setup-dirty="mode"', manager[mode:manager.index('id="setupBaseDomain"')])
        self.assertIn('href="/app?setup=1#setupPaymentModeTitle"', manager)
        actions = manager.split('<div class="managerAdditionalActions">', 1)[1].split('</div>', 1)[0]
        for control in ("createBip353DraftBtn", "refreshAliasBtn", "managerPrivacySettings"):
            self.assertIn(f'id="{control}"', actions)
        self.assertEqual(manager.count('id="managerPrivacySettings"'), 1)
        self.assertIn('class="zapActivationOption"><input id="zapActivationZapOption"', manager)
        self.assertIn('class="zapActivationOption"><input id="zapActivationNip05Option"', manager)
        self.assertLess(manager.index('</form>', manager.index('id="setupPrivacyForm"')), manager.index('id="saveSetupBtn"'))
        self.assertNotIn('<button type="submit" data-i18n="privacy.save">', manager)
        self.assertNotIn('data-i18n="privacy.separate_save_hint"', manager)
        self.assertIn('data-i18n="privacy.section_title"', manager)
        self.assertIn('data-i18n="privacy.section_hint"', manager)
        for lang in build_i18n.LANGUAGES:
            for scope in ('pay', 'console'):
                catalog = build_i18n.read_catalog(ROOT / "app/i18n" / scope / f"{lang}.json")
                self.assertTrue(catalog['dnssec.notice.verified'])
                self.assertTrue(catalog['dnssec.notice.unverified'])

    def test_homepage_target_options_are_in_independent_settings_and_translated(self):
        manager = (ROOT / "app/frontend/public/index.html").read_text()
        form = manager.split('id="setupPrivacyForm"', 1)[1].split('</form>', 1)[0]
        fields = ("show_standard_offer", "show_standard_bip353", "show_standard_lnurl")
        for field in fields:
            self.assertEqual(form.count(f'name="{field}"'), 1)
            self.assertIn(f'data-i18n="privacy.{field}"', form)
        self.assertIn('data-i18n="privacy.homepage_targets_hint"', form)
        for lang in build_i18n.LANGUAGES:
            catalog = build_i18n.read_catalog(ROOT / "app/i18n/console" / f"{lang}.json")
            for key in (*fields, "homepage_targets", "homepage_targets_hint"):
                self.assertTrue(catalog["privacy." + key])

    def test_upgrade_compatibility_hint_and_expanded_address_settings(self):
        manager = (ROOT / "app/frontend/public/index.html").read_text()
        form = manager.split('id="setupPrivacyForm"', 1)[1].split('</form>', 1)[0]
        self.assertIn('<details>', form)
        self.assertIn('data-setup-dirty="receive"', form)
        admin = (ROOT / "app/frontend/admin/index.html").read_text()
        self.assertNotIn('id="payAddressProtocol"', admin)
        self.assertIn('id="paymentMethodModal"', admin)
        self.assertIn('preview?.address_discovery?.bolt12?.available === true', admin)
        self.assertIn('await choosePaymentMethod(target)', admin)
        self.assertIn('if (method === "lnurl") return "lnurl";', admin)
        self.assertIn('window.__t("pay.method.unsigned_confirm",', admin)
        for lang in build_i18n.LANGUAGES:
            catalog = build_i18n.read_catalog(ROOT / "app/i18n/pay" / f"{lang}.json")
            for key in ("pay.method.dnssec_unsigned_lnurl", "pay.method.dnssec_lnurl",
                        "pay.method.lnurl_unavailable_confirm"):
                self.assertEqual(set(build_i18n.PLACEHOLDER.findall(catalog[key])), {"address", "amount"})
            self.assertTrue(catalog["pay.method.lnurl_unavailable_notice"])
            self.assertIn("BIP353", catalog["payment_error.bip353_insecure_unclassified"])

    def test_dnssec_notice_script_preserves_help_on_error_and_hides_only_after_verification(self):
        script = (ROOT / "app/assets/dnssec-notice.js").read_text()
        program = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
async function exercise(status, edited=false, reject=false) {
  const line = {hidden:true,style:{},setAttribute(k,v){this[k]=v;},removeAttribute(k){delete this[k];}};
  const setup = {hidden:false,hasAttribute:()=>true,querySelector:()=>line};
  const other = {hidden:false,hasAttribute:()=>false};
  const doc = {querySelectorAll:()=>[setup,other],querySelector:s=>s.includes('data-dnssec-status')?line:setup,addEventListener(){}};
  let requests=0;
  const window={applyTranslations(){}};
  vm.runInNewContext(source,{document:doc,window,Date,fetch:async()=>{
    requests++; if(reject) throw Error('offline');
    return {ok:true,json:async()=>({status})};
  }});
  if(edited) window.Bolt12DnssecNotice.clearSetup();
  await Promise.all([window.Bolt12DnssecNotice.refresh(),window.Bolt12DnssecNotice.refresh()]);
  assert.equal(requests,1);
  assert.equal(other.hidden,status==='secure'&&!reject);
  assert.equal(line.hidden,edited || status==='not_configured');
  if(!line.hidden) assert.equal(line['data-i18n'],status==='secure'&&!reject?'dnssec.notice.verified':'dnssec.notice.unverified');
}
(async()=>{
  for(const s of ['secure','not_configured','bogus','missing','unavailable','insecure_unclassified']) await exercise(s);
  await exercise('secure',true); await exercise('secure',false,true);
})().catch(err=>{console.error(err);process.exitCode=1;});
"""
        result = subprocess.run(['node', '-e', program], input=json.dumps(script),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
