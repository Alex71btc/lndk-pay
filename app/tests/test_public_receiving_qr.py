"""Public receiving QR keeps full vector modules/quiet zone; other QR output stays unchanged."""
import base64
import json
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
import qrcode
from fastapi import HTTPException
from starlette.requests import Request
from backend import app as owner


class PublicReceivingQrTests(unittest.TestCase):
    def test_address_svg_modules_have_full_white_quiet_zone(self):
        for value in ('standard@bip.example','default@ln.example','combined@pay.example',
                      'long.address+'+'x'*40+'@'+'a'*50+'.example',
                      'lno1'+'qpzry9x8gf2tvdw0s3jn54khce6mua7l'*8,
                      'lno1'+'qpzry9x8gf2tvdw0s3jn54khce6mua7l'*32,
                      'LNURL1'+'QWERTY23456789ASDFGHJKZXCVBNM'*8):
            with self.subTest(length=len(value)):
                src=owner._public_receiving_qr_data(value)
                self.assertTrue(src.startswith('data:image/svg+xml;base64,'))
                svg=ET.fromstring(base64.b64decode(src.split(',',1)[1]))
                self.assertEqual(svg.get('shape-rendering'),'crispEdges')
                ns={'svg':'http://www.w3.org/2000/svg'}
                background=svg.find('svg:rect',ns)
                self.assertEqual(background.get('fill'),'white')
                self.assertEqual(background.get('width'),'100%')
                self.assertEqual(background.get('height'),'100%')
                path=svg.find('svg:path',ns)
                self.assertEqual(path.get('fill'),'#000000')
                expected=qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,box_size=10,border=4)
                expected.add_data(value);expected.make(fit=True)
                matrix=expected.get_matrix();size=len(matrix)
                self.assertEqual(svg.get('viewBox'),f'0 0 {size} {size}')
                modules=set()
                segments=re.findall(r'M([\d.]+),([\d.]+)H([\d.]+)V([\d.]+)H([\d.]+)z',path.get('d'))
                for x,y,right,bottom,left in segments:
                    x,y,right,bottom,left=map(float,(x,y,right,bottom,left))
                    self.assertEqual(right-x,1);self.assertEqual(bottom-y,1);self.assertEqual(left,x)
                    self.assertTrue(4<=x<size-4 and 4<=y<size-4)
                    modules.add((int(x),int(y)))
                self.assertEqual(modules,{(x,y) for y,row in enumerate(matrix) for x,dark in enumerate(row) if dark})

    def test_shared_wallet_and_manager_qr_renderer_remains_png(self):
        self.assertTrue(owner.qr_data('lno1synthetic').startswith('data:image/png;base64,'))


class CardParser(HTMLParser):
    def __init__(self,html):
        super().__init__();self.ids={};self.choices=[];self.copy=[]
        self.feed(html)

    def handle_starttag(self,tag,attributes):
        attrs=dict(attributes);attrs['tag']=tag
        if 'id' in attrs:self.ids[attrs['id']]=attrs
        if 'data-receive-protocol' in attrs:self.choices.append(attrs)
        if 'data-copy-address' in attrs:self.copy.append(attrs)


class PublicReceivingCardTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg={'public_bolt12_address':'standard@bip.example','public_lnurl_address':'default@ln.example',
                  'address_privacy':{'public_listing':False,'lnurl_wildcard':False,'show_standard_receiving_qr':True}}
        self.binding=self.enterContext(patch.object(owner,'_manager_standard_lnurl_binding',return_value=({'available':True},None)))
        self.resolve=self.enterContext(patch.object(owner,'_resolve_bip353_address',return_value='lno1qqqqqqq'))
        self.enterContext(patch.object(owner,'_offer_backend_candidates',return_value=['lnd']))
        self.enterContext(patch.object(owner.lightning_backends,'can_issue_public_invoice',return_value=True))
        self.render=self.enterContext(patch.object(owner,'_public_receiving_qr_data',wraps=owner._public_receiving_qr_data))
        self.enterContext(patch.object(owner,'load_config',return_value=self.cfg))
        self.enterContext(patch.object(owner,'_is_pay_ui_configured',return_value=False))

    async def test_combined_separate_bip353_only_and_lnurl_only_use_address_payloads(self):
        for kind in ('combined','separate','bip353','lnurl'):
            with self.subTest(kind=kind):
                self.cfg['public_bolt12_address']='shared@pay.example' if kind=='combined' else 'standard@bip.example'
                self.cfg['public_lnurl_address']='shared@pay.example' if kind=='combined' else 'default@ln.example'
                self.resolve.side_effect=HTTPException(404) if kind=='lnurl' else None
                self.binding.return_value=({'available':kind!='bip353'},None)
                self.render.reset_mock()
                card=await owner._public_standard_receiving_card(self.cfg);parsed=CardParser(card)
                expected=['standard@bip.example','default@ln.example'] if kind=='separate' else [
                    'shared@pay.example' if kind=='combined' else 'default@ln.example' if kind=='lnurl' else 'standard@bip.example']
                self.assertEqual([call.args[0] for call in self.render.call_args_list],expected)
                self.assertEqual(parsed.ids['landingReceiveWallet']['href'],'lightning:'+expected[0])
                self.assertEqual([item['data-copy-address'] for item in parsed.copy],[expected[0]]*2)
                self.assertEqual(len(parsed.choices),2 if kind=='separate' else 0)
                if kind=='separate':
                    self.assertEqual([item['aria-pressed'] for item in parsed.choices],['true','false'])
                    self.assertEqual([item['data-receive-protocol'] for item in parsed.choices],['BIP353','LNURL'])
                elif kind=='combined':self.assertIn('>BIP353 · LNURL<',card)
                for item in parsed.copy:
                    self.assertEqual(item['tag'],'button');self.assertEqual(item['type'],'button')
                self.assertNotIn('lno1qqqqqqq',card)
                self.assertNotIn('receive.copy_hint',card)
                self.assertNotIn('onclick=',card)

    async def test_visibility_choices_remove_hidden_targets_before_rendering(self):
        from itertools import product
        direct = "lno1" + "q" * 80
        privacy = self.cfg["address_privacy"]
        self.cfg["public_standard_offer"] = {"offer": direct, "backend_id": "lnd"}
        with patch.object(owner, "_public_standard_offer", return_value=direct):
            for show_offer, show_bip353, show_lnurl in product((False, True), repeat=3):
                with self.subTest(offer=show_offer, bip353=show_bip353, lnurl=show_lnurl):
                    privacy.update(show_standard_offer=show_offer, show_standard_bip353=show_bip353,
                                   show_standard_lnurl=show_lnurl)
                    self.resolve.reset_mock(); self.binding.reset_mock(); self.render.reset_mock()
                    card = await owner._public_standard_receiving_card(self.cfg)
                    expected = [value for enabled, value in zip(
                        (show_offer, show_bip353, show_lnurl),
                        (direct, "standard@bip.example", "default@ln.example")) if enabled]
                    self.assertEqual([call.args[0] for call in self.render.call_args_list], expected)
                    self.assertEqual(self.resolve.call_count, int(show_bip353))
                    self.assertEqual(self.binding.call_count, int(show_lnurl))
                    for value in (direct, "standard@bip.example", "default@ln.example"):
                        self.assertEqual(value in card, value in expected)
                    if expected:
                        parsed = CardParser(card)
                        self.assertEqual(parsed.ids["landingReceiveWallet"]["href"], "lightning:" + expected[0])
                        self.assertEqual(len(parsed.choices), len(expected) if len(expected) > 1 else 0)
                    else:
                        self.assertEqual(card, "")
            privacy["show_standard_receiving_qr"] = False
            self.resolve.reset_mock(); self.binding.reset_mock(); self.render.reset_mock()
            self.assertEqual(await owner._public_standard_receiving_card(self.cfg), "")
            self.resolve.assert_not_called(); self.binding.assert_not_called(); self.render.assert_not_called()

    async def test_shared_address_respects_each_protocol_selection(self):
        shared = self.cfg["public_bolt12_address"] = self.cfg["public_lnurl_address"] = "shared@pay.example"
        privacy = self.cfg["address_privacy"]
        privacy.update(show_standard_offer=False, show_standard_bip353=False, show_standard_lnurl=True)
        card = await owner._public_standard_receiving_card(self.cfg)
        self.assertIn(">LNURL<", card)
        self.assertNotIn(">BIP353", card)
        self.assertIn(shared, card)
        privacy.update(show_standard_bip353=True, show_standard_lnurl=False)
        card = await owner._public_standard_receiving_card(self.cfg)
        self.assertIn(">BIP353<", card)
        self.assertNotIn("BIP353 · LNURL", card)
        privacy.update(show_standard_lnurl=True)
        self.binding.return_value = ({"available": False}, None)
        card = await owner._public_standard_receiving_card(self.cfg)
        self.assertIn(">BIP353<", card)
        self.assertNotIn("BIP353 · LNURL", card)

    async def test_selector_clipboard_and_transient_confirmation_run_the_real_landing_script(self):
        page=await owner.public_index_page(Request({'type':'http','headers':[]}))
        html=page.body.decode();parsed=CardParser(html)
        script=next(code for code in re.findall(r'<script>([\s\S]*?)</script>',html) if 'copyLandingText' in code)
        fixture={'script':script,'nodes':parsed.ids,'choices':parsed.choices}
        harness=Path(__file__).with_name('public_receiving_ui.cjs')
        result=subprocess.run(['node',str(harness)],input=json.dumps(fixture),capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    async def test_abbreviated_offer_keeps_full_qr_wallet_and_clipboard_payload(self):
        offer = "lno1" + "q" * 70 + "z" * 10
        with patch.object(owner, "_public_standard_offer", return_value=offer):
            page = await owner.public_index_page(Request({'type':'http','headers':[]}))
        html = page.body.decode(); parsed = CardParser(html)
        self.assertIn(offer[:30] + "..." + "</button>", html)
        self.assertEqual(parsed.ids['landingReceiveCard']['data-offer'], 'true')
        self.assertNotIn('hidden', parsed.ids['landingReceiveExpand'])
        self.assertEqual(parsed.ids['landingReceiveAddress']['data-copy-address'], offer)
        self.assertEqual(parsed.ids['landingReceiveCopyQr']['data-copy-address'], offer)
        self.assertEqual(parsed.ids['landingReceiveWallet']['href'], 'lightning:' + offer)
        self.assertEqual(self.render.call_args_list[0].args[0], offer)
        script = next(code for code in re.findall(r'<script>([\s\S]*?)</script>', html) if 'copyLandingText' in code)
        fixture = {'script':script,'nodes':parsed.ids,'choices':parsed.choices}
        result = subprocess.run(['node',str(Path(__file__).with_name('public_receiving_ui.cjs'))],
                                input=json.dumps(fixture),capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    async def test_standalone_offer_without_domain_can_enlarge_qr(self):
        offer = "lno1" + "q" * 800
        self.cfg["public_bolt12_address"] = ""
        self.cfg["public_lnurl_address"] = ""
        with patch.object(owner, "PUBLIC_BIP353_ADDRESS", ""), patch.object(owner, "PUBLIC_LNURL_ADDRESS", ""), patch.object(owner, "_public_standard_offer", return_value=offer):
            page = await owner.public_index_page(Request({'type':'http','headers':[]}))
        html = page.body.decode(); parsed = CardParser(html)
        self.assertEqual(parsed.choices, [])
        self.assertEqual(parsed.ids['landingReceiveCard']['data-offer'], 'true')
        self.assertNotIn('hidden', parsed.ids['landingReceiveExpand'])
        script = next(code for code in re.findall(r'<script>([\s\S]*?)</script>', html) if 'copyLandingText' in code)
        fixture = {'script':script,'nodes':parsed.ids,'choices':parsed.choices}
        result = subprocess.run(['node',str(Path(__file__).with_name('public_receiving_ui.cjs'))],
                                input=json.dumps(fixture),capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_all_five_languages_keep_existing_copy_feedback_and_accessible_protocol_label(self):
        root=Path(__file__).resolve().parents[1]
        for lang in ('en','de','fr','es','pl'):
            catalog=json.loads((root/'i18n/landing'/f'{lang}.json').read_text())
            for key in ('action.copy_address','receive.protocol','receive.qr','receive.wallet','receive.enlarge_qr','receive.reduce_qr','toast.address_copied','error.copy'):
                self.assertTrue(catalog[key])

    def test_public_address_payloads_reenter_existing_web_scanner_and_wallet_link_parser(self):
        root=Path(__file__).resolve().parents[1]
        tools=(root/'assets/shared-offer-tools.js').read_text()
        intent=(root/'frontend/admin/pay-intent.html').read_text()
        parser=re.search(r'        function isLightningAddress\([\s\S]*?(?=        const params =)',intent)[0]
        program='const assert=require("node:assert/strict");global.window={};\n'+tools+'\nconst MAX_TARGET_LENGTH=8192;\n'+parser+'''
for (const address of ['standard@bip.example','default@ln.example','combined@pay.example']) {
  assert.equal(window.Bolt12OfferTools.normalizeScannedText(address),address);
  assert.equal(window.Bolt12OfferTools.normalizeScannedText('lightning:'+address),address);
  assert.equal(normalizeLightningTarget('lightning:'+address),address);
  assert.equal(normalizeLightningTarget(address),address);
}
'''
        result=subprocess.run(['node','-'],input=program,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
