"""Version migration, authenticated reporting and truthful feature guidance."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
from backend import companion_push, config
import backend.app as app_module
from tests.test_companion_push import SUBSCRIPTION


class CompanionVersionTests(unittest.TestCase):
    def test_version_reporting_requires_the_device_token_and_does_not_expose_it(self):
        with tempfile.TemporaryDirectory() as temp:
            db=Path(temp)/'version.db';companion_push.init_db(db)
            token,_=companion_push.create_pairing_token(db)
            device=companion_push.register_device(db,pairing_token=token,name='Fixture',**SUBSCRIPTION)
            payload=app_module.CompanionClientRequest(client={'version_name':'1.2.0','version_code':19,'capabilities':['onchain_v1']})
            with patch.object(app_module,'DB_PATH',db):
                for authorization in ['', 'Bearer invalid']:
                    with self.assertRaises(HTTPException) as error:
                        app_module.api_companion_client(payload,SimpleNamespace(headers={'authorization':authorization}))
                    self.assertEqual(error.exception.status_code,401)
                result=app_module.api_companion_client(payload,SimpleNamespace(headers={'authorization':'Bearer '+device['device_token']}))
            self.assertEqual(json.loads(result.body)['onchain_support'],'ready')
            self.assertTrue(result.headers['cache-control'].startswith('no-store'))
            listed=companion_push.list_devices(db)
            raw=json.dumps(listed)
            self.assertNotIn(device['device_token'],raw);self.assertNotIn('token_hash',raw)
            self.assertNotIn(SUBSCRIPTION['auth'],raw)

    def test_http_version_report_uses_device_token_without_pay_session(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            db = root / "companion.db"
            companion_push.init_db(db)
            pairing_token, _ = companion_push.create_pairing_token(db)
            device = companion_push.register_device(
                db, pairing_token=pairing_token, name="Existing phone", **SUBSCRIPTION
            )
            payload = {
                "client": {
                    "version_name": "1.2.0",
                    "version_code": 19,
                    "capabilities": ["onchain_v1"],
                }
            }
            with (
                patch.object(config, "CONFIG_PATH", str(root / "config.json")),
                patch.object(app_module, "DB_PATH", db),
                patch.multiple(app_module, PAY_UI_PASSWORD="", PAY_SESSIONS={}, NWC_SESSIONS={}),
            ):
                config.initialize_ui_password("owner-password")
                client = TestClient(
                    app_module.app,
                    base_url="https://testserver",
                    raise_server_exceptions=False,
                )
                try:
                    response = client.put(
                        "/api/companion/client",
                        headers={"Authorization": "Bearer " + device["device_token"]},
                        json=payload,
                    )
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertEqual(response.json()["onchain_support"], "ready")

                    for authorization in (None, "Bearer invalid"):
                        headers = {} if authorization is None else {"Authorization": authorization}
                        rejected = client.put("/api/companion/client", headers=headers, json=payload)
                        self.assertEqual(rejected.status_code, 401, rejected.text)
                finally:
                    client.close()

    def test_browser_warning_distinguishes_legacy_unknown_ready_and_disabled_devices(self):
        html=(Path(__file__).resolve().parents[1]/'frontend/admin/index.html').read_text()
        source=html[html.index('      function companionVersionInfo('):html.index('      async function loadCompanionDevices(')]
        script="""
const assert=require('node:assert/strict');
const companionRequirements={onchain_min_version:'1.2.0'};
const window={__t:(key,params={})=>key+JSON.stringify(params)};
const escapeContactHtml=value=>String(value).replaceAll('<','&lt;').replaceAll('>','&gt;');
const formatHistoryDate=()=>'';
const notice={hidden:true,innerHTML:'',replaceChildren(){this.innerHTML=''}};
const companionDevicesList={innerHTML:''};
const document={getElementById:()=>notice};
"""+source+"""
const unknown={id:'old',name:'Old device',enabled:true};
renderCompanionDevices([unknown]);
assert.equal(notice.hidden,false);assert.ok(companionDevicesList.innerHTML.includes('companion.version_unknown'));
assert.ok(notice.innerHTML.includes('1.2.0'));
assert.ok(notice.innerHTML.includes('href="/bolt12-pay-companion.apk"'));
assert.ok(companionDevicesList.innerHTML.includes('href="/bolt12-pay-companion.apk"'));
assert.ok(notice.innerHTML.includes('nav.android_companion'));
renderCompanionDevices([{...unknown,onchain_support:'update_required',client:{version_name:'1.1.4'}}]);
assert.ok(companionDevicesList.innerHTML.includes('companion.onchain_update'));
renderCompanionDevices([{...unknown,onchain_support:'ready',client:{version_name:'1.2.0'}}]);
assert.equal(notice.hidden,true);assert.ok(companionDevicesList.innerHTML.includes('companion.onchain_ready'));
assert.ok(!companionDevicesList.innerHTML.includes('data-companion-download'));
assert.ok(!notice.innerHTML.includes('data-companion-download'));
renderCompanionDevices([{...unknown,enabled:false}]);assert.equal(notice.hidden,true);
renderCompanionDevices([]);assert.equal(notice.hidden,true);
renderCompanionDevices([{...unknown,name:'<script>alert(1)</script>'}]);
assert.ok(!companionDevicesList.innerHTML.includes('<script>'));
"""
        result=subprocess.run(['node','-'],input=script,text=True,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
