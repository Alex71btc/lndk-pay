"""Scanner image workflow tests; no camera, uploaded image or money is used."""
import subprocess
import unittest
from pathlib import Path


HTML = (Path(__file__).resolve().parents[1] / 'frontend/admin/index.html').read_text()
IMAGE = HTML[HTML.index('      async function scanImageFile('):HTML.index('      async function openScanner(')]
OPEN = HTML[HTML.index('      async function openScanner('):HTML.index('      function formatScannerZoom(')]
FIXTURE = r'''
const assert=require('node:assert/strict');
let scannerSession=1,scannerImageBusy=false,scannerImageId=0,visible=true;
let stopped=0,cleared=0,removed=0,started=0,scanTarget='pay';
const applied=[],reads=[],elements=new Map();
const document={body:{appendChild(){}},createElement:()=>({remove(){removed++}}),
  getElementById:id=>{if(!elements.has(id))elements.set(id,{disabled:false,hidden:false,textContent:'',value:''});return elements.get(id)}};
const scannerModal={classList:{contains:()=>visible,add:()=>{visible=true}},setAttribute(){}};
const scannerTitle={dataset:{}},scannerReader={style:{}},scannerVideo={style:{}};
const decodeBtn={disabled:false},location={hostname:'remote.example'};
const window={__t:key=>key,isSecureContext:true};
const errorToMessage=e=>e.message||String(e);
const configureScannerCameraControls=()=>{};
let decode=async()=> 'bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.00001';
class Html5Qrcode {
  constructor(id){this.id=id;this.isScanning=false;}
  async scanFile(file,showImage){assert.equal(showImage,false);reads.push(file);return decode();}
  clear(){cleared++;}
}
let html5Qr={isScanning:true,async stop(){stopped++;this.isScanning=false},async start(){started++;throw new Error('NotAllowedError')}};
const applyScanResult=value=>{applied.push(value);scannerSession++;scannerImageBusy=false;visible=false};
const fetch=()=>{throw new Error('An image must never be uploaded')};
const file={name:'photo.png',type:'image/png',size:1000};
const input=()=>({target:{files:[file],value:'selected'}});
'''


class QrImageTests(unittest.TestCase):
    def run_script(self, script):
        result = subprocess.run(['node','-'],input=FIXTURE+IMAGE+OPEN+
            '\n(async()=>{'+script+'})().catch(error=>{console.error(error);process.exitCode=1});',
            capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_selected_image_is_decoded_locally_after_stopping_camera(self):
        self.run_script('''
const event=input();await scanImageFile(event);
assert.equal(stopped,1);assert.deepEqual(reads,[file]);
assert.equal(event.target.value,'');
assert.equal(applied[0],'bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.00001');
assert.equal(cleared,1);assert.equal(removed,1);
''')

    def test_cancelled_or_reopened_scanner_discards_a_late_image_result(self):
        self.run_script('''
let resolve;decode=()=>new Promise(done=>{resolve=done});
const pending=scanImageFile(input());await new Promise(done=>setImmediate(done));
scannerSession++;visible=false;
resolve('old QR target');await pending;
assert.deepEqual(applied,[]);assert.equal(removed,1);
''')

    def test_unreadable_image_allows_retry_and_camera_fallback(self):
        self.run_script('''
decode=async()=>{throw new Error('No QR found')};
await scanImageFile(input());
assert.equal(document.getElementById('scannerImageStatus').textContent,'scanner.image_failed');
assert.equal(document.getElementById('scannerImageBtn').disabled,false);
assert.equal(document.getElementById('scannerCameraBtn').hidden,false);
await scanImageFile(input());assert.equal(reads.length,2);
assert.equal(visible,true);assert.deepEqual(applied,[]);
''')

    def test_oversized_or_non_image_file_does_not_start_decoding(self):
        self.run_script('''
await scanImageFile({target:{files:[{type:'image/jpeg',size:16*1024*1024}],value:'selected'}});
await scanImageFile({target:{files:[{type:'text/plain',size:100}],value:'selected'}});
assert.equal(reads.length,0);assert.equal(stopped,0);
assert.equal(document.getElementById('scannerImageStatus').textContent,'scanner.image_invalid');
''')

    def test_file_only_mode_does_not_request_camera_or_require_https(self):
        self.run_script('''
window.isSecureContext=false;await openScanner('pay',false);
assert.equal(visible,true);assert.equal(started,0);
assert.equal(document.getElementById('scannerImageStatus').textContent,'');
assert.equal(document.getElementById('scannerCameraBtn').hidden,false);
''')

    def test_camera_permission_failure_keeps_image_selection_available(self):
        self.run_script('''
await openScanner('pay');
assert.equal(visible,true);assert.equal(started,1);
assert.equal(document.getElementById('scannerImageBtn').disabled,false);
assert.equal(document.getElementById('scannerImageStatus').textContent,'toast.camera_denied');
''')
