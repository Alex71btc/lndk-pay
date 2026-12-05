"""Native scanner integration/privacy contracts; no camera or network access."""
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
MAIN=ROOT/'android-companion/app/src/main'
JAVA=MAIN/'java/com/bolt12pay/companion'


class CompanionScannerTests(unittest.TestCase):
    def test_scanner_is_private_and_camera_hardware_is_optional(self):
        android='{http://schemas.android.com/apk/res/android}'
        manifest=ET.parse(MAIN/'AndroidManifest.xml').getroot()
        permissions={node.get(android+'name') for node in manifest.findall('uses-permission')}
        self.assertIn('android.permission.CAMERA',permissions)
        features={node.get(android+'name'):node.get(android+'required') for node in manifest.findall('uses-feature')}
        for feature in ('android.hardware.camera','android.hardware.camera.any','android.hardware.camera.autofocus'):
            self.assertEqual(features[feature],'false')
        scanner=next(node for node in manifest.findall('application/activity') if node.get(android+'name')=='.PairingScannerActivity')
        self.assertEqual(scanner.get(android+'exported'),'false')
        self.assertFalse(scanner.findall('intent-filter'))
        self.assertNotIn('Manifest.permission.CAMERA',(JAVA/'MainActivity.java').read_text())

    def test_scan_results_reenter_the_existing_pairing_handler_after_validation(self):
        main=(JAVA/'MainActivity.java').read_text()
        handler=re.search(r'@Override protected void onActivityResult\([\s\S]*?\n    }',main)[0]
        self.assertLess(handler.index('PairingLink.parse(content)'),handler.index('handleIntent('))
        self.assertIn('handleIntent(new Intent(Intent.ACTION_VIEW,Uri.parse(content)))',handler)
        self.assertIn('choosePairingEndpoint(pairingLink)',main)
        scanner=(JAVA/'PairingScannerActivity.java').read_text()
        self.assertNotIn('startActivity',scanner)
        self.assertNotIn('Intent.ACTION_VIEW',scanner)
        self.assertIn('scans.deliver(decision)',scanner)
        self.assertIn('PairingLink.parse(content)',(JAVA/'PairingScanState.java').read_text())

    def test_camera_and_frame_resources_close_without_losing_late_open_callbacks(self):
        scanner=(JAVA/'PairingScannerActivity.java').read_text()
        self.assertRegex(scanner,r'onPause\(\)\s*\{[^}]*stopCamera\(\)')
        self.assertIn('try (Image image=reader.acquireLatestImage())',scanner)
        for release in ('captureSession.close()','camera.close()','images.close()','previewSurface.release()','cameraThread.quitSafely()'):
            self.assertIn(release,scanner)
        self.assertIn('cameraCallbacks=new Handler(Looper.getMainLooper())',scanner)
        self.assertEqual(scanner.count('},cameraCallbacks);'),2)
        self.assertIn('device.close();return;',scanner)
        self.assertIn('Arrays.fill(luminance,(byte)0)',scanner)
        self.assertIn('FLAG_SECURE',scanner)
        for forbidden in ('FileOutputStream','MediaStore','SharedPreferences','HttpURLConnection','PushApi','Log.','System.out'):
            self.assertNotIn(forbidden,scanner)

    def test_decoder_is_local_and_test_build_keeps_the_parallel_identity(self):
        gradle=(ROOT/'android-companion/app/build.gradle.kts').read_text()
        self.assertIn('implementation("com.google.zxing:core:3.5.4")',gradle)
        self.assertNotRegex(gradle,r'implementation\([^\n]*(?:mlkit|play-services|journeyapps|camera-camera2)')
        self.assertIn('versionCode = 20',gradle)
        self.assertIn('versionName = "1.2.1"',gradle)
        script=ROOT/'scripts/build-companion-wp5b1-local.sh'
        subprocess.run(['bash','-n',str(script)],check=True)
        text=script.read_text()
        self.assertIn('companion-wp5b1-local/bolt12-pay-companion-wp5b1-local.apk',text)
        self.assertIn('-Pbolt12PayParallelTest=true',text)
        self.assertIn("com.bolt12pay.companion.test",text)
        self.assertNotIn('assembleRelease',text)

    def test_zoom_controls_the_shared_capture_request_and_cancels_pending_updates(self):
        scanner=(JAVA/'PairingScannerActivity.java').read_text()
        self.assertIn('request.addTarget(surface);request.addTarget(reader.getSurface())',scanner)
        apply=re.search(r'private void applyZoom\([\s\S]*?\n    }',scanner)[0]
        self.assertIn('request.set(CaptureRequest.CONTROL_ZOOM_RATIO',apply)
        self.assertIn('request.set(CaptureRequest.SCALER_CROP_REGION',apply)
        self.assertNotIn('setTransform',apply)
        self.assertIn('CONTROL_ZOOM_RATIO_RANGE',scanner)
        self.assertIn('SCALER_AVAILABLE_MAX_DIGITAL_ZOOM',scanner)
        self.assertIn('SENSOR_INFO_PRE_CORRECTION_ACTIVE_ARRAY_SIZE',scanner)
        self.assertIn('preview.removeCallbacks(zoomUpdate)',scanner)
        self.assertIn('!scans.current(cameraGeneration)',scanner)
        self.assertIn('zoom.supported() ? View.VISIBLE : View.GONE',scanner)
        script=ROOT/'scripts/build-companion-wp5b2-local.sh'
        subprocess.run(['bash','-n',str(script)],check=True)
        self.assertIn('companion-wp5b2-local/bolt12-pay-companion-wp5b2-local.apk',script.read_text())

    def test_pinch_and_slider_use_the_same_real_camera_zoom_and_lifecycle_guard(self):
        scanner=(JAVA/'PairingScannerActivity.java').read_text()
        self.assertIn('ScaleGestureDetector',scanner)
        self.assertIn('selectZoom(zoom.scaled(zoomValue,detector.getScaleFactor()))',scanner)
        self.assertIn('selectZoom(zoom.at(progress))',scanner)
        select=re.search(r'private void selectZoom\([\s\S]*?\n    }',scanner)[0]
        self.assertIn('!foreground || !scans.current(cameraGeneration)',select)
        self.assertIn('zoomValue=zoom.clamp(value);showZoomValue()',select)
        self.assertIn('preview.postOnAnimation(zoomUpdate)',select)
        self.assertIn('zoomSlider.setProgress(zoom.progress(zoomValue))',scanner)
        self.assertIn('MotionEvent.ACTION_CANCEL',scanner)
        self.assertIn('pinch.setQuickScaleEnabled(false)',scanner)

    def test_scanner_safe_padding_accounts_for_system_bars_and_landscape_cutouts(self):
        scanner=(JAVA/'PairingScannerActivity.java').read_text()
        self.assertIn('setDecorFitsSystemWindows(false)',scanner)
        self.assertIn('setOnApplyWindowInsetsListener',scanner)
        self.assertIn('WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()',scanner)
        self.assertIn('getSystemWindowInsetBottom()',scanner)
        self.assertIn('cutout.getSafeInsetRight()',scanner)
        self.assertIn('ORIENTATION_LANDSCAPE ? 24 : 32',scanner)
        self.assertIn('dp(spacing)+bottom',scanner)
        self.assertIn('content.requestApplyInsets()',scanner)
        script=ROOT/'scripts/build-companion-wp5b3-local.sh'
        subprocess.run(['bash','-n',str(script)],check=True)
        text=script.read_text()
        self.assertIn('companion-wp5b3-local/bolt12-pay-companion-wp5b3-local.apk',text)
        self.assertIn('-Pbolt12PayParallelTest=true',text)
        self.assertNotIn('assembleRelease',text)
