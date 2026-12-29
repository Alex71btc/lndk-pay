# BOLT12 Pay Android Companion

Version **1.2.3** (code 22) labels incoming AMP settlements on compatible
servers. Install over 1.2.2 to retain pairing and settings. Existing v1
messages still work. Amounts in notifications use whole sats. The native
scanner supports zoom and tap-to-focus.

**Push notification prerequisite:** Install a UnifiedPush distributor such
as ntfy or Sunup on your Android phone. You can use ntfy.sh or your own
ntfy server. A server alone is not sufficient without an Android distributor.
The Companion reports a missing distributor during pairing.


This is a deliberately small Android intent receiver, not a wallet. It registers for
`lightning:` links containing BOLT11 invoices, BOLT12 offers, or Lightning addresses
and for Amethyst's BIP321 handoff. It passes only a validated Lightning target to the
existing BOLT12 Pay web payment form. Bitcoin-only and raw LNURL inputs are rejected.

The configured server must be the exact clean HTTPS origin where this version of the
BOLT12 Pay web app and its `/pay-intent` route are available. Payment data is placed in
a URL fragment and moved into same-tab `sessionStorage` by `/pay-intent`, so it is not
sent in HTTP requests or login redirect parameters. The web UI only pre-fills the
payment form; the user must still review and explicitly start every payment.

## Pairing and the saved server address

The pairing QR uses the HTTPS origin of the browser that creates it. A QR created
over a local address therefore contains that local address; the app does not infer
or discover a public domain. The notification distributor endpoint is a separate
value and never becomes the saved BOLT12 Pay server address.

First pairing without a saved server keeps the QR address. Re-pairing at the same
HTTPS origin keeps the existing address. If the addresses differ, Android asks
before changing either the endpoint or pairing data. Choose **Keep saved address**
only after confirming both URLs belong to the same instance, or **Use QR address**
for the intended new endpoint/instance. Cancel preserves the configuration. A
copied public VAPID key is not proof that two origins are the same instance;
no credentials are sent to another host to discover its identity.

Changing a saved address while paired also asks whether it is the same instance.
Only that explicit decision allows the existing notification credentials to be
used at the new address. Choosing a different instance disconnects the local
notification pairing and requires a new pairing. Payment comment preferences
remain unchanged. The remote device entry is not automatically deleted.

Re-pairing at the retained origin with the same notification key and mode keeps
the active registration until the replacement is confirmed. Certificate and
connection failures do not replace the endpoint or disable TLS verification.
Pending pairing still needs to finish; it is not shown as a completed pairing.
Requests capture their origin and credentials together. Responses belonging to
an earlier pairing/address cannot replace the current device token or status.
Old installations bind their existing credentials to the already saved origin
before handling a new QR link. History links keep their existing parameters.

### Local WP5b test APK

From the repository root, run:

```bash
bash scripts/build-companion-wp5b-local.sh
```

This uses the retained local debug signing key and the existing opt-in
`com.bolt12pay.companion.test` identity, runs Android unit tests, and writes the
verified APK to `backups/companion-wp5b-local/bolt12-pay-companion-wp5b-local.apk`.
It does not install an app or replace the published APK, and reads the version from
the Gradle configuration. Production signing is unchanged. The build needs a local Gradle
environment that permits its file locks and local sockets.

For acceptance, test first pairing, then create a new QR using the local URL
while the public HTTPS URL is saved. Verify **Keep saved address**, cancellation,
and the explicit QR-address choice. Also test a separate instance and a manual
same-instance endpoint change. A certificate error must leave the saved URL
unchanged. Check that comment preferences persist and that existing Lightning
History and On-chain History notification links still open the selected row.

## Test from Android Studio

1. Open this `android-companion` directory as a project.
2. Run the `app` configuration on an emulator or Android device.
3. Enter the public HTTPS origin of the BOLT12 Pay server once.
4. Trigger a chooser with ADB, using non-payable test strings:

   ```text
   adb shell am start -a android.intent.action.VIEW -d 'lightning:lno1abcdef123'
   adb shell am start -a android.intent.action.VIEW -d 'lightning:lnbc10u1abcdef'
   adb shell am start -a android.intent.action.VIEW -d 'lightning:satoshi@pay.example.com'
   adb shell am start -a android.intent.action.VIEW -d 'bitcoin:?lno=lno1abcdef123'
   ```

Select **BOLT12 Pay** in the Android chooser. The browser should open `/pay`, with the
target pre-filled and no payment started.

## Native pairing QR scanner (local WP5b.1)

**Scan pairing QR code** below the pairing-management button opens a private
camera screen for both first pairing and re-pairing. Camera permission is requested
only there. Denied permission or unavailable hardware leaves the existing link-based
pairing flow available. Cancel returns without changing the saved pairing.

The scanner uses Android Camera2 and the pinned Apache-2.0
[ZXing Core 3.5.4](https://github.com/zxing/zxing/tree/zxing-3.5.4/core) decoder.
Core has no runtime dependencies; Google Play Services, ML Kit, CameraX and an
external scanner application are not required. Camera images are processed in
memory, never saved or uploaded, and the scanner screen blocks screenshots and
recent-app snapshots. Frames, camera sessions and the decoder thread are closed
on pause, exit or a successful scan. Late camera-open callbacks remain deliverable
on the main looper so they can close a camera opened after cancellation.

Only `bolt12pay://pair?...` contents accepted by the shared `PairingLink` parser
can leave the scanner. Payment QR codes and ordinary URLs never open automatically.
The validated result re-enters the existing deep-link handler and WP5b endpoint
dialogs. Multiple frames claim a result only once; pausing invalidates queued
results. No scanned URI or camera image is placed in logs or saved instance state.

The v0.4.2 QR format does not include an expiry proof. Token expiry and one-time
use are checked by the existing server pairing flow, not guessed by the scanner.
A rejected token does not complete pairing; re-pairing the retained connection
continues to preserve the active registration until confirmation. External QR
scanners and the web-app/Companion handoff use the same path as before.

Build the separate local test application from the repository root:

```bash
bash scripts/build-companion-wp5b1-local.sh
```

Output: `backups/companion-wp5b1-local/bolt12-pay-companion-wp5b1-local.apk`.
The existing local test key, `.test` application identity and the version from
Gradle are retained. The published APK and production signing are unchanged. The
first build resolves the new pinned dependency from Maven Central.

On a real phone, test permission denial and retry, a v0.4.2 pairing QR on another
screen, cancel/back/backgrounding, a non-pairing QR followed by a valid one,
portrait/landscape preview, and re-pairing with a saved public HTTPS address.
Also verify the unchanged web-app pairing handoff and notification deep links.

### Scanner camera zoom (local WP5b.2)

The compact slider appears only when the camera reports a usable zoom range.
Android 11+ uses `CONTROL_ZOOM_RATIO` when available, including supported
ultrawide zoom-out. Other cameras use a centered `SCALER_CROP_REGION` bounded by
the sensor active array and maximum digital zoom. Distortion-correction mode is
accounted for when selecting the sensor coordinate system. Both controls are
applied to the same capture request targeting the preview and QR-analysis stream;
the preview matrix is used only for orientation/aspect ratio.

Slider updates are coalesced per UI frame, stop on pause, and are not permanent
polling. The selected factor survives rotation and is clamped again when the
camera reopens. Cameras without zoom keep normal scanning. Unsupported hardware
requests restore the last working capture state without changing pairing data.
Labels and accessibility text use all five app languages.

Build the separate test APK with:

```bash
bash scripts/build-companion-wp5b2-local.sh
```

Output: `backups/companion-wp5b2-local/bolt12-pay-companion-wp5b2-local.apk`.
The same retained test key and `.test` identity are used; application versions
and production signing are unchanged. Test slider endpoints and intermediate
values on a phone, rotation/backgrounding, a camera without zoom if available,
and the unchanged endpoint-selection/pairing flow.

### Pinch zoom and scanner safe area (local WP5b.3)

Two-finger pinch on the camera preview and the slider share the same bounded
Camera2 zoom value. Pinching updates the slider, and dragging the slider becomes
the starting value for the next pinch. Neither gesture scales only the view.
System-bar and display-cutout insets are applied once to the screen padding;
the cancel button keeps an additional 32 dp bottom gap in portrait and 24 dp
in landscape, above the system navigation area. Camera and pairing lifecycle
rules remain unchanged.

Build the separate test APK with `bash scripts/build-companion-wp5b3-local.sh`.
Output: `backups/companion-wp5b3-local/bolt12-pay-companion-wp5b3-local.apk`.
The retained test key and `.test` identity are used, without changing production
signing, application versions or the published APK. On a phone, alternate pinch
and slider input at both range limits, rotate, background, cancel and reopen;
check both gesture navigation and three-button navigation where available.

The public standard-receiving card now encodes the published `user@domain`
address directly, not its resolved offer or a bech32 LNURL payload. Plain names
are inputs to BIP353 and LUD-16 address resolution; our web scanner, PWA handoff
and Companion payment-link parser accept this format. The wallet button uses
`lightning:user@domain`, also accepted by these handlers. Payment still requires
a wallet supporting the address's published protocol; displaying an address
does not add LNURL to a BIP353-only destination or BIP353 to an LNURL-only one.
Distinct standard addresses have a BIP353/LNURL selector, initially BIP353.
Identical addresses share one QR labelled **BIP353 · LNURL**. The QR, displayed
text, clipboard and wallet link always use the selected address. Clicking the
QR or address copies it with the existing temporary confirmation. Test all four
configurations (combined, separate, BIP353-only, LNURL-only), privacy opt-out,
keyboard operation, and scanning with an address-capable wallet.

Incoming payment notifications can optionally show a genuine BOLT12 payer note,
Keysend message, Lightning Address/LNURL comment, or the description of a BOLT11
alias-fallback invoice generated by this app. The local **Show payment comments**
switch is off by default and persists across app restarts. Other technical invoice
descriptions are excluded, and the public lockscreen notification remains generic.

## Build the signed release APK

Release builds must use the same private signing key for every published version. Keep
the key and its properties file outside this repository and back them up securely.

Set `BOLT12_PAY_SIGNING_PROPERTIES` to an absolute Java-properties file containing:

```properties
storeFile=/absolute/path/to/bolt12-pay-release.jks
storePassword=...
keyAlias=bolt12-pay
keyPassword=...
```

Then build and verify the production artifact:

```text
BOLT12_PAY_SIGNING_PROPERTIES=/absolute/path/to/signing.properties ./gradlew clean testReleaseUnitTest lintRelease assembleRelease
```

The signed APK is written to `app/build/outputs/apk/release/app-release.apk`.


### On-chain notifications and reported version

Companion 1.2.3 (version code 22) includes the encrypted on-chain event type
introduced in 1.2.0. It reports version
name, version code and `onchain_v1` during pairing/subscription updates and on
opening the paired app or refreshing its status. The server can show a targeted
update hint while keeping older Lightning-only devices paired. Browser handoff
metadata is negotiated so older server versions can retain their existing
pairing flow. Publish the correctly signed updated APK together with the server
feature; the development parallel test APK is not the production download.

The APK bundled in this source checkout is the signed production-identity
1.2.3 artifact. Its signing certificate matches the previous published APK;
an ordinary update preserves settings and pairings. Source-bundle validation
does not publish an APK or update an existing release download.


Keep the parallel test signing identity outside temporary build directories.
For the current local test build, `ANDROID_USER_HOME` points to the ignored
`backups/android-companion-test-signing` directory; its debug keystore must stay
local and must never enter a source archive, release artifact or Library upload.
The first code-18 parallel APK used a temporary key lost at reboot. Code-19
therefore requires one uninstall/re-pair of that test app. Subsequent parallel
updates can reuse the retained key. Production release signing is unchanged.

## Optional fiat notifications (local WP5c)

**Show fiat estimates** is off by default. Its currency selector is local to this
Companion installation, independent of the browser wallet's saved selection and
the payment-comment setting. Sats remain in the notification title; the private
body may add a localized **Now ≈** estimate in the selected fiat currency.
Public lockscreen versions and channels configured as public omit the estimate.

The server adds only existing spot-cache entries younger than five minutes to
the encrypted payment notification. The Companion reports its selected currency through the existing authenticated
client-capability report when fiat is enabled, on preference changes and on resume.
The existing server push worker asynchronously maintains only currencies requested
by enabled devices, using the existing RateCache and its freshness/cooldown rules.
No rate lookup is awaited by payment dispatch and no new periodic timer is added.
Each currency carries its own cache timestamp; delayed delivery or missing rates
still results in sats only. This is a current estimate
at delivery, not a historical valuation at settlement. Old servers, including
v0.4.2, omit the optional data and continue to deliver ordinary notifications;
older Companions ignore the added optional field.

Build the separate test APK with `bash scripts/build-companion-wp5c-local.sh`.
Output: `backups/companion-wp5c-local/bolt12-pay-companion-wp5c-local.apk`.
The existing test key and `.test` identity remain in use. No production APK,
version or signing configuration is changed.

WP5c.1 local build: `bash scripts/build-companion-wp5c1-local.sh` produces
`backups/companion-wp5c1-local/bolt12-pay-companion-wp5c1-local.apk` using the
retained test key and `.test` identity. Existing pairings need no renewal: open
the updated app, enable fiat and select the currency. A first missing quote is
loaded asynchronously, so that notification may still show sats only.
