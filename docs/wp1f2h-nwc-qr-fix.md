# WP1f.2h – NWC QR Code Fix

Date: 2026-12-27
Status: implemented; targeted offline QR tests passed with one documented physical-resolution stress limit; practical Amethyst acceptance pending.
Branch: `feat/v0.4.6-wp1a`; unchanged signed base: `e7a7aa59f1c744906b71db0110c1fdfb80cf9944`.

## Cause and scope

The existing QRCodeJS 1.0.0 drawing placed modules directly against the 220px canvas edges. The surrounding generic QR box supplied only CSS padding, reduced to 4px by shared-tool styling; that did not guarantee four whole modules. When the NWC QR was enlarged, the existing QR dialog copied the canvas image rather than the padded container. Its inherited rounded image corners and arbitrary scaling further reduced scan reliability. The stored URI itself was not changed by enlargement.

All NWC QR entry points share `renderNwcQr` (created and selected connections, card Show QR and the edit/relay result). The ordinary inline enlargement and edit-result QR now use the same NWC-specific enlargement helper. Other payment and Companion QR paths are unchanged.

## Correction

- Continue using the same SRI-pinned QRCodeJS 1.0.0 library and error correction M. Read its matrix and render it into an opaque canvas at eight integer pixels per module, with a white quiet zone of exactly four modules on every edge. Every black module is a solid integer rectangle. The quiet zone is part of the actual raster and therefore survives image serialization/enlargement.
- Retain the exact complete URI; no shortening, rewriting, logo, or network QR-generation service.
- Square, unclipped NWC-only canvas/image surfaces. White raster independent of theme. Responsive inline display up to 400px, enlarged image up to 620px. Prefer whole CSS pixels per module using progressive CSS round() where supported; otherwise fill available width with pixelated rendering. On small screens the dialog can scroll rather than excessively shrinking the QR vertically.
- Retain existing pairing authorization, generation guard, URI/QR clearing and generic QR copy/close handling. At QR capacity overflow show the existing failure hint instead of truncating the URI or displaying a stale QR.
- No changes to the NWC runtime, auto-lock mechanism, replay, payment, relay or backend code.

## Verification

A locally installed copy of QRCodeJS was found with SHA384 matching the existing CDN SRI exactly. The reproducible offline test uses that copy's **real encoder**, the actual NWC canvas painting code in a pixel-recording DOM harness, and the already installed system libzbar/Pillow for independent image decoding. It does not vendor libraries or change application dependencies.

Synthetic test cases: 193-byte private, 203-byte external, 282-byte shared-path, 1,111-byte long and 2,028-byte near-capacity URI. All five source rasters have exactly black/white pixels, aligned modules, a four-module quiet zone on all sides and byte-for-byte identical data when decoded. The enlarged dialog receives the same raster bytes; its displayed/copyable URI is unchanged. The harness verifies CSS geometry, responsive sizing rules, both enlargement entry points, capacity failure and clear-during-generation behavior.

**24/25 independent decodes** succeeded at native raster size and modeled display sizes (280 CSS px at 1x and 2x, 400px inline, 620px enlarged, with integer-module sizing as applicable). All required cases succeeded. The only narrowly constrained stress miss is a near-capacity 2,028-byte, 169-module QR displayed at 280 physical pixels (less than two pixels/module including border). The same QR succeeded at the higher-density narrow display and larger display sizes. This is a physical resolution limit, not lost data; use the larger QR view/display for unusually long URIs. The test deliberately reports this miss and does not permit a wrong decoded URI.

Two affected existing Node UI harnesses (NWC reassignment and auto-lock) and two targeted PWA/cache tests passed. JavaScript syntax and Git diff checks passed. No actual browser screenshot was obtainable in this execution environment (installed snap browser runtime unavailable for headless rendering); modeled raster scaling is not a claim of native visual or Amethyst camera acceptance. Local isolated test HTTP ports were also inaccessible from this session. Both acceptance instances and volumes are untouched.

Offline command (existing local copy; path may be replaced by any exact SRI match):

```bash
cd "$HOME/Documents/Codex/2026-12-20/new-chat-3/work/v046-wp1a"
python3 app/tests/nwc_qr_decode.py \
  "$HOME/specter-2110/venv/lib/python3.10/site-packages/cryptoadvance/specter/static/qr/qrcode.min.js"
```

## Changed files

- `app/assets/shared-tools.js` – NWC raster and both enlarged views; revision 18 → 19.
- `app/assets/shared-tool-cards.css` – NWC-only sizing/geometry; added explicit rev=1.
- `app/frontend/admin/index.html`, `app/frontend/public/index.html` – consistent references to both changed assets.
- `app/tests/nwc_qr_render.cjs`, `app/tests/nwc_qr_decode.py` – new focused offline QR tests.
- `app/tests/nwc_reassignment_ui.cjs` – adapted existing synthetic QR-render stub; existing behavioral assertions retained.
- `tests/test_pwa_handoff_assets.py` – updated references and PWA network-only cache test for both assets.
- This report.

Generic QR-dialog assets, translations and PWA service worker were not changed. No cache purge, build, commit or push.

## Manual acceptance

Reload the existing local/tunnel test instance, using its current worktree mount. If needed, use the existing `../restart-wp1f2-test-instances.sh` (restart only, no recreate/reset); no restart should be necessary for a frontend-only change when assets are served directly from the bind mounts.

1. Select an existing synthetic/test NWC connection in the Wallet Manager and click Show QR. Inspect a clearly visible white quiet zone, square corners and crisp black modules.
2. Enlarge the QR from the inline card; also open the edit dialog's Show QR for a connection after relay reassignment. Verify both render correctly, including an integrated shared-domain URI (no need to perform a new relay reassignment).
3. Scan the enlarged QR with Amethyst on the intended device. Verify it reads the complete connection, including relay path and token; use only the operator's test connection. Compare via the existing copy action locally if needed. No real payment necessary.
4. Verify local and tunnel pages load `/assets/shared-tools.js?rev=19` and `/assets/shared-tool-cards.css?v=wp69-offer-icons&rev=1`. No manual cache purge should be needed.
5. Existing manual lock and URI/QR clearing must continue behaving as before.

Amethyst scan acceptance remains explicitly pending. WP1f.3 and subsequent work remain untouched.
