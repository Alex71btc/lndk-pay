# Application screenshot plan

Use real captures of the released application. No generated UI, mockups or
third-party screenshots. The README contains the public receiving page, seven
selected desktop-demo captures and one current Android Companion image. All six
primary subjects are covered; optional additions are not linked until they exist.

## Available captures

| File in `docs/images/` | Pixels | Placement and selection |
| --- | --- | --- |
| `wallet-manager.png` | 1222 × 1054 | Clean Phoenixd-selected overview; prominent above the public receiving page. |
| `wallet-manager-lnd.png` | 1222 × 1054 | LND view in the expandable gallery; the original **Backend saved.** toast illustrates switching and is retained. |
| `lightning-address-manager.png` | 1222 × 1064 | Visible gallery image with independent example-alias assignments to both wallets. |
| `backend-setup.png` | 802 × 837 | Expandable gallery showing both integrations and active LND selection. |
| `public-alias-page.png` | 802 × 896 | Previously approved public receiving-page example, prominently shown. |
| `onchain-management.png` | 622 × 950 | Complete LND payment dialog with manual UTXO selection and fee controls; synthetic regtest example. |
| `onchain-review.png` | 622 × 488 | Supplementary review dialog showing recipient amount, fee and selected input. |
| `lightning-history.png` | 1124 × 909 | Complete synthetic history cards with BOLT12 payer notes, wallet attribution, a Zap and expanded historical fiat details. |
| `android-companion.png` | 360 × 780 | Current Companion settings, shown at original width; the supplied phone image is retained byte for byte. |

The desktop-demo images are crops of original 1920 × 1080 screenshots. Their pixels
are unchanged, with no scaling or redraw; only outer margins, the scrollbar and
unrelated lower sections are outside the crops. Embedded metadata is removed.
The demo screenshots are captioned as synthetic example data.

The Companion image shows the real, existing notification/handoff app. It is
not a preview of the planned full native client. Its visible server hostname is
the maintainer's already public address; no pairing token, credential or pairing
QR is shown. The second supplied phone view repeats the notification options
and was omitted from the compact gallery.

The clean wallet view is used as the main image. A toast-free LND replacement
is optional; the existing LND toast is suitable for the supplementary view.
Partial-page tools lists, repeated setup fragments and password-field views
were not selected because they add little to the concise showcase.

`docs/images/public-alias-page.png` is a lossless 802 × 896 crop of the
maintainer's original 1920 × 1080 PNG from 11 December 2026. Empty side margins,
the scrollbar and later alias cards are outside the crop. No pixels were
rescaled or redrawn; embedded metadata was removed. The receiving QR decodes
to `bolt12@alex71btc.com`, exactly matching the previously approved QR.
Both displayed alternative alias cards are complete.

## Subjects and placement

For a demo/showcase, use English and the same dark theme as the public-page
capture. Synthetically populated views from a real running demo instance are
suitable; their captions should identify them as demo data. Show the real UI
without replacing controls or drawing balances into a screenshot.

All deliverables belong in `docs/images/`. Dimensions below are capture
targets, not a reason to stretch, upscale or alter a real application view.

| File | Subject | Suggested aspect ratio and pixels | README position |
| --- | --- | --- | --- |
| `wallet-manager.png` | Wallet Manager in Dual mode, Pay/Receive actions and both backend choices; hide private balances and identifiers before capture. | Landscape, about 16:10; 1600 × 1000 or larger at the same layout. | First prominent image, after the vision and before Features; full width. |
| `public-alias-page.png` | Public homepage/directory, standard receiving address and QR code, alternative aliases, and variable/fixed amount examples. Include a separate alias-page view only if it improves clarity. | Portrait, about 4:5; 1200 × 1500 or a natural-height crop. | Second prominent image, immediately after Wallet Manager; full width. |
| `onchain-management.png` | Existing LND wallet's on-chain history and UTXO selection, fee information and available RBF/CPFP actions. A separate Phoenixd view can illustrate splice tracking. | Landscape, about 16:10; 1600 × 1000. | Application Screenshots gallery after the roadmap; wallet management group. |
| `lightning-address-manager.png` | Independent standard receiving backend, alias management and DNS publication status. | Landscape, about 16:10; 1600 × 1000. | Same gallery group, below the on-chain image. |
| `lightning-history.png` | Lightning History with one historical fiat rate detail expanded; keep private payment data out of the capture. | Landscape, about 16:10; 1600 × 1000. | History and Android gallery group. |
| `android-companion.png` | Existing Companion's native scanner or settings with independent currency selection; no pairing token or credential QR. | Portrait, about 9:19.5; native phone resolution, e.g. 1080 × 2340. | History and Android group, centered at about 320–360 CSS pixels wide. |

All six primary subjects are now illustrated. Use separate views if a dialog
hides the main feature. Optional supplementary
captures are `phoenixd-onchain.png` for swap-in/splice tracking and
`nwc-connections.png` for connection permissions and budgets without showing
any real or active connection string. A second Companion capture may show the
native scanner if the main image uses settings. Do not show a pairing QR.

Cloudflare administration images are separate setup documentation. Capture
generic values such as `yourdomain.com` and `admin@yourdomain.com`, without
personal email addresses, account URLs or unrelated browser tabs.

Keep images in a single column so text and controls remain readable on mobile.
For supplementary captures, GitHub-compatible `<details>` groups may contain
the supporting gallery images; keep the two main images visible. Do not hide setup
instructions or their existing anchor targets with the gallery.

## Capture quality

- Save the original lossless PNG, without passing it through a messenger,
  document editor, JPEG export or a resized chat preview.
- On Ubuntu, use the screenshot overlay opened by the Print key and attach
  the saved PNG as a file. Capture only the relevant page/window at its actual
  resolution. If the current display has too few pixels, use a larger real
  capture or a browser capture with higher pixel density; enlarging an existing
  bitmap does not recover detail.
- Keep a comfortable browser viewport and readable UI text. Do not zoom out to
  squeeze a whole long page into one small image. Prefer a useful crop or
  multiple views. Keep the same language and color theme across the gallery.
- Inspect the original at 100% and at the README's expected display width.
  The README should scale images down for display while preserving the original
  pixel dimensions in the repository. Avoid fixed widths larger than the page.

## Review before adding an image

Inspect the entire frame, QR contents and embedded metadata. Exclude private
Lightning/Bitcoin addresses, wallet/node identifiers, financial history, NWC
connection URLs, nsec keys, credentials, pairing links/QR codes, notifications,
browser tabs and unrelated background windows. Prefer hiding information in
the app before capture. Remove sensitive metadata from the final image and
inspect it again after export.

On 11 December 2026, the maintainer explicitly approved the public addresses
`bolt12@alex71btc.com`, `sats@alex71btc.com` and `donations@alex71btc.com`, and
the public receiving QR in the supplied homepage screenshot. This approval does
not cover private wallet data or a different QR payload. Verify a replacement
capture's QR as well. The supplied chat preview is not used as a high-resolution
source.

For each remaining approved file, extend the gallery with its image and a short
factual caption. The **Application screenshots** section already contains real
images; keep it limited to views that add a distinct capability.
Check every image path before adding it. Preserve all existing Cloudflare
setup screenshots and architecture diagrams.
