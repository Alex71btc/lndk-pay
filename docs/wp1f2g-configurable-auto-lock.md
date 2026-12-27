# WP1f.2g – Configurable NWC Auto-Lock

Date: 2026-12-27
Status: **implemented; targeted host tests passed; release-image and manual acceptance pending**.
Branch: `feat/v0.4.6-wp1a`; signed base: `e7a7aa59f1c744906b71db0110c1fdfb80cf9944`.

WP1f.2f, WP1f.2f.1 and WP1f.2f.2 were accepted by the maintainer before this work. Their uncommitted changes, all other worktrees and both existing acceptance instances are preserved.

## Findings before the change

- `app/backend/app.py`: NWC unlock previously created an independent in-memory session with **180 seconds of absolute lifetime** (`NWC_SESSION_TTL`), not an inactivity timeout. The Pay cookie has a separate absolute lifetime (default `PAY_UI_SESSION_TTL=1800` seconds). NWC authorization required a valid Pay session, but the NWC token itself was not bound to the Pay token that originally authorized it.
- `app/assets/shared-tools.js`: the frontend used the server's remaining lifetime for its one-shot deadline. Opening the section, returning to the page and reading connections could not renew the server deadline. Typing, choosing permissions/relays and working on a dialog did not renew it either. This explains the short lock during an otherwise active edit.
- Reload starts with no in-memory URI or QR. Existing valid cookies may authorize a fresh list read. Tabs on the same origin share cookies. The old NWC cookie's Max-Age was tied to the absolute NWC deadline, and secure-page reissue did not extend it.
- The existing lock path invalidates the server session; the local lock clears the editor, URI, QR, cached connection data and the replay display timer. The QR generation guard prevents an in-flight render from repopulating a cleared QR. Pagehide removes the presentation without modifying financial or relay state. No browser storage of passwords or NWC unlock tokens is introduced.

## Chosen architecture

A single persistent setting, `nwc_auto_lock_minutes`, in the existing application configuration: 1, 5, **15 (default)**, 30, 60 or 0 (Never). Missing settings, both on new and old installations, resolve to 15. Invalid stored values fall back to 15; invalid API values (including floats, booleans, strings, unknown fields and out-of-range values) are rejected. No migration or additional dependency is required.

The old `NWC_SESSION_TTL` environment knob (not part of the checked-in deployment configuration) is deliberately retired; keeping it as a competing frontend/backend policy would defeat deterministic selection. Existing deployments explicitly setting that variable must use the new NWC security preference instead. `PAY_UI_SESSION_TTL` is unchanged.

- The existing bounded in-memory Pay/NWC stores and `_UI_SESSION_LOCK` remain authoritative. NWC unlock binds the child to its exact authenticated Pay token. Parent expiry, logout, capacity eviction or credential revocation prevents further use of that child. A new Pay login cannot restore an old NWC token.
- Deadline = minimum of the parent's absolute deadline and last acknowledged activity + selected minutes. Never omits only the second term. With the default 30-minute Pay lifetime, even 60 minutes and Never cannot extend beyond the remaining Pay session. The cookie remains valid for at most the parent lifetime, while the server rejects an expired child irrespective of the cookie.
- Only a valid NWC unlock and valid Pay authentication authorize a duration change. The existing middleware enforces CSRF on writes and rejects cross-origin writes. The dedicated atomic configuration mutation changes only this field. Generic and optimistic setup saves preserve it even if their snapshot predates the preference. The new value applies to all still-valid unlocks using each unlock's own last activity; expired sessions are never revived. The initiating setting change qualifies as activity. An unconfirmed file write revokes the NWC unlocks conservatively; the operator must unlock again and read the actual configuration.
- Public API/session responses use the existing no-store headers. The added response fields contain no credentials.
- No new durable session store; a process restart invalidates all UI sessions as before. Only the preference survives.
- No NWC runtime, permission evaluation, budget, payment, replay, Early Read Access, atomic unified save or Khatru change.

### API

| Method/path | Meaning |
| --- | --- |
| GET `/api/admin/nwc/session` | Read current lease; never renew. |
| POST `/api/admin/nwc/activity` | Renew inactivity for the currently authorized NWC session; never extend Pay or restore expired sessions. |
| PATCH `/api/admin/nwc/auto-lock` | Strict body `{"minutes": 15}`; atomically persist choice and update valid sessions. |
| GET `/api/admin/nwc/connections` | Existing list also returns current lease information, with a second auth check before disclosure. |
| POST `/api/admin/nwc/unlock` | Existing password challenge; now issues a child token bound to the parent Pay session. |
| POST `/api/admin/nwc/lock` | Existing server-side revocation, with local clearing and cross-tab notification. |

Lease payload: `timeout_minutes`, `expires_in` (remaining seconds, capped by Pay) and an in-process increasing `session_revision`. The latter prevents out-of-order UI responses from reinstating an older policy. It is not a token, persistent state, or payment revision. Never still returns a finite remaining Pay lifetime.

### Browser behavior

The selector appears in the unlocked NWC area near the existing manual lock. Its changes are saved immediately after successful server confirmation; the warning for Never and a tooltip about the Pay lifetime are translated in all five languages. No visible countdown was introduced.

Trusted input, change, keydown, targeted pointerdown and click inside the open NWC section or its own enlarged QR dialog report activity. Mouse movement, synthetic events, network responses, tab focus, wallet traffic and timers cannot renew the server session. The client coalesces real activity to at most one in-flight request and one attempt per five seconds; the server also caps finite lease extensions to one per five seconds. This means expiry may be conservatively up to roughly five seconds earlier than the last actual interaction, plus transport/rounding time. No trailing background keepalive is used.

A local deadline is based on the confirmed relative server lifetime and the start time of its request, not the selected duration or a browser/server epoch comparison. Slow or failed responses cannot add unconfirmed time. Focus and visibility revalidate, without replacing an open editor. Same-origin tabs signal only “refresh” and “lock” through BroadcastChannel, never a secret or URI; the receiving tab reads its own authoritative lease or removes its local presentation. A single 30-second **read-only** revocation check runs only while the UI is unlocked and the document visible. It stops while hidden or locked. This is not a keepalive: the GET cannot extend inactivity. It also bounds detection of revoked cookies from different admin pages/origins when no local signal arrives. Local pagehide, deadline and explicit lock retain the existing sensitive-data cleanup. A failed manual lock still clears the local display and reports unconfirmed server revocation, rather than claiming success.

The browser cannot prove that a human caused an authenticated HTTP request; trusted event detection prevents ordinary application background activity from extending the lease, not malicious code already executing with the authorized origin. Existing CSP, CSRF, HttpOnly cookie policy and absolute parent lifetime remain essential. Browser suspension or a broken network may delay display synchronization, but not server enforcement. A conservative local deadline may clear the presentation even while another tab's session is still valid; reopening can read the valid cookie without storing the password. Wall-clock handling follows the existing server session implementation.

## Files changed specifically for WP1f.2g

- `app/backend/app.py`, `app/backend/config.py`
- `app/assets/shared-tools.js`, `app/assets/i18n/pay.js`
- `app/frontend/admin/index.html`, `app/frontend/admin/relay.html`, `app/frontend/public/index.html`
- `app/i18n/pay/{de,en,es,fr,pl}.json`
- `app/tests/test_nwc_auto_lock.py`, `app/tests/nwc_auto_lock_ui.cjs` (new)
- `app/tests/test_ui_session_budgets.py`, `app/tests/test_ui_cookie_security.py`, `app/tests/test_ui_password_sessions.py`, `app/tests/test_backend_ui.py`, `app/tests/nwc_reassignment_ui.cjs`, `tests/test_pwa_handoff_assets.py`
- This report. Operator-side release helper: `../verify-wp1f2g.sh` (outside repository).

Cache revisions: shared-tools **17 → 18** in admin and public; pay translations **92 → 93** in both and the relay manager. The PWA's network-only fetch/cache cleanup stays unchanged and is tested at the new URLs. No cache purge or DNS/Tunnel operation was performed.

## Targeted test results

Actual host interpreter: existing local Python environment, isolated temporary config/data. No acceptance volumes. `../wp1f2g-local-final.log`: **43/43 passed**, comprising 12 new HTTP/config/clock tests, 10 bounded-session/credential tests, 4 cookie-security tests, 13 password-session tests, one API route-policy test, one synthetic signed NWC dispatch regression and two Node controller harness tests. The initial local run exposed a missing parent-token argument in an existing test fixture, corrected without weakening its capacity/revocation assertions.

New coverage includes every duration, default, strict validation, persistence across session-store reconstruction, manual lock, inactivity and explicit renewal, Never or 60 capped by Pay expiry, no revival on a fresh Pay login, shared-cookie tabs, independent sessions, shortened settings, a simulated caller expiry during commit, stale config writes, uncertain persistence and no changes to worker bindings. Existing cookie/auth tests verify secure flags, credential changes and parent/child expiry. The actual signed-event dispatch test uses synthetic requests and mock dispatch, no payment. Node harnesses exercise trusted/untrusted events, read-only revalidation, five-second coalescing, lock/expiry, late answers, URI/QR cleanup, hidden/visible transitions, cross-tab signals, and preservation of existing relay-reassignment behavior. No real browser visual acceptance was performed.

Four additional targeted PWA/reference tests: **4/4 passed**. JavaScript syntax for both assets, translation generator/check (1309 keys × five languages) and `git diff --check` passed. Total **47 targeted checks/tests passed** (43 unittest cases including two UI harnesses, plus four PWA cases; syntax/i18n/diff not counted). The worktree remains on the signed starting commit; nothing staged.

Docker daemon returned permission denied in this environment. The original signed-checkpoint release image has therefore not been exercised for this change here. `../verify-wp1f2g.sh` is prepared and Bash syntax checked. It uses the previously verified original image ID, read-only code mounts, isolated tmpfs data, no network and no build/pull. It runs the 41 Python cases in the release image, the two Node harnesses and four PWA checks on the host. The equivalent host commands and the actual helper in `--local` mode were both executed successfully (41 Python + two Node harnesses + four PWA checks; `../wp1f2g-script-validation.log`).

## Manual acceptance

After the operator updates both existing test containers using their usual existing development bind-mount/update procedure, without clearing either database or rebuilding an image:

1. In either NWC Manager unlock normally; confirm 15 minutes by default on a config without saved preference. Change to 1 minute. Reload, reopen and unlock as required; confirm the selected preference survives.
2. Keep the edit form or enlarged NWC QR open. Interact at intervals less than a minute and continue past one minute overall. Confirm no unwanted lock. Stop interacting for one minute: verify edit/URI/QR are cleared. Do not rely on an exact subsecond deadline.
3. Two tabs of the same origin: verify activity in one renews the shared lease, and manual lock in one clears the other. Shorten duration and check both tabs. Check background/return and reload.
4. Save 5, 15, 30, 60, and Never, verify warning for Never and manual locking for each. With Never, confirm Pay logout/expiry still blocks NWC; re-login alone must not restore old NWC authorization. Restore 15 minutes for normal use.
5. Check translated selector/hint and verify the new actual asset URLs from the local and Cloudflare origins; the existing cache comparison helper can be reused. No cache purge should be necessary. Confirm an existing client connection remains usable independently of the NWC management UI's lock (read-only operation; no real payment needed).

Neither test container nor its configured data was changed in this task. Release image and manual acceptance are pending. WP1f.3, AMP, NIP-39 and all subsequent work remain untouched; no commit, push, release, migration or build.
