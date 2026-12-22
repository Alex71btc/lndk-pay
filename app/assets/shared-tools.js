// Authenticated tools used by the Wallet and Lightning Address Manager.
(() => {
  const scriptNonce = document.currentScript?.nonce;
  let qrLibraryRequest;

  function loadQrLibrary() {
    if (typeof QRCode === 'function') return Promise.resolve(QRCode);
    if (!qrLibraryRequest) {
      qrLibraryRequest = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        if (scriptNonce) script.nonce = scriptNonce;
        script.src = 'https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js';
        script.integrity = 'sha384-3zSEDfvllQohrq0PHL1fOXJuC/jSOO34H46t6UQfobFOmxE5BpjjaIJY5F2/bMnU';
        script.crossOrigin = 'anonymous';
        script.onload = () => resolve(window.QRCode);
        script.onerror = () => {
          script.remove();
          qrLibraryRequest = null;
          reject(new Error('QR library unavailable'));
        };
        document.head.appendChild(script);
      });
    }
    return qrLibraryRequest;
  }

  function connect({
    setStatus, copyText, readJsonOrThrow, errorToMessage, showErrorDetail, getCookie,
    dismissAndroidPaymentKeyboard = () => {}, companionNotice = false, openCompanion,
  }) {
    const t = (key, values) => window.Bolt12I18n.t(key, values, 'pay');
    const zapCard = document.getElementById('zapNotificationsSection');

    function setUiText(element, key, values) {
      element.dataset.i18n = key;
      if (values) element.dataset.i18nParams = JSON.stringify(values);
      else delete element.dataset.i18nParams;
      element.textContent = t(key, values);
    }

    function formatHistoryDate(value) {
      const date = new Date(value);
      return Number.isNaN(date.getTime()) ? String(value || '') : date.toLocaleString(window.getLang());
    }
    const identityAliasInput = document.getElementById("identityAliasInput");
    const identityPubkeyInput = document.getElementById(
      "identityPubkeyInput",
    );
    const identityRelaysInput = document.getElementById(
      "identityRelaysInput",
    );
    const identityNip05EnabledInput = document.getElementById(
      "identityNip05EnabledInput",
    );
    const identityZapEnabledInput = document.getElementById(
      "identityZapEnabledInput",
    );
    const identityResultOutput = document.getElementById(
      "identityResultOutput",
    );

    const nostrServerStatus = document.getElementById("nostrServerStatus");
    const nostrServerPubkey = document.getElementById("nostrServerPubkey");
    const nostrSignerDetails = document.getElementById("nostrSignerDetails");
    const toggleNostrServerSignerBtn = document.getElementById(
      "toggleNostrServerSignerBtn",
    );
    const toggleNostrServerSignerLabel = document.getElementById(
      "toggleNostrServerSignerLabel",
    );
    const regenerateNostrServerSignerBtn = document.getElementById(
      "regenerateNostrServerSignerBtn",
    );
    const regenerateNostrServerSignerLabel = document.getElementById(
      "regenerateNostrServerSignerLabel",
    );
    const nostrNotifyNsecInput = document.getElementById(
      "nostrNotifyNsecInput",
    );
    if (nostrNotifyNsecInput && !globalThis.CSS?.supports("-webkit-text-security", "disc")) {
      nostrNotifyNsecInput.type = "password";
    }
    const nostrNotifyStatus = document.getElementById("nostrNotifyStatus");
    const nostrNotifyPubkey = document.getElementById("nostrNotifyPubkey");
    const nostrSecretStoreStatus = document.getElementById(
      "nostrSecretStoreStatus",
    );
    const resetNostrSecretStoreBtn = document.getElementById(
      "resetNostrSecretStoreBtn",
    );
    const nostrNotifyChangeHint = document.getElementById(
      "nostrNotifyChangeHint",
    );
    const saveNostrNotifyKeyBtn = document.getElementById(
      "saveNostrNotifyKeyBtn",
    );
    const initializeNostrNotificationsLabel = document.getElementById(
      "initializeNostrNotificationsLabel",
    );
    let nostrServerSignerVisible = false;
    let nostrServerSignerConfigured = false;
    let nostrNotificationsConfigured = false;
    let nostrSecretStoreLocked = true;
    let nostrStatusCache = null;
    let nostrStatusRetryTimer = null;

    const companionPushSection = document.getElementById(
      "android-notifications",
    );
    const companionPushStatus = document.getElementById(
      "companionPushStatus",
    );
    const createCompanionPairingBtn = document.getElementById(
      "createCompanionPairingBtn",
    );
    const openCompanionPairingLink = document.getElementById(
      "openCompanionPairingLink",
    );
    const companionPairingQr = document.getElementById(
      "companionPairingQr",
    );
    const companionDevicesList = document.getElementById(
      "companionDevicesList",
    );
    let companionDevicesCache = [];
    let companionRequirements = {onchain_min_version:"1.2.0"};
    let companionPairingExpiryTimer = null;

    // ------------------------------------------------------------------
    // NWC DOM references
    // ------------------------------------------------------------------

    const nwcBackendFields = document.getElementById("nwcBackendFields");
    const nwcBackendSelect = document.getElementById("nwcBackendSelect");
    let nwcBackendInitialized = false;
    const nwcNameInput = document.getElementById("nwcNameInput");
    const nwcRelayInput = document.getElementById("nwcRelayInput");
    const nwcRelaySource = document.getElementById("nwcRelaySource");
    const nwcRelayAddress = document.getElementById("nwcRelayAddress");
    const nwcRelayHint = document.getElementById("nwcRelayHint");
    const nwcRelayLoopback = document.getElementById("nwcRelayLoopback");
    const nwcExternalRelayFields = document.getElementById("nwcExternalRelayFields");
    const nwcSection = document.getElementById("nwcWalletSection");
    let nwcRelayStatusRequest;
    let nwcRelayStatus;
    let nwcRelayChosen = false;
    const nwcMaxPaymentInput = document.getElementById("nwcMaxPaymentInput");
    const nwcAllowGetInfoInput = document.getElementById(
      "nwcAllowGetInfoInput",
    );
    const nwcAllowGetBalanceInput = document.getElementById(
      "nwcAllowGetBalanceInput",
    );
    const nwcAllowPayInvoiceInput = document.getElementById(
      "nwcAllowPayInvoiceInput",
    );
    const nwcUriOutput = document.getElementById("nwcUriOutput");
    const nwcQrBox =
      document.getElementById("nwcQr") || document.getElementById("nwcQrBox");
    let renderedNwcQrValue = "";
    const nwcConnectionsList = document.getElementById("nwcConnectionsList");
    const nwcEditPanel = document.getElementById("nwcEditPanel");
    const nwcEditForm = document.getElementById("nwcEditForm");
    const nwcEditError = document.getElementById("nwcEditError");
    const nwcEditSave = document.getElementById("nwcEditSave");
    const nwcEditCancel = document.getElementById("nwcEditCancel");
    let nwcEditItem;
    const nwcLockedBox = document.getElementById("nwcLockedBox");
    const nwcUnlockedArea = document.getElementById("nwcUnlockedArea");
    const unlockNwcBtn = document.getElementById("unlockNwcBtn");
    const lockNwcBtn = document.getElementById("lockNwcBtn");
    const nwcUnlockModal = document.getElementById("nwcUnlockModal");
    const nwcUnlockPassword = document.getElementById("nwcUnlockPassword");
    const confirmNwcUnlockBtn = document.getElementById(
      "confirmNwcUnlockBtn",
    );
    const cancelNwcUnlockBtn = document.getElementById("cancelNwcUnlockBtn");
    const nwcBudgetPeriod = document.getElementById("nwcBudgetPeriod");
    const nwcBudgetAmount = document.getElementById("nwcBudgetAmount");

    // ------------------------------------------------------------------
    // NWC state
    // ------------------------------------------------------------------

    let nwcUnlocked = false;
    let nwcStateVersion = 0;
    let nwcUnlockDeadline = 0;
    let nwcUnlockTimer;
    let nwcUnlockCountdownTimer;
    let nwcConnectionsCache = [];
    let nwcSessionCheck;
    let nwcLocking = false;
    let nwcQrDialog;
    const diagnostics = globalThis.Bolt12RelayDiagnostics;
    const identityDiagnostic = diagnostics?.mount(document.getElementById("identityRelayDiagnostic"),
      () => diagnostics.externalTargets(identityRelaysInput?.value));
    const nwcDiagnostic = diagnostics?.mount(document.getElementById("nwcRelayDiagnostic"), () => {
      if (!nwcUnlocked) return [];
      if (nwcRelaySource?.value === "external") return [{mode:"external",
        url:(nwcRelayInput?.value || "").trim() || "wss://relay.getalby.com/v1"}];
      if (nwcRelaySource?.value !== "integrated" || !nwcRelayStatus) return [];
      return nwcRelayStatus.use_public_address
        ? [{mode:"public", verified:nwcRelayStatus.public_verified === true}]
        : [{mode:"private", url:nwcRelayStatus.nwc_client_url || "", state:nwcRelayStatus.state}];
    });
    nwcRelayInput?.addEventListener("input", () => nwcDiagnostic?.refresh());
    identityRelaysInput?.addEventListener("input", () => identityDiagnostic?.refresh());


    function escapeContactHtml(value) {
      return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
    }

    function companionVersionInfo(device) {
      const support=['ready','update_required'].includes(device.onchain_support)?device.onchain_support:'unknown';
      const key={ready:'companion.onchain_ready',update_required:'companion.onchain_update',unknown:'companion.version_unknown'}[support];
      const version=device.client?.version_name;
      return {support,text:t(key,{version:companionRequirements.onchain_min_version}),
        version:version?t('companion.version',{version}):''};
    }

    function companionDownloadLink() {
      return `<a class="secondary" data-companion-download href="/bolt12-pay-companion.apk" download>${escapeContactHtml(t('nav.android_companion'))}</a>`;
    }

    function renderCompanionUpdateNotice(devices) {
      const notice=document.getElementById('companionUpdateNotice');if(!notice) return;
      const attention=devices.filter(device=>device.enabled && companionVersionInfo(device).support!=='ready');
      notice.hidden=!attention.length;
      if(!attention.length) {notice.replaceChildren();return;}
      notice.innerHTML=`<strong>${escapeContactHtml(t('companion.update_title'))}</strong>
        <p>${escapeContactHtml(t('companion.update_hint',{version:companionRequirements.onchain_min_version}))}</p>
        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
          ${companionDownloadLink()}
          <button type="button" class="secondary" data-companion-open>${escapeContactHtml(t('companion.check_devices'))}</button>
        </div>`;
    }

    function renderCompanionDevices(items) {
      if (!companionDevicesList) return;
      const devices = Array.isArray(items) ? items : [];
      renderCompanionUpdateNotice(devices);
      if (!devices.length) {
        companionDevicesList.innerHTML = `<div class="emptyState" data-i18n="companion.no_devices">${t("companion.no_devices")}</div>`;
        return;
      }
      companionDevicesList.innerHTML = devices
        .map((device) => {
          const state = device.enabled
            ? t("companion.enabled")
            : t("companion.disabled");
          const lastSuccess = device.last_success_at
            ? formatHistoryDate(Number(device.last_success_at) * 1000)
            : t("companion.never");
          const compatibility=companionVersionInfo(device);
          return `
            <div class="historyItem">
              <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                <div>
                  <div style="font-weight:700;">${escapeContactHtml(device.name || t("companion.default_name"))}</div>
                  <div class="historyMeta">${state} • ${escapeContactHtml(device.push_service || "")}</div>
                </div>
                <div class="historyMeta">${t("companion.last_delivery")}: ${escapeContactHtml(lastSuccess)}</div>
              </div>
              <div class="companionVersionInfo" data-support="${compatibility.support}">
                ${compatibility.version?`<span>${escapeContactHtml(compatibility.version)}</span>`:''}
                <strong>${escapeContactHtml(compatibility.text)}</strong>
                ${compatibility.support!=='ready'?`<p>${escapeContactHtml(t('companion.update_steps',{version:companionRequirements.onchain_min_version}))}</p>${companionDownloadLink()}`:''}
              </div>
              ${device.last_error ? `<div class="hint" style="margin-top:8px;">${t("companion.last_error")}: ${escapeContactHtml(device.last_error)}</div>` : ""}
              <div class="historyActions">
                <button class="danger" type="button" data-companion-revoke="${escapeContactHtml(device.id || "")}">
                  ${t("companion.revoke")}
                </button>
              </div>
            </div>`;
        })
        .join("");
    }

    async function loadCompanionDevices() {
      if (!companionDevicesList) return [];
      const response = await fetch("/api/admin/companion/devices", {
        credentials: "same-origin",
        cache: "no-store",
      });
      const data = await readJsonOrThrow(response);
      if (!response.ok) {
        throw new Error(data.detail || t("companion.load_failed"));
      }
      companionRequirements=data.requirements || companionRequirements;
      companionDevicesCache = data.devices || [];
      renderCompanionDevices(companionDevicesCache);
      if (companionPushStatus) {
        const key = data.vapid_ready
          ? "companion.status_ready"
          : "companion.status_not_initialized";
        companionPushStatus.dataset.i18n = key;
        companionPushStatus.textContent = t(key);
      }
      return companionDevicesCache;
    }

    async function createCompanionPairing() {
      if (!createCompanionPairingBtn) return;
      if (window.location.protocol !== "https:") {
        setStatus(t("companion.https_hint"), "warn", true);
        return;
      }
      createCompanionPairingBtn.disabled = true;
      try {
        const response = await fetch("/api/admin/companion/pairing-token", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "X-CSRF-Token": getCookie("csrf_token") || "",
          },
        });
        const data = await readJsonOrThrow(response);
        if (!response.ok) {
          throw new Error(data.detail || t("companion.pairing_failed"));
        }
        const query = new URLSearchParams({
          server: window.location.origin,
          token: data.pairing_token,
          vapid: data.vapid_public_key,
          mode: "browser",
        });
        if(data.client_info_supported) query.set("client_info","1");
        const pairingUri = `bolt12pay://pair?${query.toString()}`;
        openCompanionPairingLink.dataset.pairingUri = pairingUri;
        openCompanionPairingLink.hidden = false;
        companionPairingQr.hidden = true;
        companionPairingQr.innerHTML = "";
        if (companionPairingExpiryTimer) {
          clearTimeout(companionPairingExpiryTimer);
        }
        const expiresInMs = Math.max(
          0,
          Number(data.expires_at || 0) * 1000 - Date.now(),
        );
        companionPairingExpiryTimer = setTimeout(() => {
          delete openCompanionPairingLink.dataset.pairingUri;
          openCompanionPairingLink.hidden = true;
          companionPairingQr.hidden = true;
          companionPairingQr.innerHTML = "";
        }, expiresInMs);
        try {
          const renderQr = await loadQrLibrary();
          if (openCompanionPairingLink.dataset.pairingUri === pairingUri) {
            new renderQr(companionPairingQr, {
              text: pairingUri,
              width: 220,
              height: 220,
              correctLevel: renderQr.CorrectLevel.M,
            });
            companionPairingQr.hidden = false;
          }
        } catch (error) {
          console.warn('Companion pairing QR unavailable:', error);
        }
        if (companionPushStatus) {
          companionPushStatus.dataset.i18n = "companion.status_pairing_created";
          companionPushStatus.textContent = t(
            "companion.status_pairing_created",
          );
        }
      } catch (error) {
        setStatus(errorToMessage(error), "error", true);
      } finally {
        createCompanionPairingBtn.disabled = false;
      }
    }

    async function completeCompanionBrowserPairing() {
      const storageKey = "bolt12pay.browser-action";
      let stored = "";

      try {
        stored = sessionStorage.getItem(storageKey) || "";
        sessionStorage.removeItem(storageKey);
      } catch {
        return;
      }

      if (!stored) return;

      let envelope;

      try {
        const record = JSON.parse(stored);
        const receivedAt = Number(record.receivedAt);
        const age = Date.now() - receivedAt;

        if (!Number.isFinite(age) || age < 0 || age > 600000) {
          setStatus(
            t("companion.browser_pair_expired"),
            "warn", true,
          );
          return;
        }

        envelope = String(record.envelope || "");
        if (!/^[A-Za-z0-9_-]{140,6000}$/.test(envelope)) {
          throw new Error("Invalid pairing data");
        }

        const base64 = envelope
          .replace(/-/g, "+")
          .replace(/_/g, "/");
        const padded = base64.padEnd(
          Math.ceil(base64.length / 4) * 4, "="
        );
        const packed = Uint8Array.from(
          atob(padded), char => char.charCodeAt(0)
        );
        if (packed.length < 110 || packed[0] !== 1) {
          throw new Error("Invalid pairing data");
        }
      } catch {
        setStatus(
          t("companion.browser_pair_invalid"),
          "error", true,
        );
        return;
      }

      if (!window.confirm(t("companion.browser_pair_confirm"))) {
        setStatus(
          t("companion.browser_pair_cancelled"),
          "warn", true,
        );
        return;
      }

      try {
        const response = await fetch(
          "/api/admin/companion/browser-action",
          {
            method: "POST",
            credentials: "same-origin",
            cache: "no-store",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": getCookie("csrf_token") || "",
            },
            body: JSON.stringify({ envelope }),
          },
        );

        const data = await readJsonOrThrow(response);
        if (!response.ok || !data.ok) {
          throw new Error(
            data.detail || t("companion.browser_pair_failed")
          );
        }

        await loadCompanionDevices();
        setStatus(
          t("companion.browser_pair_success"),
          "ok", true,
        );

        // Android receives no credentials through this return link.
        const returnUri = "bolt12pay://return";
        let returnButton = document.getElementById(
          "companionReturnToApp"
        );

        if (!returnButton && companionPushSection) {
          returnButton = document.createElement("button");
          returnButton.id = "companionReturnToApp";
          returnButton.type = "button";
          returnButton.textContent =
            t("companion.return_to_app");
          returnButton.addEventListener("click", () => {
            window.location.assign(returnUri);
          });
          companionPushSection.appendChild(returnButton);
        }

        if (returnButton) returnButton.hidden = false;

        // Chrome may require user interaction for external app links.
        // The button above remains available as a fallback.
        window.location.assign(returnUri);
      } catch (error) {
        setStatus(
          t("companion.browser_pair_failed")
            + " " + errorToMessage(error),
          "error", true,
        );
      }
    }

    async function revokeCompanionDevice(deviceId) {
      if (!deviceId) return;
      if (!confirm(t("companion.confirm_revoke"))) return;
      const response = await fetch(
        `/api/admin/companion/devices/${encodeURIComponent(deviceId)}`,
        {
          method: "DELETE",
          credentials: "same-origin",
          headers: {
            "X-CSRF-Token": getCookie("csrf_token") || "",
          },
        },
      );
      const data = await readJsonOrThrow(response);
      if (!response.ok) {
        throw new Error(data.detail || t("companion.revoke_failed"));
      }
      await loadCompanionDevices();
      setStatus(t("companion.revoked"));
    }

    // ------------------------------------------------------------------
    // NWC helpers
    // ------------------------------------------------------------------

    let nwcQrGeneration = 0;
    async function renderNwcQr(value) {
      const qrEl =
        document.getElementById("nwcQr") ||
        document.getElementById("nwcQrBox") ||
        nwcQrBox;
      if (!qrEl) return;

      const raw = String(value || "").trim();
      const generation = ++nwcQrGeneration;
      renderedNwcQrValue = "";
      qrEl.innerHTML = "";

      if (!raw) {
        qrEl.innerHTML = `<div class="hint" data-i18n="hint.nwc_no_qr">${t("hint.nwc_no_qr")}</div>`;
        return;
      }

      try {
        const renderQr = await loadQrLibrary();
        if (generation !== nwcQrGeneration) return;
        new renderQr(qrEl, {
          text: raw,
          width: 220,
          height: 220,
          correctLevel: renderQr.CorrectLevel.M,
        });
        renderedNwcQrValue = raw;
      } catch (err) {
        console.error("Failed to render NWC QR", err);
        qrEl.innerHTML = `<div class="hint" data-i18n="hint.qr_render_failed">${t("hint.qr_render_failed")}</div>`;
      }
    }

    function setNwcUnlockedState(unlocked) {
      nwcUnlocked = !!unlocked;
      nwcDiagnostic?.refresh();

      if (nwcLockedBox) nwcLockedBox.hidden = unlocked;
      if (nwcUnlockedArea) nwcUnlockedArea.hidden = !unlocked;

      if (!unlocked) {
        nwcBackendInitialized = false;
        if (nwcBackendSelect) nwcBackendSelect.value = "";
        nwcStateVersion++;
        nwcUnlockDeadline = 0;
        clearTimeout(nwcUnlockTimer);
        clearInterval(nwcUnlockCountdownTimer);
        nwcConnectionsCache = [];
        closeNwcEditor();
        nwcQrDialog?.close();
        nwcQrDialog = null;
        if (nwcUriOutput) nwcUriOutput.value = "";
        renderNwcQr("");
        nwcConnectionsList?.replaceChildren();
      }
    }

    function isNwcUiUnlocked() {
      if (nwcUnlocked && Date.now() >= nwcUnlockDeadline) setNwcUnlockedState(false);
      return nwcUnlocked;
    }

    function formatNwcCountdown(totalSeconds) {
      const secs = Math.max(0, Number(totalSeconds) || 0);
      const minutes = Math.floor(secs / 60);
      const seconds = secs % 60;
      return `${minutes}:${String(seconds).padStart(2, "0")}`;
    }

    function startNwcAutoLock(deadline) {
      clearTimeout(nwcUnlockTimer);
      clearInterval(nwcUnlockCountdownTimer);
      nwcUnlockDeadline = deadline;

      const showCountdown = () => {
        const remaining = Math.ceil((deadline - Date.now()) / 1000);
        if (nwcSection?.open && remaining > 0) {
          setStatus(t("toast.nwc_unlocked_countdown", {time: formatNwcCountdown(remaining)}));
        }
      };
      showCountdown();
      nwcUnlockCountdownTimer = setInterval(showCountdown, 1000);
      nwcUnlockTimer = setTimeout(() => {
        setNwcUnlockedState(false);
        if (nwcSection?.open) setStatus(t("toast.nwc_locked"));
      }, Math.max(0, deadline - Date.now()));
    }

    function openNwcUnlockModal() {
      if (!nwcUnlockModal || !nwcSection?.open || nwcUnlockModal.getAttribute("aria-hidden") === "false") return;
      nwcUnlockModal.style.display = "flex";
      nwcUnlockModal.setAttribute("aria-hidden", "false");
      if (nwcUnlockPassword) {
        nwcUnlockPassword.value = "";
        setTimeout(() => {
          if (nwcUnlockModal.getAttribute("aria-hidden") === "false") {
            nwcUnlockPassword.focus({preventScroll: true});
          }
        }, 30);
      }
    }

    function closeNwcUnlockModal() {
      if (!nwcUnlockModal) return;
      nwcUnlockModal.style.display = "none";
      nwcUnlockModal.setAttribute("aria-hidden", "true");
      if (nwcUnlockPassword) nwcUnlockPassword.value = "";
    }

    async function unlockNwc() {
      const password = String(nwcUnlockPassword?.value || "").trim();
      if (!password) {
        setStatus(t("toast.nwc_unlock_password_required"), "error");
        return;
      }

      const btn = confirmNwcUnlockBtn;
      if (btn?.disabled || nwcLocking) return;
      if (btn) btn.disabled = true;

      try {
        const res = await fetch("/api/admin/nwc/unlock", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "include",
          body: JSON.stringify({ password }),
        });

        const data = await readJsonOrThrow(res);
        if (!res.ok) {
          throw new Error(
            data.detail || data.error || t("toast.nwc_unlock_failed"),
          );
        }

        closeNwcUnlockModal();
        await checkNwcSession(true);
      } catch (err) {
        setStatus(
          err.message || t("toast.nwc_unlock_failed"),
          "error",
          true,
        );
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function lockNwc() {
      if (nwcLocking) return;
      nwcLocking = true;
      setNwcUnlockedState(false);
      try {
        await fetch("/api/admin/nwc/lock", {
          method: "POST",
          credentials: "include",
        });
      } catch (err) {
        console.error("Failed to lock NWC", err);
      } finally {
        nwcLocking = false;
      }
      setStatus(t("toast.nwc_locked"));
    }

    // ------------------------------------------------------------------
    // NWC rendering
    // ------------------------------------------------------------------

    function syncNwcUriAndQr(connections) {
      const list = Array.isArray(connections) ? connections : [];
      const currentValue = (nwcUriOutput?.value || "").trim();

      if (!currentValue && list.length > 0) {
        if (nwcUriOutput) nwcUriOutput.value = list[0].uri || "";
        renderNwcQr(nwcUriOutput?.value || "");
        return;
      }

      if (currentValue) {
        renderNwcQr(currentValue);
        return;
      }

      renderNwcQr("");
    }

    function buildNwcConnectionItemHtml(item) {
      const esc = escapeContactHtml;
      const perms = item.permissions || {};
      const limits = item.limits || {};
      const state = item.enabled
        ? t("label.enabled")
        : t("label.disabled");
      const yes = t("label.yes");
      const no = t("label.no");
      const uri = item.uri || "";
      const relay = item.relay_url || "";
      const maxSat = limits.max_payment_sat || "";
      const budgetPeriod = limits.budget_period;
      const budgetAmount = item.budget_limit_sat ?? limits.budget_amount_sat ?? 0;
      const budgetSpent = item.budget_spent_sat || 0;
      const budgetRemaining = item.budget_remaining_sat;

      return `
       <div class="historyItem">
         <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;">
           <div>
             <div style="font-weight:700;">${esc(item.name || t("nwc.default_name"))}</div>
             <div class="historyMeta">${state} • ${t(item.backend_id && item.backend_id !== 'lnd-default' ? 'backend.name_phoenixd' : 'backend.name_lnd')} • ${t(item.relay_source === "integrated" ? "relay.integrated" : "relay.external")} · <span class="mono">${esc(relay)}</span></div>
           </div>
           <div class="historyMeta">${t("label.max")}: ${esc(maxSat)} sats</div>
         </div>
         <div class="historyMeta">
           ${t("label.budget")}:
           ${budgetPeriod === "none" ? t("nwc.no_period_limit") : `
             ${esc(budgetSpent)} / ${esc(budgetAmount)} ${t("label.sats")}
             ${budgetRemaining != null ? `• ${t("label.remaining")}: ${esc(budgetRemaining)} ${t("label.sats")}` : ""}
             ${budgetPeriod ? `• ${t(`label.period_${budgetPeriod}`)}` : ""}
             ${budgetAmount === 0 ? `• ${t("nwc.zero_budget")}` : ""}
           `}
         </div>
         ${item.signer_mismatch === true ? `
           <div class="hint" style="margin-top:8px;color:var(--warn);">
             ${esc(t("nwc.signer_mismatch"))}
           </div>
         ` : ""}
         <div class="hint" style="margin-top:8px;">
           get_info: ${perms.get_info ? yes : no} •
           get_balance: ${perms.get_balance ? yes : no} •
           pay_invoice: ${perms.pay_invoice ? yes : no}
         </div>
         <div
           class="valueBox mono copyable"
           style="margin-top:10px;"
           data-nwc-action="copy-uri"
           data-nwc-uri="${encodeURIComponent(uri || "")}"
         >
           ${esc(uri)}
         </div>

         <div class="historyActions">
           <button
             class="secondary"
             type="button"
             data-nwc-action="copy-uri"
             data-nwc-uri="${encodeURIComponent(uri || "")}"
           >${t("btn.nwc_copy_uri")}</button>

           <button
             class="secondary"
             type="button"
             data-nwc-action="show-qr"
             data-nwc-uri="${encodeURIComponent(uri || "")}"
           >
             <span data-i18n="btn.nwc_show_qr">${t("btn.nwc_show_qr")}</span>
           </button>

           <button
             class="secondary"
             type="button"
             data-nwc-action="edit"
             data-nwc-id="${esc(item.id)}"
           >${t("nwc.edit")}</button>

           <button
             class="secondary"
             type="button"
             data-nwc-action="toggle"
             data-nwc-id="${esc(item.id)}"
           >${item.enabled ? t("btn.disable") : t("btn.enable")}</button>

           <button
             class="danger"
             type="button"
             data-nwc-action="delete"
             data-nwc-id="${esc(item.id)}"
           >${t("btn.delete")}</button>
         </div>
       </div>
     `;
    }

    function renderNwcConnections(items) {
      if (!nwcConnectionsList) return;
      const list = Array.isArray(items) ? items : [];

      if (!list.length) {
        nwcConnectionsList.innerHTML = `<div class="emptyState" data-i18n="hint.nwc_no_connections">${t("hint.nwc_no_connections")}</div>`;
        return;
      }

      nwcConnectionsList.innerHTML = list
        .map(buildNwcConnectionItemHtml)
        .join("");
    }

    async function loadNwcConnections() {
      const version = nwcStateVersion;
      const sentAt = Date.now();
      const res = await fetch("/api/admin/nwc/connections", {
        credentials: "include",
        cache: "no-store",
      });

      if (version !== nwcStateVersion) return null;
      if (res.status === 401) {
        setNwcUnlockedState(false);
        return false;
      }

      const data = await readJsonOrThrow(res);
      if (version !== nwcStateVersion) return null;
      if (!res.ok) {
        throw new Error(
          data.detail || data.error || t("nwc.load_failed"),
        );
      }

      const deadline = sentAt + data.expires_in * 1000;
      if (!Number.isFinite(deadline)) throw new Error(t("nwc.load_failed"));
      if (deadline <= Date.now()) {
        setNwcUnlockedState(false);
        return false;
      }

      const connections = data.connections || [];
      nwcConnectionsCache = connections;
      renderNwcConnections(connections);
      syncNwcUriAndQr(connections);

      startNwcAutoLock(deadline);
      setNwcUnlockedState(true);
      syncNwcBackendFields();
      closeNwcUnlockModal();
      return true;
    }

    function syncNwcBackendFields() {
      if (!nwcBackendSelect || !nwcBackendFields || !nwcUnlocked) return;
      const wallet = window.LightningBackend;
      const ids = wallet?.activityWallets || [];
      let selected = nwcBackendSelect.value;
      if (!nwcBackendInitialized && ids.length) {
        selected = ids.includes(wallet.id) ? wallet.id : ids.length === 1 ? ids[0] : "";
        nwcBackendInitialized = true;
      }
      // Never replace a displayed choice with another backend after a lifecycle change.
      if (!ids.includes(selected)) selected = "";
      const option = (id, label) => {
        const node = document.createElement("option");
        node.value = id;
        setUiText(node, label);
        return node;
      };
      nwcBackendSelect.replaceChildren(
        option("", "nwc.backend_choose"),
        ...ids.map(id => option(id, id === "lnd-default" ? "backend.name_lnd" : "backend.name_phoenixd")),
      );
      nwcBackendSelect.value = selected;
      nwcBackendFields.hidden = ids.length === 0 || (ids.length === 1 && !!selected);
    }

    function initNwcUi() {
      if (!nwcSection) return;
      setNwcUnlockedState(false);
      window.addEventListener("lightning:backend-changed", syncNwcBackendFields);
      nwcBackendSelect?.addEventListener("change", syncNwcBackendFields);
      nwcRelaySource?.addEventListener("change", () => {
        nwcRelayChosen = true;
        syncNwcRelayFields();
      });
      const refreshWhenOpen = () => {
        if (nwcSection.open) refreshNwcRelayStatus();
        if (isNwcUiUnlocked() && nwcSection.open) void checkNwcSession(false);
      };
      window.addEventListener("focus", refreshWhenOpen);
      window.addEventListener("pageshow", event => {
        refreshWhenOpen();
        // A restored page must validate the current cookie before showing NWC data.
        if (event.persisted && nwcSection.open) void checkNwcSession(false);
      });
      window.addEventListener("pagehide", () => {
        closeNwcUnlockModal();
        setNwcUnlockedState(false);
      });

      unlockNwcBtn?.addEventListener("click", () => checkNwcSession(true));
      lockNwcBtn?.addEventListener("click", lockNwc);
      confirmNwcUnlockBtn?.addEventListener("click", unlockNwc);
      cancelNwcUnlockBtn?.addEventListener("click", closeNwcUnlockModal);

      nwcUnlockPassword?.addEventListener("keydown", async (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          await unlockNwc();
        }
      });

      nwcUnlockModal?.addEventListener("click", (ev) => {
        if (ev.target === nwcUnlockModal) closeNwcUnlockModal();
      });
    }

    async function checkNwcSession(promptForPassword, refresh = false) {
      if (nwcLocking) return;
      // After an edit, ignore list responses started before the settings write.
      if (refresh) nwcStateVersion++;
      const version = nwcStateVersion;
      if (nwcSessionCheck?.version !== version) {
        nwcSessionCheck = {version, request: loadNwcConnections()};
      }
      const check = nwcSessionCheck;
      try {
        if (await check.request === false && promptForPassword) openNwcUnlockModal();
      } catch (err) {
        if (version === nwcStateVersion) {
          setNwcUnlockedState(false);
          setStatus(err.message || t("nwc.load_failed"), "error", true);
        }
      } finally {
        if (nwcSessionCheck === check) nwcSessionCheck = null;
      }
    }

    function syncNwcRelayFields() {
      const integrated = nwcRelaySource.value === "integrated";
      const address = nwcRelayStatus?.nwc_client_url;
      nwcExternalRelayFields.hidden = nwcRelaySource.value !== "external";
      nwcDiagnostic?.refresh();
      nwcRelayAddress.hidden = !integrated || !address;
      nwcRelayAddress.querySelector("code").textContent = integrated ? (address || "") : "";
      nwcRelayLoopback.hidden = !integrated || !nwcRelayStatus?.nwc_loopback_only;
      nwcRelayHint.hidden = nwcRelaySource.value === "external"
        || (integrated && !!address && nwcRelayStatus.nwc_available);
      setUiText(nwcRelayHint, !nwcRelayStatus ? "relay.nwc_unavailable"
        : address ? "relay.nwc_auto_start" : "relay.nwc_address_unavailable");
    }

    async function refreshNwcRelayStatus() {
      if (!nwcRelaySource || nwcRelayStatusRequest) return;
      const option = nwcRelaySource.querySelector('option[value="integrated"]');
      try {
        nwcRelayStatusRequest = fetch("/api/admin/relay/status", { cache: "no-store" });
        const response = await nwcRelayStatusRequest;
        if (!response.ok) throw new Error("Relay status unavailable");
        nwcRelayStatus = await response.json();
        option.disabled = false;
        if (!nwcRelayChosen) nwcRelaySource.value = nwcRelayStatus.nwc_default_source;
      } catch {
        if (!nwcRelayStatus) option.disabled = true;
      } finally {
        nwcRelayStatusRequest = null;
        syncNwcRelayFields();
      }
    }

    // ------------------------------------------------------------------
    // NWC actions
    // ------------------------------------------------------------------

    async function sendNwcRequest(url, options = {}) {
      const version = nwcStateVersion;
      const response = await fetch(url, {
        credentials: "include",
        ...options,
      });

      if (response.status === 401 && version === nwcStateVersion) setNwcUnlockedState(false);
      const data = await readJsonOrThrow(response);

      if (!response.ok) {
        const error = new Error(data.detail || data.error || t("nwc.request_failed"));
        error.status = response.status;
        throw error;
      }

      return data;
    }

    async function createNwcConnection() {
      if (!isNwcUiUnlocked()) return;
      const version = nwcStateVersion;
      const backendId = nwcBackendSelect?.value;
      if (!backendId || !window.LightningBackend?.activityWallets?.includes(backendId)) {
        setStatus(t("nwc.backend_unavailable"), "error");
        return;
      }
      if (nwcRelaySource && !nwcRelaySource.value) {
        setStatus(t("relay.choose_source"), "error");
        return;
      }
      const payload = {
        backend_id: backendId,
        name: (nwcNameInput?.value || "").trim() || "NWC Connection",
        relay_source: nwcRelaySource?.value || "external",
        allow_get_info: !!nwcAllowGetInfoInput?.checked,
        allow_get_balance: !!nwcAllowGetBalanceInput?.checked,
        allow_pay_invoice: !!nwcAllowPayInvoiceInput?.checked,
        max_payment_sat: Number(nwcMaxPaymentInput?.value || 0),
        budget_period: nwcBudgetPeriod?.value || "day",
        budget_amount_sat: Number(nwcBudgetAmount?.value || 0),
      };
      if (payload.relay_source === "external") {
        payload.relay_url = (nwcRelayInput?.value || "").trim() || "wss://relay.getalby.com/v1";
      } else if (!nwcRelayStatus?.nwc_client_url) {
        setStatus(t(nwcRelayStatus ? "relay.nwc_address_unavailable" : "relay.nwc_unavailable"), "error");
        return;
      }

      if (!payload.max_payment_sat || payload.max_payment_sat < 1) {
        setStatus(t("nwc.max_required"), "error");
        return;
      }

      if (
        payload.allow_pay_invoice && payload.budget_period !== "none" &&
        (!payload.budget_amount_sat || payload.budget_amount_sat < 1)
      ) {
        setStatus(t("nwc.budget_required"), "error");
        return;
      }

      const btn = document.getElementById("createNwcConnectionBtn");
      if (btn) btn.disabled = true;
      if (payload.relay_source === "integrated" && !nwcRelayStatus.nwc_available) {
        setStatus(t("relay.nwc_preparing"));
      }

      try {
        const data = await sendNwcRequest("/api/admin/nwc/connections", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });

        if (version !== nwcStateVersion || !isNwcUiUnlocked()) return;
        const uri = data.connection?.uri || "";
        if (nwcUriOutput) nwcUriOutput.value = uri;
        renderNwcQr(uri);

        await loadNwcConnections();
        await loadNostrStatus();
        setStatus(t("nwc.created"));
      } catch (err) {
        const localizedError = ["relay.nwc_address_unavailable", "relay.nwc_start_failed", "relay.nwc_pair_failed", "nwc.backend_unavailable"]
          .includes(err.message);
        setStatus(
          localizedError ? t(err.message) : (err.message || t("nwc.create_failed")),
          "error",
          true,
        );
      } finally {
        if (btn) btn.disabled = false;
        void refreshNwcRelayStatus();
      }
    }

    function closeNwcEditor() {
      if (!nwcEditForm) return;
      nwcEditItem = null;
      nwcEditForm.reset();
      nwcEditError.hidden = true;
      nwcEditError.textContent = "";
      delete nwcEditError.dataset.i18n;
      nwcEditPanel.hidden = true;
    }

    function openNwcEditor(id) {
      if (!nwcEditForm || nwcEditSave.disabled || !isNwcUiUnlocked()) return;
      const item = nwcConnectionsCache.find(connection => connection.id === id);
      if (!item) return;
      closeNwcEditor();
      nwcEditItem = item;
      const limits = item.limits || {};
      const permissions = item.permissions || {};
      const fields = nwcEditForm.elements;
      fields.namedItem("name").value = item.name || "";
      fields.namedItem("max_payment_sat").value = limits.max_payment_sat ?? 0;
      fields.namedItem("budget_period").value = limits.budget_period || "day";
      fields.namedItem("budget_amount_sat").value = limits.budget_amount_sat ?? 0;
      for (const key of ["get_info", "get_balance", "pay_invoice"]) {
        fields.namedItem("allow_" + key).checked = !!permissions[key];
      }
      nwcEditPanel.hidden = false;
      fields.namedItem("name").focus();
    }

    function showNwcEditError(key) {
      setUiText(nwcEditError, key);
      nwcEditError.hidden = false;
    }

    async function saveNwcEdit(event) {
      event.preventDefault();
      if (!isNwcUiUnlocked() || !nwcEditItem || nwcEditSave.disabled) return;
      const item = nwcEditItem;
      const limits = item.limits || {};
      const version = nwcStateVersion;
      const form = new FormData(nwcEditForm);
      const payload = {
        revision: item.settings_revision ?? 0,
        name: form.get("name"),
        max_payment_sat: Number(form.get("max_payment_sat")),
        budget_period: form.get("budget_period"),
        budget_amount_sat: Number(form.get("budget_amount_sat")),
        allow_get_info: form.has("allow_get_info"),
        allow_get_balance: form.has("allow_get_balance"),
        allow_pay_invoice: form.has("allow_pay_invoice"),
      };
      if (!payload.max_payment_sat && limits.max_payment_sat) {
        showNwcEditError("nwc.max_required");
        return;
      }
      if (payload.allow_pay_invoice && payload.budget_period !== "none" && payload.budget_amount_sat < 1) {
        showNwcEditError("nwc.budget_required");
        return;
      }

      nwcEditSave.disabled = nwcEditCancel.disabled = true;
      nwcEditError.hidden = true;
      try {
        await sendNwcRequest(`/api/admin/nwc/connections/${encodeURIComponent(item.id)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } catch (error) {
        if (version === nwcStateVersion && isNwcUiUnlocked()) {
          if (error.status === 409 || error.status === 404) {
            closeNwcEditor();
            await checkNwcSession(false, true);
            if (isNwcUiUnlocked()) setStatus(t("nwc.edit_conflict"), "error", true);
          } else {
            showNwcEditError("nwc.edit_failed");
          }
        }
        return;
      } finally {
        nwcEditSave.disabled = nwcEditCancel.disabled = false;
      }
      if (version !== nwcStateVersion || !isNwcUiUnlocked()) return;
      closeNwcEditor();
      await checkNwcSession(false, true);
      if (isNwcUiUnlocked()) {
        setStatus(t("nwc.updated"));
        focusNwcEditAction(item.id);
      }
    }

    function focusNwcEditAction(id) {
      nwcConnectionsList?.querySelector(`[data-nwc-action="edit"][data-nwc-id="${CSS.escape(id)}"]`)?.focus();
    }

    async function toggleNwcConnection(id) {
      if (!isNwcUiUnlocked()) return;
      const version = nwcStateVersion;
      try {
        await sendNwcRequest(
          `/api/admin/nwc/connections/${encodeURIComponent(id)}/toggle`,
          {
            method: "POST",
          },
        );
        if (version !== nwcStateVersion || !isNwcUiUnlocked()) return;
        await loadNwcConnections();
        setStatus(t("nwc.updated"));
      } catch (err) {
        setStatus(
          err.message || t("nwc.toggle_failed"),
          "error",
          true,
        );
      }
    }

    async function deleteNwcConnection(id) {
      if (!confirm(t("nwc.confirm_delete")) || !isNwcUiUnlocked()) return;
      const version = nwcStateVersion;

      try {
        await sendNwcRequest(
          `/api/admin/nwc/connections/${encodeURIComponent(id)}`,
          {
            method: "DELETE",
          },
        );
        if (version !== nwcStateVersion || !isNwcUiUnlocked()) return;
        await loadNwcConnections();
        setStatus(t("nwc.deleted"));
      } catch (err) {
        setStatus(
          err.message || t("nwc.delete_failed"),
          "error",
          true,
        );
      }
    }

    function renderNostrNotificationAction(busy = false) {
      const actionKey = busy
        ? nostrNotificationsConfigured
          ? "btn.saving_new_notification_nsec"
          : "btn.initializing_zap_notifications"
        : nostrNotificationsConfigured
          ? "btn.save_new_notification_nsec"
          : "btn.initialize_zap_notifications";

      if (initializeNostrNotificationsLabel) {
        initializeNostrNotificationsLabel.dataset.i18n = actionKey;
        initializeNostrNotificationsLabel.textContent = t(actionKey);
      }

      const placeholderKey = nostrNotificationsConfigured
        ? "ph.new_notification_nsec"
        : "ph.notification_nsec";
      if (nostrNotifyNsecInput) {
        nostrNotifyNsecInput.dataset.i18nPlaceholder = placeholderKey;
        nostrNotifyNsecInput.placeholder = t(placeholderKey);
      }

      if (nostrNotifyChangeHint) {
        nostrNotifyChangeHint.hidden = !nostrNotificationsConfigured;
      }
    }

    function renderNostrServerSignerVisibility() {
      if (toggleNostrServerSignerBtn) {
        toggleNostrServerSignerBtn.hidden = !nostrServerSignerConfigured;
      }

      if (nostrSignerDetails) {
        nostrSignerDetails.hidden =
          !nostrServerSignerConfigured || !nostrServerSignerVisible;
      }

      if (toggleNostrServerSignerLabel) {
        const key = nostrServerSignerVisible
          ? "btn.hide_app_signer"
          : "btn.show_app_signer";
        toggleNostrServerSignerLabel.dataset.i18n = key;
        toggleNostrServerSignerLabel.textContent = t(key);
      }
    }

    function renderNostrStatus(data = nostrStatusCache) {
      if (!data) return;

      const secretStore = data.secret_store || {};
      const secretStoreState = secretStore.state || "starting";
      nostrSecretStoreLocked = Boolean(secretStore.locked);
      nostrServerSignerConfigured = Boolean(data.server_key_configured);
      nostrNotificationsConfigured = Boolean(
        data.notify_key_configured && data.server_key_configured,
      );
      if (!nostrServerSignerConfigured) {
        nostrServerSignerVisible = false;
      }
      renderNostrServerSignerVisibility();
      renderNostrNotificationAction();

      if (nostrNotifyNsecInput) {
        nostrNotifyNsecInput.disabled = nostrSecretStoreLocked;
      }
      if (saveNostrNotifyKeyBtn) {
        saveNostrNotifyKeyBtn.disabled = nostrSecretStoreLocked;
      }
      if (regenerateNostrServerSignerBtn) {
        regenerateNostrServerSignerBtn.disabled = nostrSecretStoreLocked;
      }
      if (resetNostrSecretStoreBtn) {
        resetNostrSecretStoreBtn.hidden = secretStoreState !== "error";
      }

      if (nostrSecretStoreStatus) {
        const statusKey =
          secretStoreState === "unlocked"
            ? (secretStore.provider === 'local-file-v1'
                ? 'label.nostr_keys_unlocked_local'
                : "label.nostr_keys_encrypted_unlocked")
            : secretStoreState === "error"
              ? "label.nostr_keys_encryption_error"
              : secretStore.provider === 'lnd-ecdh-v1'
                ? 'label.nostr_keys_waiting_original_lnd'
                : "label.nostr_keys_waiting_for_lnd";
        nostrSecretStoreStatus.dataset.i18n = statusKey;
        nostrSecretStoreStatus.textContent = t(statusKey);
      }

      if (nostrServerStatus) {
        nostrServerStatus.dataset.i18n = data.server_key_configured ? "label.configured" : "label.missing";
        nostrServerStatus.textContent = t(nostrServerStatus.dataset.i18n);
      }

      if (nostrServerPubkey) {
        nostrServerPubkey.textContent =
          data.server_npub || data.server_pubkey_hex || "";
      }

      if (nostrNotifyStatus) {
        nostrNotifyStatus.dataset.i18n = nostrNotificationsConfigured
          ? "label.zap_notifications_ready" : "label.zap_notifications_not_initialized";
        nostrNotifyStatus.textContent = t(nostrNotifyStatus.dataset.i18n);
      }

      if (nostrNotifyPubkey) {
        const notifyPubkey =
          data.notify_npub || data.notify_pubkey_hex || "";
        if (notifyPubkey) setUiText(nostrNotifyPubkey, "label.profile_value", {profile: notifyPubkey});
        else {
          delete nostrNotifyPubkey.dataset.i18n;
          delete nostrNotifyPubkey.dataset.i18nParams;
          nostrNotifyPubkey.textContent = "";
        }
      }

      if (nostrStatusRetryTimer) {
        clearTimeout(nostrStatusRetryTimer);
        nostrStatusRetryTimer = null;
      }
      if (zapCard?.open && (secretStoreState === "starting" || secretStoreState === "waiting_for_lnd")) {
        nostrStatusRetryTimer = setTimeout(() => {
          if (!zapCard.open) return;
          loadNostrStatus().catch((err) =>
            console.error("Nostr key unlock status refresh failed", err),
          );
        }, 5000);
      }
    }

    async function loadNostrStatus() {

      try {
        const res = await fetch("/api/admin/nostr-status", {
          credentials: "same-origin",
        });
        const data = await readJsonOrThrow(res);
        nostrStatusCache = data;
        renderNostrStatus(data);
      } catch (err) {
        console.error("loadNostrStatus failed", err);
        for (const node of [nostrServerStatus, nostrNotifyStatus, nostrSecretStoreStatus]) {
          if (node) setUiText(node, "label.nostr_status_unavailable");
        }
      }
    }

    async function saveNostrNotifyKey() {
      const notify_nsec = (nostrNotifyNsecInput?.value || "").trim();
      if (!notify_nsec) {
        setStatus(t("toast.nostr_nsec_required"), "warn");
        return;
      }

      const replacingExistingNsec = nostrNotificationsConfigured;
      if (saveNostrNotifyKeyBtn) saveNostrNotifyKeyBtn.disabled = true;
      renderNostrNotificationAction(true);

      try {
        const res = await fetch("/api/admin/nostr-notify-key", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCookie("csrf_token") || "",
          },
          credentials: "same-origin",
          body: JSON.stringify({ notify_nsec }),
        });
        const data = await readJsonOrThrow(res);

        if (nostrNotifyNsecInput) nostrNotifyNsecInput.value = "";
        nostrServerSignerVisible = false;
        await loadNostrStatus();
        setStatus(
          t(
            data.server_signer_created
              ? "toast.zap_notifications_initialized_with_signer"
              : replacingExistingNsec
                ? "toast.notification_nsec_updated"
                : "toast.zap_notifications_initialized",
          ),
          "ok",
        );
      } catch (error) {
        setStatus(
          errorToMessage(error) ||
            t("error.nsec_save"),
          "error",
          true,
        );
      } finally {
        if (saveNostrNotifyKeyBtn) {
          saveNostrNotifyKeyBtn.disabled = nostrSecretStoreLocked;
        }
        renderNostrNotificationAction();
      }
    }

    async function regenerateNostrServerSigner() {
      const confirmed = confirm(
        t("confirm.regenerate_app_signer"),
      );
      if (!confirmed) return;

      if (regenerateNostrServerSignerBtn) {
        regenerateNostrServerSignerBtn.disabled = true;
      }
      if (regenerateNostrServerSignerLabel) {
        regenerateNostrServerSignerLabel.dataset.i18n =
          "btn.regenerating_app_signer";
        regenerateNostrServerSignerLabel.textContent = t("btn.regenerating_app_signer");
      }

      try {
        const res = await fetch("/api/admin/nostr-server-key/generate", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "X-CSRF-Token": getCookie("csrf_token") || "",
          },
        });
        const data = await readJsonOrThrow(res);

        nostrStatusCache = data.status || null;
        nostrServerSignerVisible = true;
        if (nostrStatusCache) {
          renderNostrStatus(nostrStatusCache);
        } else {
          await loadNostrStatus();
        }
        setStatus(t("toast.app_signer_regenerated"), "ok");
      } catch (error) {
        setStatus(
          errorToMessage(error) ||
            t("error.app_signer_regenerate_failed"),
          "error",
          true,
        );
      } finally {
        if (regenerateNostrServerSignerBtn) {
          regenerateNostrServerSignerBtn.disabled = nostrSecretStoreLocked;
        }
        if (regenerateNostrServerSignerLabel) {
          regenerateNostrServerSignerLabel.dataset.i18n =
            "btn.regenerate_app_signer";
          regenerateNostrServerSignerLabel.textContent = t("btn.regenerate_app_signer");
        }
      }
    }

    async function resetNostrSecretStore() {
      const confirmed = confirm(
        t("confirm.reset_nostr_keys"),
      );
      if (!confirmed) return;

      if (resetNostrSecretStoreBtn) {
        resetNostrSecretStoreBtn.disabled = true;
      }
      try {
        const res = await fetch("/api/admin/nostr-secret-store/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "X-CSRF-Token": getCookie("csrf_token") || "",
          },
        });
        const data = await readJsonOrThrow(res);
        nostrStatusCache = data.status || null;
        if (nostrStatusCache) renderNostrStatus(nostrStatusCache);
        else await loadNostrStatus();
        setStatus(
          t("toast.nostr_keys_reset"),
          "ok",
        );
      } catch (error) {
        setStatus(errorToMessage(error), "error", true);
      } finally {
        if (resetNostrSecretStoreBtn) {
          resetNostrSecretStoreBtn.disabled = false;
        }
      }
    }

    async function loadIdentityConfig(alias = "") {
      const resolvedAlias = (alias || identityAliasInput.value || "")
        .trim()
        .toLowerCase();

      if (!resolvedAlias) {
        setStatus(t("toast.alias_required_first"), "error");
        return false;
      }

      try {
        const response = await fetch(
          `/api/identity-config?alias=${encodeURIComponent(resolvedAlias)}`,
          {
            method: "GET",
            credentials: "same-origin",
            cache: "no-store",
          },
        );

        const data = await readJsonOrThrow(response);

        identityAliasInput.value = data.alias || resolvedAlias;
        identityPubkeyInput.value = data.nostr_pubkey || "";
        identityRelaysInput.value = Array.isArray(data.relays)
          ? data.relays.join(",")
          : "";
        identityDiagnostic?.refresh();
        identityNip05EnabledInput.checked = data.nip05_enabled !== false;
        identityZapEnabledInput.checked = data.zap_enabled !== false;
        identityResultOutput.value = JSON.stringify(data, null, 2);

        setStatus(`${t("toast.identity_loaded")} ${resolvedAlias}`);
        return true;
      } catch (error) {
        const message = errorToMessage(error);
        identityResultOutput.value = String(message);
        showErrorDetail(message, error.liquidity);
        return false;
      }
    }

    async function sendIdentityRequest(url, options = {}) {
      const res = await fetch(url, {
        credentials: "include",
        ...options,
      });

      const data = await readJsonOrThrow(res);

      if (!res.ok) {
        throw new Error(
          data.detail || data.error || t("error.identity"),
        );
      }

      return data;
    }

    async function saveIdentityConfig() {
      const alias = identityAliasInput.value.trim().toLowerCase();
      const nostrPubkey = identityPubkeyInput.value.trim();
      const relays = identityRelaysInput.value
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean);

      if (!alias) {
        setStatus(t("toast.identity_alias_required"), "error");
        return;
      }

      if (!nostrPubkey) {
        setStatus(t("toast.identity_pubkey_required"), "error");
        return;
      }

      const btn = document.getElementById("saveIdentityBtn");
      btn.disabled = true;
      btn.innerHTML = `<span data-i18n="btn.identity_save_busy">${t("btn.identity_save_busy")}</span>`;

      try {
        const response = await fetch("/api/identity-config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({
            alias,
            nostr_pubkey: nostrPubkey,
            relays,
            nip05_enabled: !!identityNip05EnabledInput.checked,
            zap_enabled: !!identityZapEnabledInput.checked,
          }),
        });

        const data = await readJsonOrThrow(response);
        identityResultOutput.value = JSON.stringify(data, null, 2);
        setStatus(`${t("toast.identity_saved")} ${alias}`);
      } catch (error) {
        const message = errorToMessage(error);
        identityResultOutput.value = String(message);
        showErrorDetail(message, error.liquidity);
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<span data-i18n="btn.identity_save">${t("btn.identity_save")}</span>`;
      }
    }

    // ------------------------------------------------------------------
    // NWC delegated events
    // ------------------------------------------------------------------

    nwcConnectionsList?.addEventListener("click", async (ev) => {
      if (!isNwcUiUnlocked()) return;
      const target = ev.target.closest("[data-nwc-action]");
      if (!target) return;

      const action = target.dataset.nwcAction;

      if (action === "copy-uri") {
        const uri = decodeURIComponent(target.dataset.nwcUri || "");
        if (nwcUriOutput) nwcUriOutput.value = uri;
        renderNwcQr(uri);
        await copyText(uri, t("toast.nwc_uri_copied"));
        return;
      }

      if (action === "show-qr") {
        const uri = decodeURIComponent(target.dataset.nwcUri || "");
        if (nwcUriOutput) nwcUriOutput.value = uri;
        renderNwcQr(uri);
        setStatus(t("toast.qr_updated"));
        return;
      }
      if (action === "edit") {
        openNwcEditor(target.dataset.nwcId);
        return;
      }
      if (action === "toggle") {
        const id = target.dataset.nwcId || "";
        if (!id) return;
        await toggleNwcConnection(id);
        return;
      }

      if (action === "delete") {
        const id = target.dataset.nwcId || "";
        if (!id) return;
        await deleteNwcConnection(id);
      }
    });

    nwcEditForm?.addEventListener("submit", saveNwcEdit);
    nwcEditCancel?.addEventListener("click", () => {
      const id = nwcEditItem?.id;
      closeNwcEditor();
      if (id) focusNwcEditAction(id);
    });

    document
      .getElementById("createNwcConnectionBtn")
      ?.addEventListener("click", createNwcConnection);
    document
      .getElementById("copyNwcUriBtn")
      ?.addEventListener("click", () => {
        if (!isNwcUiUnlocked()) return;
        return copyText(
          nwcUriOutput?.value || "",
          t("toast.nwc_uri_copied"),
        );
      });

    document
      .getElementById("loadIdentityBtn")
      ?.addEventListener("click", async () => {
        await loadIdentityConfig();
      });

    document
      .getElementById("saveIdentityBtn")
      ?.addEventListener("click", async () => {
        await saveIdentityConfig();
      });

    document
      .getElementById("saveNostrNotifyKeyBtn")
      ?.addEventListener("click", async () => {
        await saveNostrNotifyKey();
      });

    toggleNostrServerSignerBtn?.addEventListener("click", () => {
      nostrServerSignerVisible = !nostrServerSignerVisible;
      renderNostrServerSignerVisibility();
    });

    regenerateNostrServerSignerBtn?.addEventListener(
      "click",
      regenerateNostrServerSigner,
    );

    resetNostrSecretStoreBtn?.addEventListener(
      "click",
      resetNostrSecretStore,
    );

    identityResultOutput?.addEventListener("click", async () => {
      await copyText(
        identityResultOutput.value,
        t("toast.identity_result_copied"),
      );
    });

    document.getElementById('companionUpdateNotice')?.addEventListener('click',event=>{
      if(event.target.closest('[data-companion-open]')) openCompanion?.();
    });
    createCompanionPairingBtn?.addEventListener(
      "click",
      createCompanionPairing,
    );
    openCompanionPairingLink?.addEventListener("click", () => {
      const pairingUri = openCompanionPairingLink.dataset.pairingUri || "";
      if (pairingUri) window.location.href = pairingUri;
    });
    window.addEventListener("focus", () => {
      if (companionPushSection?.open || document.getElementById("companionUpdateNotice")?.hidden===false) {
        loadCompanionDevices().catch((error) =>
          console.error("Companion device refresh failed", error),
        );
      }
    });
    companionDevicesList?.addEventListener("click", async (event) => {
      const button = event.target.closest("[data-companion-revoke]");
      if (!button) return;
      try {
        await revokeCompanionDevice(button.dataset.companionRevoke || "");
      } catch (error) {
        setStatus(errorToMessage(error), "error", true);
      }
    });

    if (companionNotice) {
      setInterval(()=>{
        if(!document.hidden && (companionPushSection?.open || document.getElementById('companionUpdateNotice')?.hidden===false)) {
          loadCompanionDevices().catch(()=>{});
        }
      },30000);
    }

    function loadCompanionCard() {
      return loadCompanionDevices().catch(error => {
        if (companionPushStatus) {
          companionPushStatus.dataset.i18n = 'companion.load_failed';
          companionPushStatus.textContent = t('companion.load_failed');
        }
        console.error('Companion device load failed', error);
      });
    }
    function onOpen(card, load) {
      if (!card) return;
      card.addEventListener('toggle', () => { if (card.open) void load(); });
      if (card.open) void load();
    }
    async function loadWalletNotifications() {
      await loadCompanionCard();
      await completeCompanionBrowserPairing();
    }
    initNwcUi();
    QrDialog.bindTrigger(nwcQrBox, t('receive.enlarge_qr'), () => {
      if (!isNwcUiUnlocked()) return;
      nwcQrDialog = QrDialog.open({
        image: nwcQrBox.querySelector('canvas, img'), value: renderedNwcQrValue, trigger: nwcQrBox,
        copy: value => {
          if (isNwcUiUnlocked()) return copyText(value, t('toast.nwc_uri_copied'));
        },
        closeLabel: t('wallet.close'), copyLabel: t('wallet.copy'),
      });
    });
    if (nwcQrBox) {
      nwcQrBox.dataset.i18nAriaLabel = 'receive.enlarge_qr';
      nwcQrBox.dataset.i18nTitle = 'receive.enlarge_qr';
    }
    onOpen(nwcSection, () => {
      refreshNwcRelayStatus();
      nwcBackendInitialized = false;
      syncNwcBackendFields();
      isNwcUiUnlocked();
      return checkNwcSession(true);
    });
    nwcSection?.addEventListener("toggle", () => {
      if (!nwcSection.open) closeNwcUnlockModal();
    });
    onOpen(zapCard, loadNostrStatus);
    if (!companionNotice) onOpen(companionPushSection, loadCompanionCard);
    window.addEventListener('i18n:language-changed', () => {
      renderCompanionDevices(companionDevicesCache);
      if (isNwcUiUnlocked()) renderNwcConnections(nwcConnectionsCache);
    });
    return {loadWalletNotifications, loadIdentityConfig};
  }

  window.Bolt12SharedTools = {connect};
})();
