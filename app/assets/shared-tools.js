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
    const removeNostrNotifyKeyBtn = document.getElementById("removeNostrNotifyKeyBtn");
    const nostrNotifyRemoveHint = document.getElementById("nostrNotifyRemoveHint");
    let nostrNotifyChanging = false;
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
    let renderedNwcQrValue = "", nwcPairingSelection = null;
    const nwcConnectionsList = document.getElementById("nwcConnectionsList");
    const nwcEditPanel = document.getElementById("nwcEditPanel");
    const nwcEditForm = document.getElementById("nwcEditForm");
    const nwcEditError = document.getElementById("nwcEditError");
    const nwcEditSave = document.getElementById("nwcEditSave");
    const nwcEditCancel = document.getElementById("nwcEditCancel");
    let nwcEditItem;
    const editRelay = Object.fromEntries(["Panel", "Current", "Source", "External", "Url", "Address",
      "Hint", "Notice", "Activation", "Countdown", "Verify", "VerifyStatus", "Refresh", "Recover", "Copy", "Qr"]
      .map(key => [key, document.getElementById("nwcEditRelay" + key)]));
    let nwcRelayMutation = null, nwcReplayTimer, nwcEditConflict = false, nwcDraftConflict = false, nwcSettingsBusy = false;
    let nwcRelayNotice = "", nwcServerClock = null, nwcSettingsAttempt = null;
    let nwcEditPublicCheck = null, nwcEditPublicCheckFailed = "";
    // Only non-secret status metadata in memory, never in browser storage.
    const nwcRelayUncertain = new Map();
    const nwcRelayNeedsRead = new Set();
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
    let nwcLeaseRevision = 0;
    let nwcTimeoutMinutes = 15;
    let nwcLastActivitySent = -Infinity;
    let nwcActivityRequest;
    let nwcAutoLockSaving = false;
    let nwcSessionSignal;
    let nwcLeaseCheck;
    let nwcLeasePoll;
    const nwcAutoLockSelect = document.getElementById("nwcAutoLockMinutes");
    const nwcAutoLockWarning = document.getElementById("nwcAutoLockWarning");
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
    const editRelayDiagnostic = diagnostics?.mount(document.getElementById("nwcEditRelayDiagnostic"), () => {
      if (!nwcUnlocked || !nwcEditItem || nwcEditPanel.hidden || nwcRelayMutation || nwcSettingsBusy) return [];
      if (editRelay.Source.value === "external") {
        const url = editRelay.Url.value.trim();
        return url ? [{mode:"external", url}] : [];
      }
      if (!nwcRelayStatus || (editRelay.Source.value === "keep" && nwcEditItem.relay_url !== nwcRelayStatus.nwc_client_url)) return [];
      return nwcRelayStatus.use_public_address
        ? [{mode:"public", verified:nwcRelayStatus.public_verified === true}]
        : [{mode:"private", url:nwcRelayStatus.nwc_client_url || "", state:nwcRelayStatus.state}];
    }, {inlinePublic: true});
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

    // QRCodeJS 1.0.0 (SRI-pinned above) supplies the matrix. Its normal
    // drawing does not include a quiet zone and may round individual cells.
    // Paint the exact matrix once, including its own four-module white border,
    // so copying the canvas into the enlarged dialog retains the quiet zone.
    function drawNwcQr(renderQr, raw) {
      const encoded = new renderQr(document.createElement("div"), {
        text: raw,
        width: 256,
        height: 256,
        colorDark: "#000000",
        colorLight: "#ffffff",
        correctLevel: renderQr.CorrectLevel.M,
      });
      const matrix = encoded._oQRCode;
      const count = matrix?.getModuleCount();
      if (!Number.isInteger(count) || count < 21 || count > 177 || (count - 21) % 4 !== 0) {
        throw new Error("Invalid QR matrix");
      }
      const border = 4;
      const scale = 8; // Integer source pixels per module, even for long URIs.
      const modules = count + 2 * border;
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = modules * scale;
      canvas.dataset.nwcQrModules = String(modules);
      canvas.style.setProperty("--nwc-qr-modules", String(modules));
      const ctx = canvas.getContext("2d", {alpha: false});
      if (!ctx) throw new Error("QR canvas unavailable");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "#000000";
      for (let row = 0; row < count; row++) {
        for (let col = 0; col < count; col++) {
          if (matrix.isDark(row, col)) {
            ctx.fillRect((col + border) * scale, (row + border) * scale, scale, scale);
          }
        }
      }
      return canvas;
    }

    let nwcQrGeneration = 0;
    async function renderNwcQr(value) {
      const qrEl =
        document.getElementById("nwcQr") ||
        document.getElementById("nwcQrBox") ||
        nwcQrBox;
      if (!qrEl) return;

      const raw = String(value || "");
      const generation = ++nwcQrGeneration;
      renderedNwcQrValue = "";
      qrEl.classList.remove("nwcQrReady");
      qrEl.innerHTML = "";

      if (!raw) {
        qrEl.innerHTML = `<div class="hint" data-i18n="hint.nwc_no_qr">${t("hint.nwc_no_qr")}</div>`;
        return;
      }

      try {
        const renderQr = await loadQrLibrary();
        if (generation !== nwcQrGeneration) return;
        const canvas = drawNwcQr(renderQr, raw);
        qrEl.replaceChildren(canvas);
        qrEl.classList.add("nwcQrReady");
        renderedNwcQrValue = raw;
      } catch (err) {
        if (generation !== nwcQrGeneration) return;
        qrEl.innerHTML = `<div class="hint" data-i18n="hint.qr_render_failed">${t("hint.qr_render_failed")}</div>`;
      }
    }

    function setNwcUnlockedState(unlocked) {
      nwcUnlocked = !!unlocked;
      nwcDiagnostic?.refresh();
      editRelayDiagnostic?.refresh();

      if (nwcLockedBox) nwcLockedBox.hidden = unlocked;
      if (nwcUnlockedArea) nwcUnlockedArea.hidden = !unlocked;

      if (unlocked) scheduleNwcLeaseCheck();
      if (!unlocked) {
        clearInterval(nwcLeasePoll);
        nwcLeasePoll = null;
        nwcBackendInitialized = false;
        if (nwcBackendSelect) nwcBackendSelect.value = "";
        nwcStateVersion++;
        nwcUnlockDeadline = 0;
        nwcLeaseRevision = 0;
        nwcLastActivitySent = -Infinity;
        nwcActivityRequest = null;
        nwcLeaseCheck = null;
        clearTimeout(nwcUnlockTimer);
        nwcConnectionsCache = [];
        nwcPairingSelection = null;
        nwcServerClock = null;
        closeNwcEditor();
        nwcQrDialog?.close();
        nwcQrDialog = null;
        if (nwcUriOutput) nwcUriOutput.value = "";
        showNwcPairingState(null);
        renderNwcQr("");
        nwcConnectionsList?.replaceChildren();
      }
    }

    function isNwcUiUnlocked() {
      if (nwcUnlocked && Date.now() >= nwcUnlockDeadline) setNwcUnlockedState(false);
      return nwcUnlocked;
    }

    function startNwcAutoLock(deadline) {
      clearTimeout(nwcUnlockTimer);
      nwcUnlockDeadline = deadline;
      nwcUnlockTimer = setTimeout(() => {
        setNwcUnlockedState(false);
        if (nwcSection?.open) setStatus(t("toast.nwc_locked"));
      }, Math.max(0, deadline - Date.now()));
    }

    function applyNwcLease(data, sentAt) {
      // Ignore out-of-order activity/status/list responses. Never trust a
      // browser-selected duration as authorization for keeping secrets visible.
      if (!Number.isSafeInteger(data.session_revision)
          || ![0, 1, 5, 15, 30, 60].includes(data.timeout_minutes)) {
        throw new Error(t("nwc.load_failed"));
      }
      if (data.session_revision < nwcLeaseRevision) return isNwcUiUnlocked();
      const deadline = sentAt + data.expires_in * 1000;
      if (!Number.isFinite(deadline)) throw new Error(t("nwc.load_failed"));
      if (deadline <= Date.now()) {
        setNwcUnlockedState(false);
        return false;
      }
      nwcLeaseRevision = data.session_revision;
      nwcTimeoutMinutes = data.timeout_minutes;
      if (nwcAutoLockSelect && !nwcAutoLockSaving) nwcAutoLockSelect.value = String(nwcTimeoutMinutes);
      if (nwcAutoLockWarning) nwcAutoLockWarning.hidden = nwcTimeoutMinutes !== 0;
      startNwcAutoLock(deadline);
      return true;
    }

    function scheduleNwcLeaseCheck() {
      clearInterval(nwcLeasePoll);
      nwcLeasePoll = null;
      if (!nwcUnlocked || document.visibilityState !== "visible") return;
      // Read-only, foreground-only revocation check. In particular this is
      // not a keepalive: the endpoint cannot change server-side inactivity.
      nwcLeasePoll = setInterval(() => void refreshNwcLease(), 30000);
    }

    async function refreshNwcLease() {
      if (!isNwcUiUnlocked() || nwcLocking) return;
      if (nwcLeaseCheck) return nwcLeaseCheck;
      const version = nwcStateVersion, sentAt = Date.now();
      const job = (async () => {
        try {
          const data = await sendNwcRequest("/api/admin/nwc/session", {cache:"no-store"});
          if (version === nwcStateVersion && isNwcUiUnlocked()) applyNwcLease(data, sentAt);
        } catch (err) {
          // Auth failures clear the UI in sendNwcRequest. A 403 here can
          // mean Pay setup/password was removed. Network failure cannot extend.
          if (err.status === 403 && version === nwcStateVersion) setNwcUnlockedState(false);
        }
      })();
      nwcLeaseCheck = job;
      try { await job; } finally { if (nwcLeaseCheck === job) nwcLeaseCheck = null; }
    }

    function recordNwcActivity(event) {
      if (!event.isTrusted || document.hidden || !isNwcUiUnlocked()
          || nwcLocking || !nwcSection.open
          || !(nwcSection.contains(event.target) || nwcQrDialog?.contains(event.target))) return;
      const sentAt = Date.now();
      if (nwcActivityRequest || nwcAutoLockSaving || sentAt - nwcLastActivitySent < 5000) return;
      nwcLastActivitySent = sentAt;
      const version = nwcStateVersion, revision = nwcLeaseRevision;
      const job = (async () => {
        try {
          const data = await sendNwcRequest("/api/admin/nwc/activity", {method:"POST"});
          if (version !== nwcStateVersion || !isNwcUiUnlocked()) return;
          if (applyNwcLease(data, sentAt) && data.session_revision > revision) nwcSessionSignal?.postMessage("refresh");
        } catch (err) { /* No retry or extension without another real interaction. */ }
      })();
      nwcActivityRequest = job;
      void job.finally(() => { if (nwcActivityRequest === job) nwcActivityRequest = null; });
    }

    async function saveNwcAutoLock() {
      if (!isNwcUiUnlocked() || nwcAutoLockSaving) return;
      const version = nwcStateVersion, sentAt = Date.now();
      nwcAutoLockSaving = true;
      nwcAutoLockSelect.disabled = true;
      try {
        const data = await sendNwcRequest("/api/admin/nwc/auto-lock", {
          method:"PATCH", headers:{"Content-Type":"application/json"},
          body:JSON.stringify({minutes:Number(nwcAutoLockSelect.value)}),
        });
        if (version === nwcStateVersion && isNwcUiUnlocked() && applyNwcLease(data, sentAt)) {
          nwcSessionSignal?.postMessage("refresh");
        }
      } catch (err) {
        if (version === nwcStateVersion) {
          setStatus(t("nwc.auto_lock_save_failed"), "error");
          // A lost response might follow a successful write. Read only.
          await refreshNwcLease();
        }
      } finally {
        nwcAutoLockSaving = false;
        nwcAutoLockSelect.disabled = false;
        nwcAutoLockSelect.value = String(nwcTimeoutMinutes);
      }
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
        nwcSessionSignal?.postMessage("lock"); // prior token was replaced
        await checkNwcSession(true);
        if (isNwcUiUnlocked()) setStatus(t("toast.nwc_unlocked"));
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
        const res = await fetch("/api/admin/nwc/lock", {
          method: "POST",
          credentials: "include",
        });
        if (!res.ok && res.status !== 401) throw new Error();
        nwcSessionSignal?.postMessage("lock");
        setStatus(t("toast.nwc_locked"));
      } catch (err) {
        // Local secrets are cleared even if server-side revocation is unconfirmed.
        setStatus(t("nwc.auto_lock_revoke_failed"), "error");
      } finally {
        nwcLocking = false;
      }
    }

    // ------------------------------------------------------------------
    // NWC rendering
    // ------------------------------------------------------------------

    function relaySource(item) { return item.relay_source === "integrated" ? "integrated" : "external"; }
    function relayActivation(item) {
      const status = item?.relay_activation_status;
      return ["configured", "disabled", "recovery_required", "pending"].includes(status) ? status : "pending";
    }
    function relayActivationKey(item) {
      const status = relayActivation(item);
      return "nwc.relay_activation_" + (nwcRelayNeedsRead.has(item.id) ||
        (nwcRelayUncertain.has(item.id) && ["configured", "disabled"].includes(status)) ? "pending" : status);
    }
    function relayUncertain(item) {
      return !!item && (nwcRelayUncertain.has(item.id) ||
        !["configured", "disabled"].includes(relayActivation(item)));
    }
    function pairingAvailable(item) { return !!item?.uri && !relayUncertain(item) && !nwcRelayNeedsRead.has(item.id); }

    function installNwcRelaySnapshot(connections) {
      // GET is authoritative, even at generation zero. Invalidate local
      // outcomes, including an earlier successful POST, on every fresh read.
      for (const item of connections) {
        nwcRelayUncertain.delete(item.id);
        if (nwcEditItem?.id !== item.id) nwcRelayNeedsRead.delete(item.id);
      }
      nwcConnectionsCache = connections;
      if (nwcEditItem && !nwcRelayMutation && !nwcSettingsBusy) {
        const previous = nwcEditItem;
        const fresh = connections.find(item => item.id === previous.id);
        if (!fresh || fresh.settings_revision !== previous.settings_revision ||
            fresh.relay_generation !== previous.relay_generation || fresh.relay_url !== previous.relay_url ||
            relaySource(fresh) !== relaySource(previous) || nwcEditConflict) {
          nwcEditConflict = true;
          nwcRelayNeedsRead.add(previous.id);
          nwcRelayNotice = "nwc.relay_conflict";
          // Preserve the draft, but do not expose an obsolete pairing URI.
          nwcEditItem = {...previous, relay_activation_status:"pending", uri:""};
        } else {
          nwcEditItem = fresh;
          nwcRelayNeedsRead.delete(fresh.id);
          nwcRelayNotice = "";
        }
        syncNwcEditRelayFields();
        startNwcReplayCountdown();
      }
    }

    function updateNwcServerClock(response) {
      const serverTime = Date.parse(response.headers?.get("Date") || "");
      // HTTP Date has second precision. Use a monotonic elapsed time from
      // receipt (conservative for network delay); local time is the fallback.
      if (Number.isFinite(serverTime)) nwcServerClock = {serverTime, received: performance.now()};
    }
    function nwcServerNow() {
      return nwcServerClock ? nwcServerClock.serverTime + performance.now() - nwcServerClock.received : Date.now();
    }
    function replaySeconds(item) {
      const cutoff = Number(item?.relay_accept_after || 0);
      return cutoff > 0 && Number.isFinite(cutoff) ? Math.max(0, Math.ceil((cutoff + 1 - nwcServerNow()/1000))) : 0;
    }
    function clearNwcReplayTimer() {
      clearInterval(nwcReplayTimer);
      nwcReplayTimer = null;
    }
    function updateNwcReplayCountdown() {
      if (!editRelay.Countdown) return;
      const item = nwcEditItem;
      const remaining = replaySeconds(item);
      editRelay.Countdown.hidden = !item?.relay_accept_after;
      if (!editRelay.Countdown.hidden) {
        const key = !remaining ? "nwc.relay_wait_done" : !pairingAvailable(item) ? "nwc.relay_wait_pending" :
          relayActivation(item) === "disabled" ? "nwc.relay_wait_disabled" : "nwc.relay_wait";
        // Keep the existing expiry timer, but avoid a visible ticking
        // countdown or implying that all NWC operations are unavailable.
        if (editRelay.Countdown.dataset.i18n !== key || editRelay.Countdown.textContent !== t(key)) setUiText(editRelay.Countdown, key);
      }
      if (!remaining) clearNwcReplayTimer();
    }
    function startNwcReplayCountdown() {
      clearNwcReplayTimer();
      updateNwcReplayCountdown();
      if (replaySeconds(nwcEditItem) && !nwcEditPanel.hidden && nwcSection?.open && nwcUnlocked) {
        nwcReplayTimer = setInterval(updateNwcReplayCountdown, 1000);
      }
    }
    function showNwcPairingState(item) {
      const hint = document.getElementById("nwcUriState");
      if (!hint) return;
      hint.hidden = !item || relayActivation(item) !== "disabled";
      if (!hint.hidden) setUiText(hint, relayActivationKey(item));
    }
    function clearNwcPairing() {
      showNwcPairingState(null);
      nwcQrDialog?.close();
      nwcQrDialog = null;
      if (nwcUriOutput) nwcUriOutput.value = "";
      return renderNwcQr("");
    }
    function showNwcPairing(item) {
      if (!isNwcUiUnlocked() || !pairingAvailable(item)) return;
      nwcPairingSelection = item.id;
      nwcQrDialog?.close();
      nwcQrDialog = null;
      if (nwcUriOutput) nwcUriOutput.value = item.uri;
      showNwcPairingState(item);
      return renderNwcQr(item.uri);
    }
    function syncNwcUriAndQr(connections) {
      const all = Array.isArray(connections) ? connections : [];
      const current = all.find(item => item.id === nwcPairingSelection);
      // Do not silently substitute another pair's QR for a selected pending
      // pair. Other connection cards retain their own copy/QR actions.
      if (current && !pairingAvailable(current)) { void clearNwcPairing(); return; }
      const selected = current || all.find(pairingAvailable);
      nwcPairingSelection = selected?.id || null;
      if (selected) {
        showNwcPairingState(selected);
        if (selected.uri !== nwcUriOutput?.value) { void clearNwcPairing(); void showNwcPairing(selected); }
        else if (renderedNwcQrValue !== selected.uri) void renderNwcQr(selected.uri);
      } else void clearNwcPairing();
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
      const uri = pairingAvailable(item) ? item.uri : "";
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
         <div class="hint" role="status">${esc(t(relayActivationKey(item)))}</div>
         ${uri ? `<div
           class="valueBox mono copyable"
           style="margin-top:10px;"
           data-nwc-action="copy-uri"
           data-nwc-id="${esc(item.id)}"
         >
           ${esc(uri)}
         </div>` : ""}

         <div class="historyActions">
           ${uri ? `<button
             class="secondary"
             type="button"
             data-nwc-action="copy-uri"
             data-nwc-id="${esc(item.id)}"
           >${t("btn.nwc_copy_uri")}</button>

           <button
             class="secondary"
             type="button"
             data-nwc-action="show-qr"
             data-nwc-id="${esc(item.id)}"
           >
             <span data-i18n="btn.nwc_show_qr">${t("btn.nwc_show_qr")}</span>
           </button>` : ""}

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

      if (!applyNwcLease(data, sentAt)) return false;

      const connections = data.connections || [];
      updateNwcServerClock(res);
      setNwcUnlockedState(true);
      installNwcRelaySnapshot(connections);
      renderNwcConnections(connections);
      syncNwcUriAndQr(connections);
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
      // Only trusted, targeted interaction can renew inactivity. No mousemove,
      // network activity, visibility transition or timer can post activity.
      for (const type of ["pointerdown", "keydown", "input", "change", "click"]) {
        document.addEventListener(type, recordNwcActivity, true);
      }
      nwcAutoLockSelect?.addEventListener("change", saveNwcAutoLock);
      document.getElementById("logoutBtn")?.addEventListener("click", () => {
        setNwcUnlockedState(false);
        nwcSessionSignal?.postMessage("lock");
      }, true);
      if (typeof BroadcastChannel === "function") {
        nwcSessionSignal = new BroadcastChannel("bolt12pay-nwc-session");
        nwcSessionSignal.onmessage = event => {
          if (event.data === "lock" && nwcUnlocked) setNwcUnlockedState(false);
          else if (event.data === "refresh" && !document.hidden) void refreshNwcLease();
        };
      }
      const refreshWhenOpen = () => {
        if (nwcSection.open) refreshNwcRelayStatus();
        // Revalidate without replacing an in-progress edit or renewing inactivity.
        if (isNwcUiUnlocked()) void refreshNwcLease();
      };
      document.addEventListener("visibilitychange", () => {
        scheduleNwcLeaseCheck();
        if (!document.hidden && isNwcUiUnlocked()) void refreshNwcLease();
      });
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
      if (nwcLocking || nwcRelayMutation || nwcSettingsBusy || nwcEditPublicCheck) return;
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

    function refreshNwcRelayStatus() {
      if (!nwcRelaySource) return Promise.resolve(false);
      if (nwcRelayStatusRequest) return nwcRelayStatusRequest;
      const option = nwcRelaySource.querySelector('option[value="integrated"]');
      nwcRelayStatusRequest = (async () => {
        try {
          const response = await fetch("/api/admin/relay/status", {cache:"no-store", signal:AbortSignal.timeout(10000)});
          if (!response.ok) throw new Error("Relay status unavailable");
          nwcRelayStatus = await response.json();
          option.disabled = false;
          if (!nwcRelayChosen) nwcRelaySource.value = nwcRelayStatus.nwc_default_source;
          return true;
        } catch {
          if (!nwcRelayStatus) option.disabled = true;
          return false;
        } finally {
          nwcRelayStatusRequest = null;
          syncNwcRelayFields();
          syncNwcEditRelayFields();
        }
      })();
      return nwcRelayStatusRequest;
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
        await loadNwcConnections();
        const created = nwcConnectionsCache.find(item => item.id === data.connection?.id);
        if (created && pairingAvailable(created)) void showNwcPairing(created);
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
      clearNwcReplayTimer();
      nwcEditItem = null;
      nwcSettingsAttempt = null;
      nwcEditConflict = nwcDraftConflict = false;
      nwcEditPublicCheck = null;
      nwcEditPublicCheckFailed = "";
      nwcRelayNotice = "";
      if (editRelay.Panel) {
        editRelay.Source.value = "external";
        editRelay.Url.value = "";
        for (const key of ["Current", "Address", "Hint", "Notice", "Activation", "Countdown", "VerifyStatus"]) {
          editRelay[key].textContent = "";
          delete editRelay[key].dataset.i18n;
          delete editRelay[key].dataset.i18nParams;
        }
        editRelayDiagnostic?.refresh();
      }
      if (editRelay.Verify) editRelay.Verify.hidden = editRelay.VerifyStatus.hidden = true;
      nwcEditForm.reset();
      nwcEditError.hidden = true;
      nwcEditError.textContent = "";
      delete nwcEditError.dataset.i18n;
      nwcEditPanel.hidden = true;
    }

    function openNwcEditor(id) {
      if (!nwcEditForm || nwcSettingsBusy || nwcRelayMutation || nwcEditPublicCheck || !isNwcUiUnlocked()) return;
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
      if (editRelay.Panel) {
        editRelay.Source.value = relaySource(item) === "integrated" ? "keep" : "external";
        editRelay.Url.value = relaySource(item) === "external" ? item.relay_url || "" : "";
        nwcRelayNotice = nwcRelayUncertain.get(item.id) || "";
        syncNwcEditRelayFields();
        startNwcReplayCountdown();
        void refreshNwcRelayStatus();
      }
      fields.namedItem("name").focus();
    }

    function showNwcEditError(key) {
      setUiText(nwcEditError, key);
      nwcEditError.hidden = false;
    }

    async function saveNwcEdit(event) {
      event.preventDefault();
      if (!isNwcUiUnlocked() || !nwcEditItem || nwcSettingsBusy || nwcEditPublicCheck || nwcEditSave.disabled || nwcRelayMutation || nwcEditConflict || relayUncertain(nwcEditItem)) return;
      const item = nwcEditItem;
      const limits = item.limits || {};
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
      if (!Number.isSafeInteger(payload.max_payment_sat) || payload.max_payment_sat < 0 || payload.max_payment_sat > 100000000 || !payload.max_payment_sat && limits.max_payment_sat) {
        showNwcEditError("nwc.max_required");
        return;
      }
      if (!["none", "day", "week", "month"].includes(payload.budget_period) || !Number.isSafeInteger(payload.budget_amount_sat) || payload.budget_amount_sat < 0 || payload.budget_amount_sat > 1000000000 || (payload.allow_pay_invoice && payload.budget_period !== "none" && payload.budget_amount_sat < 1)) {
        showNwcEditError("nwc.budget_required");
        return;
      }

      const target = selectedNwcRelayTarget();
      if (!target || (target.relay_source !== relaySource(item) || target.relay_url !== item.relay_url) && item.signer_mismatch === true) {
        showNwcEditError("nwc.relay_target_failed");
        return;
      }
      const relayChanged = target.relay_source !== relaySource(item) || target.relay_url !== item.relay_url;
      const desired = JSON.stringify([payload.name.trim() || "NWC Connection", payload.max_payment_sat, payload.budget_period,
        payload.budget_amount_sat, payload.allow_get_info, payload.allow_get_balance, payload.allow_pay_invoice]);
      const settingsChanged = desired !== settingsFingerprint(item);
      if (relayChanged && !confirm(t(settingsChanged ? "nwc.relay_confirm_combined" : "nwc.relay_confirm"))) return;
      if (!settingsChanged && !relayChanged) {
        closeNwcEditor();
        return;
      }
      nwcSettingsBusy = true;
      const version = relayChanged ? nwcStateVersion + 1 : ++nwcStateVersion;
      const current = () => version === nwcStateVersion && isNwcUiUnlocked() && nwcEditItem?.id === item.id;
      const normalFields = Object.keys(payload).filter(key => key !== "revision");
      for (const key of normalFields) nwcEditForm.elements.namedItem(key).disabled = true;
      syncNwcEditRelayFields();
      nwcEditError.hidden = true;
      let complete = false;
      try {
        if (relayChanged) {
          const {revision, ...settings} = payload;
          if (settingsChanged) nwcSettingsAttempt = {desired, revision, target,
            previous:settingsFingerprint(item), previousTarget:{relay_source:relaySource(item), relay_url:item.relay_url}};
          const confirmed = await changeNwcRelay(false, target, settingsChanged ? settings : null);
          if (!current() || !confirmed) return;
          if (settingsChanged) {
            // One atomic POST. The read-only GET refreshes the durable budget
            // summary and current activation; never issue a second write.
            try {
              if (!await loadNwcConnections() || !current()) throw new Error("read incomplete");
              const fresh = nwcConnectionsCache.find(value => value.id === item.id);
              if (!fresh || fresh.settings_revision !== revision + 1 ||
                  settingsFingerprint(fresh) !== desired || !matchesNwcRelayTarget(fresh, target))
                throw new Error("state changed");
              nwcEditItem = fresh;
              nwcSettingsAttempt = null;
              if (relayUncertain(fresh)) {
                nwcRelayNotice = "nwc.settings_saved_relay_pending";
                return;
              }
              nwcRelayNotice = "nwc.relay_changed";
            } catch {
              if (current()) {
                nwcRelayNeedsRead.add(item.id);
                nwcEditConflict = true;
                showNwcEditError("nwc.settings_unknown");
              }
              return;
            }
          }
        } else if (settingsChanged) {
          nwcSettingsAttempt = {desired, revision:payload.revision, previous:settingsFingerprint(item)};
          try {
            const result = await sendNwcRequest(`/api/admin/nwc/connections/${encodeURIComponent(item.id)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            });
            if (result?.ok !== true) throw new Error("unconfirmed settings response");
          } catch (error) {
            if (current()) {
              nwcRelayNeedsRead.add(item.id);
              nwcEditConflict = true;
              showNwcEditError(error.status === 409 || error.status === 404 ? "nwc.edit_conflict" : "nwc.settings_unknown");
            }
            return;
          }
          if (!current()) return;
        }
        if (relayChanged && relayUncertain(nwcEditItem)) {
          nwcRelayNotice = "nwc.relay_runtime_pending";
          return;
        }
        complete = true;
      } finally {
        nwcSettingsBusy = false;
        for (const key of normalFields) nwcEditForm.elements.namedItem(key).disabled = false;
        if (current()) {
          syncNwcEditRelayFields();
          renderNwcConnections(nwcConnectionsCache);
          syncNwcUriAndQr(nwcConnectionsCache);
          startNwcReplayCountdown();
        }
      }
      if (!complete || !current()) return;
      if (relayChanged) {
        setStatus(t("nwc.updated"));
        return; // keep the new pairing and replay countdown visible
      }
      closeNwcEditor();
      await checkNwcSession(false, true);
      if (isNwcUiUnlocked()) {
        setStatus(t("nwc.updated"));
        focusNwcEditAction(item.id);
      }
    }

    function selectedNwcRelayTarget() {
      if (!editRelay.Panel || !nwcEditItem) return null;
      if (editRelay.Source.value === "keep") return {relay_source:relaySource(nwcEditItem), relay_url:nwcEditItem.relay_url};
      if (editRelay.Source.value === "external") {
        const url = editRelay.Url.value.trim();
        return url ? {relay_source:"external", relay_url:url} : null;
      }
      const url = nwcRelayStatus?.nwc_client_url;
      return url && (!nwcRelayStatus.use_public_address || nwcRelayStatus.public_verified === true)
        ? {relay_source:"integrated", relay_url:url} : null;
    }

    function storedNwcRelayTarget(item) {
      if (!item || nwcRelayNeedsRead.has(item.id)) return null;
      const source = relaySource(item), url = item.relay_url;
      if (source === "integrated" && (url !== nwcRelayStatus?.nwc_client_url ||
          (nwcRelayStatus.use_public_address && nwcRelayStatus.public_verified !== true))) return null;
      return url ? {relay_source:source, relay_url:url} : null;
    }

    function syncNwcEditRelayFields() {
      if (!editRelay.Panel || !nwcEditItem) return;
      const item = nwcEditItem, uncertain = relayUncertain(item);
      const needsRead = nwcRelayNeedsRead.has(item.id);
      const busy = !!nwcRelayMutation || nwcSettingsBusy || !!nwcEditPublicCheck || !!document.getElementById("createNwcConnectionBtn")?.disabled;
      const integrated = editRelay.Source.value === "integrated";
      const target = selectedNwcRelayTarget();
      editRelay.Current.textContent = needsRead ? t("nwc.relay_unknown_address") :
        `${t(relaySource(item) === "integrated" ? "relay.integrated" : "relay.external")} · ${item.relay_url || ""}`;
      editRelay.External.hidden = editRelay.Source.value !== "external";
      editRelay.Address.hidden = !integrated || !nwcRelayStatus?.nwc_client_url;
      editRelay.Address.textContent = integrated ? nwcRelayStatus?.nwc_client_url || "" : "";
      editRelay.Hint.hidden = !integrated || (!!target && nwcRelayStatus.nwc_available && !nwcRelayStatus.nwc_loopback_only);
      if (!editRelay.Hint.hidden) setUiText(editRelay.Hint, !target ? "relay.nwc_address_unavailable" :
        nwcRelayStatus.nwc_loopback_only ? "relay.nwc_loopback" : "relay.nwc_auto_start");
      const publicTarget = (integrated || (editRelay.Source.value === "keep" && relaySource(item) === "integrated")) &&
        nwcRelayStatus?.use_public_address === true;
      editRelay.Verify.hidden = !publicTarget || nwcRelayStatus.public_verified === true;
      editRelay.Verify.disabled = busy || nwcRelayStatus?.state !== "ready";
      editRelay.VerifyStatus.hidden = !publicTarget || (!nwcEditPublicCheck && (!nwcEditPublicCheckFailed || nwcRelayStatus.public_verified));
      if (!editRelay.VerifyStatus.hidden) setUiText(editRelay.VerifyStatus,
        nwcEditPublicCheck ? "relay.public_checking" : nwcEditPublicCheckFailed);
      editRelay.Source.disabled = editRelay.Url.disabled = busy || uncertain || needsRead;
      editRelay.Refresh.hidden = !needsRead && !nwcEditConflict && !uncertain;
      editRelay.Refresh.disabled = busy || nwcDraftConflict;
      editRelay.Recover.hidden = needsRead || nwcEditConflict || !uncertain;
      editRelay.Recover.disabled = busy || !storedNwcRelayTarget(item) || item.signer_mismatch === true;
      editRelay.Recover.title = !editRelay.Recover.hidden && !storedNwcRelayTarget(item) ? t("nwc.relay_recovery_unavailable") : "";
      editRelay.Copy.hidden = editRelay.Qr.hidden = !pairingAvailable(item) || needsRead;
      editRelay.Copy.disabled = editRelay.Qr.disabled = busy;
      nwcEditSave.disabled = busy || uncertain || needsRead || nwcEditConflict || !target;
      nwcEditCancel.disabled = busy;
      setUiText(editRelay.Activation, relayActivationKey(item));
      const notice = nwcRelayNotice || (needsRead ? "nwc.relay_conflict" : uncertain && !storedNwcRelayTarget(item) ? "nwc.relay_recovery_unavailable" : "");
      editRelay.Notice.hidden = !notice;
      if (notice) setUiText(editRelay.Notice, notice);
      else {
        editRelay.Notice.textContent = "";
        delete editRelay.Notice.dataset.i18n;
      }
      editRelayDiagnostic?.refresh();
    }

    async function verifyNwcEditPublic() {
      if (!isNwcUiUnlocked() || !nwcEditItem || nwcEditPublicCheck || nwcSettingsBusy ||
          nwcRelayMutation || editRelay.Verify.hidden || editRelay.Verify.disabled ||
          !["integrated", "keep"].includes(editRelay.Source.value) || !nwcRelayStatus?.use_public_address) return;
      const operation = {id:nwcEditItem.id, version:nwcStateVersion, source:editRelay.Source.value, url:nwcEditItem.relay_url};
      nwcEditPublicCheck = operation;
      nwcEditPublicCheckFailed = "";
      const current = () => nwcEditPublicCheck === operation && operation.version === nwcStateVersion &&
        isNwcUiUnlocked() && nwcEditItem?.id === operation.id && editRelay.Source.value === operation.source;
      const request = async (url, options = {}) => {
        if (!current()) throw Error("Verification cancelled");
        const response = await sendNwcRequest(url, {cache:"no-store", signal:AbortSignal.timeout(10000), ...options});
        if (!current()) throw Error("Verification cancelled");
        return response;
      };
      syncNwcEditRelayFields();
      try {
        const saved = await request("/api/admin/relay");
        const addresses = saved.addresses;
        if (!addresses?.use_public_address || !addresses.public_wss_url || !addresses.revision || saved.state !== "ready")
          throw Error("Public relay unavailable");
        if (operation.source === "keep" && addresses.public_wss_url !== operation.url) {
          nwcEditPublicCheckFailed = "nwc.relay_verify_select_integrated";
          return;
        }
        // Exactly the Relay Manager's saved-configuration browser proof.
        const result = await globalThis.Bolt12RelayAccess.verifySaved(request,
          {url:addresses.public_wss_url, revision:addresses.revision});
        if (!current() || !result.verified) throw Error("Public proof failed");
        // Do not accept a pre-verification status response.
        if (nwcRelayStatusRequest) await nwcRelayStatusRequest;
        if (!current() || !await refreshNwcRelayStatus() || !current() ||
            !nwcRelayStatus.public_verified || !nwcRelayStatus.use_public_address ||
            nwcRelayStatus.nwc_client_url !== addresses.public_wss_url)
          throw Error("Public proof no longer current");
      } catch {
        if (current()) nwcEditPublicCheckFailed = "relay.public_check_failed";
      } finally {
        if (nwcEditPublicCheck === operation) {
          nwcEditPublicCheck = null;
          if (isNwcUiUnlocked() && nwcEditItem?.id === operation.id) syncNwcEditRelayFields();
        }
      }
    }

    function mergeNwcRelayResult(item, connection) {
      const updated = {...item};
      for (const key of ["relay_url", "relay_source", "relay_runtime_url", "relay_access", "shared_relay_ingress"]) {
        delete updated[key];
        if (Object.hasOwn(connection, key)) updated[key] = connection[key];
      }
      updated.settings_revision = connection.revision;
      updated.relay_generation = connection.relay_generation;
      updated.relay_accept_after = connection.relay_accept_after;
      updated.enabled = connection.enabled;
      for (const key of ["name", "permissions", "limits"]) {
        if (Object.hasOwn(connection, key)) updated[key] = connection[key];
      }
      updated.uri = connection.uri || "";
      updated.relay_activation_status = relayActivation(connection);
      nwcConnectionsCache = nwcConnectionsCache.map(value => value.id === item.id ? updated : value);
      nwcEditItem = updated; // the normal form's draft is intentionally untouched
      return updated;
    }

    function validRelayResult(connection, item) {
      return connection?.id === item.id && Number.isSafeInteger(connection.revision) &&
        connection.revision >= (item.settings_revision ?? 0) &&
        Number.isSafeInteger(connection.relay_generation) && Number.isSafeInteger(connection.relay_accept_after) &&
        typeof connection.relay_url === "string" && typeof connection.uri === "string";
    }

    async function changeNwcRelay(recover = false, confirmedTarget = null, settings = null) {
      if (!isNwcUiUnlocked() || !nwcEditItem || nwcRelayMutation || (nwcSettingsBusy && !confirmedTarget) || nwcEditConflict || document.getElementById("createNwcConnectionBtn")?.disabled) return;
      const item = nwcEditItem;
      const target = recover ? storedNwcRelayTarget(item) : confirmedTarget;
      if (!target || (!recover && (relayUncertain(item) || nwcRelayNeedsRead.has(item.id)))) return;
      if (recover && !confirm(t("nwc.relay_confirm"))) return;
      const version = ++nwcStateVersion; // invalidate list responses started before this mutation
      const previousUncertain = nwcRelayUncertain.get(item.id);
      const operation = {id:item.id};
      nwcRelayMutation = operation;
      nwcRelayNeedsRead.add(item.id);
      nwcRelayUncertain.set(item.id, "nwc.relay_unknown");
      nwcRelayNotice = "nwc.relay_changing";
      nwcPairingSelection = item.id;
      void clearNwcPairing();
      renderNwcConnections(nwcConnectionsCache);
      syncNwcEditRelayFields();
      const currentEditor = () => version === nwcStateVersion && isNwcUiUnlocked() && nwcEditItem?.id === item.id;
      try {
        const response = await fetch(`/api/admin/nwc/connections/${encodeURIComponent(item.id)}/relay`, {
          method:"POST", credentials:"include", cache:"no-store",
          headers:{"Content-Type":"application/json"}, // shared csrf-fetch attaches token
          body:JSON.stringify({...target, revision:item.settings_revision ?? 0, ...(settings ? {settings} : {})}),
        });
        if (!currentEditor()) return;
        if (response.status === 401) { setNwcUnlockedState(false); return; }
        updateNwcServerClock(response);
        const data = await response.json();
        if (!currentEditor()) return;
        const valid = validRelayResult(data.connection, item);
        const attempt = settings ? nwcSettingsAttempt : null;
        const completeSettings = valid && typeof data.connection.name === "string" &&
          ["max_payment_sat", "budget_amount_sat"].every(key => Number.isSafeInteger(data.connection.limits?.[key])) &&
          typeof data.connection.limits?.budget_period === "string" &&
          ["get_info", "get_balance", "pay_invoice"].every(key => typeof data.connection.permissions?.[key] === "boolean");
        const fullTarget = !settings || (attempt && completeSettings && settingsFingerprint(data.connection) === attempt.desired &&
          data.connection.revision === attempt.revision + 1 && matchesNwcRelayTarget(data.connection, target));
        const fullPrevious = !settings || (attempt && valid && settingsFingerprint(data.connection) === attempt.previous &&
          data.connection.revision === attempt.revision && matchesNwcRelayTarget(data.connection, attempt.previousTarget));
        if (response.ok && data.ok === true && ["changed", "unchanged"].includes(data.status) &&
            data.stored_state === "target" && valid && fullTarget && data.connection.uri &&
            data.connection.revision === (item.settings_revision ?? 0) + Number(data.status === "changed") &&
            ["configured", "disabled", "pending"].includes(data.connection.relay_activation_status) &&
            relaySource(data.connection) === target.relay_source && data.connection.relay_url === target.relay_url) {
          const updated = mergeNwcRelayResult(item, data.connection);
          nwcRelayUncertain.delete(item.id);
          nwcRelayNeedsRead.delete(item.id);
          nwcRelayNotice = relayUncertain(updated) ? "" :
            data.status === "changed" ? "nwc.relay_changed" : "nwc.relay_unchanged";
          editRelay.Source.value = relaySource(updated) === "integrated" ? "keep" : "external";
          editRelay.Url.value = relaySource(updated) === "external" ? updated.relay_url : "";
          void showNwcPairing(updated);
          // A 200 confirms the complete stored configuration, not necessarily
          // the worker's activation. No follow-up settings write is needed.
          return true;
        } else if (response.status === 503 && ["store_failed", "store_unconfirmed", "store_unknown", "runtime_pending"].includes(data.status)) {
          nwcRelayNotice = "nwc.relay_" + data.status;
          if (valid && ((data.stored_state === "target" && fullTarget) ||
              (data.stored_state === "previous" && fullPrevious))) {
            nwcRelayNeedsRead.delete(item.id);
            const updated = mergeNwcRelayResult(item, data.connection);
            if (data.status === "store_failed" && data.stored_state === "previous" && !previousUncertain) {
              nwcRelayUncertain.delete(item.id);
              if (settings) nwcSettingsAttempt = null;
              void showNwcPairing(updated);
            } else {
              if (settings && data.status === "runtime_pending" && data.stored_state === "target") {
                nwcRelayNotice = "nwc.settings_saved_relay_pending";
              }
              nwcRelayUncertain.set(item.id, nwcRelayNotice);
              if (settings && data.stored_state === "target") nwcSettingsAttempt = null;
              editRelay.Source.value = relaySource(updated) === "integrated" ? "keep" : "external";
              editRelay.Url.value = relaySource(updated) === "external" ? updated.relay_url : "";
            }
          } else {
            nwcRelayUncertain.set(item.id, "nwc.relay_store_unknown");
            nwcRelayNeedsRead.add(item.id);
          }
        } else if ([404,409,422,403].includes(response.status) ||
                   (response.status === 503 && data.detail === "relay.nwc_start_failed")) {
          // These backend validation errors occur before the mutation. Do not
          // rebase a stale settings draft silently onto another editor's changes.
          if (previousUncertain) nwcRelayUncertain.set(item.id, previousUncertain);
          else nwcRelayUncertain.delete(item.id);
          const conflict = response.status === 404 || (response.status === 409 &&
            data.detail === "NWC settings changed. Reload the connection before editing.");
          if (!conflict) {
            nwcRelayNeedsRead.delete(item.id);
            if (settings) nwcSettingsAttempt = null;
          }
          if (conflict) {
            nwcRelayNeedsRead.add(item.id);
            nwcEditConflict = true;
            nwcRelayNotice = "nwc.relay_conflict";
          } else nwcRelayNotice = ["relay.nwc_address_unavailable", "relay.nwc_start_failed"].includes(data.detail) ? data.detail : "nwc.relay_target_failed";
          if (!conflict && !previousUncertain) void showNwcPairing(item);
        } else throw new Error("unknown relay outcome");
      } catch {
        if (currentEditor()) {
          nwcRelayUncertain.set(item.id, "nwc.relay_unknown");
          nwcRelayNeedsRead.add(item.id);
          nwcRelayNotice = "nwc.relay_unknown";
        }
      } finally {
        if (nwcRelayMutation === operation) nwcRelayMutation = null;
        if (currentEditor()) {
          renderNwcConnections(nwcConnectionsCache);
          syncNwcEditRelayFields();
          startNwcReplayCountdown();
          void refreshNwcRelayStatus();
        }
      }
    }

    function matchesNwcRelayTarget(item, target) {
      return !!target && relaySource(item) === target.relay_source && item.relay_url === target.relay_url;
    }

    function settingsFingerprint(item) {
      const limits = item.limits || {}, permissions = item.permissions || {};
      return JSON.stringify([(item.name || "").trim() || "NWC Connection", limits.max_payment_sat ?? 0, limits.budget_period || "day", limits.budget_amount_sat ?? 0,
        ...["get_info", "get_balance", "pay_invoice"].map(key => !!permissions[key])]);
    }
    async function refreshStoredNwcRelay() {
      if (!isNwcUiUnlocked() || !nwcEditItem || nwcRelayMutation || nwcSettingsBusy || nwcDraftConflict) return;
      const item = nwcEditItem, version = ++nwcStateVersion;
      const operation = {id:item.id};
      nwcRelayMutation = operation;
      syncNwcEditRelayFields();
      try {
        const loaded = await loadNwcConnections();
        if (!loaded || version !== nwcStateVersion || !isNwcUiUnlocked() || nwcEditItem?.id !== item.id) return;
        const fresh = nwcConnectionsCache.find(value => value.id === item.id);
        if (!fresh) { nwcRelayNotice = "nwc.relay_conflict"; nwcEditConflict = true; return; }
        const fingerprint = settingsFingerprint(fresh);
        const attempt = nwcSettingsAttempt;
        const confirmedAttempt = attempt && fresh.settings_revision === attempt.revision + 1 && fingerprint === attempt.desired &&
          (!attempt.target || matchesNwcRelayTarget(fresh, attempt.target));
        const previousAttempt = attempt && fresh.settings_revision === attempt.revision && fingerprint === attempt.previous &&
          (!attempt.target || matchesNwcRelayTarget(fresh, attempt.previousTarget));
        nwcEditConflict = nwcDraftConflict = attempt ? !confirmedAttempt && !previousAttempt :
          fingerprint !== settingsFingerprint(item);
        nwcSettingsAttempt = null;
        if (!nwcEditConflict) {
          if (attempt) showNwcEditError(confirmedAttempt ? "nwc.settings_read_confirmed" : "nwc.settings_read_previous");
          else nwcEditError.hidden = true;
        }
        nwcEditItem = fresh;
        nwcRelayNeedsRead.delete(item.id);
        renderNwcConnections(nwcConnectionsCache);
        syncNwcUriAndQr(nwcConnectionsCache);
        nwcRelayNotice = nwcEditConflict ? "nwc.relay_draft_conflict" :
          confirmedAttempt && attempt?.target && !relayUncertain(fresh) ? "nwc.relay_changed" : "";
        // A verified previous record permits an explicit retry of the full
        // draft; do not silently replace its target with the old relay.
        if (!(previousAttempt && attempt.target)) {
          editRelay.Source.value = relaySource(fresh) === "integrated" ? "keep" : "external";
          editRelay.Url.value = relaySource(fresh) === "external" ? fresh.relay_url || "" : "";
        }
      } catch {
        if (version === nwcStateVersion && isNwcUiUnlocked()) nwcRelayNotice = "nwc.relay_unknown";
      } finally {
        if (nwcRelayMutation === operation) nwcRelayMutation = null;
        if (version === nwcStateVersion && isNwcUiUnlocked() && nwcEditItem?.id === item.id) {
          syncNwcEditRelayFields();
          startNwcReplayCountdown();
        }
      }
    }

    function openNwcQrDialog(value, trigger, copy) {
      const canvas = nwcQrBox.querySelector("canvas");
      const dialog = QrDialog.open({
        image: canvas, value, trigger, copy,
        closeLabel: t("wallet.close"), copyLabel: t("wallet.copy"),
      });
      if (dialog) {
        dialog.classList.add("nwcQrDialog");
        dialog.style.setProperty("--nwc-qr-modules", canvas.dataset.nwcQrModules);
      }
      return dialog;
    }

    async function copyOrShowEditedRelay(showQr) {
      const item = nwcEditItem;
      if (!isNwcUiUnlocked() || !pairingAvailable(item) || nwcRelayMutation) return;
      await showNwcPairing(item);
      if (!isNwcUiUnlocked() || nwcEditItem !== item || !pairingAvailable(item)) return;
      if (!showQr) return copyText(item.uri, t("toast.nwc_uri_copied"));
      if (renderedNwcQrValue !== item.uri) return;
      nwcQrDialog = openNwcQrDialog(item.uri, editRelay.Qr, value => {
        if (isNwcUiUnlocked() && nwcEditItem === item && pairingAvailable(item)) return copyText(value, t("toast.nwc_uri_copied"));
      });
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
          : "dm_signer.save_key";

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
        data.notify_key_configured,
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
        saveNostrNotifyKeyBtn.disabled = nostrSecretStoreLocked || nostrNotifyChanging;
      }
      if (removeNostrNotifyKeyBtn) {
        removeNostrNotifyKeyBtn.hidden = data.notify_key_removal !== "available";
        removeNostrNotifyKeyBtn.disabled = nostrNotifyChanging || nostrSecretStoreLocked || !data.notify_pubkey_hex;
      }
      if (nostrNotifyRemoveHint) {
        const reason = data.notify_key_removal;
        nostrNotifyRemoveHint.hidden = !["environment","legacy","locked"].includes(reason);
        if (!nostrNotifyRemoveHint.hidden) setUiText(nostrNotifyRemoveHint,"notification_key."+reason);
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
          ? "dm_signer.key_saved" : "dm_signer.no_key";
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
      if (nostrNotifyChanging) return;
      nostrNotifyChanging = true;
      if (saveNostrNotifyKeyBtn) saveNostrNotifyKeyBtn.disabled = true;
      if (removeNostrNotifyKeyBtn) removeNostrNotifyKeyBtn.disabled = true;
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
        document.dispatchEvent?.(new Event("notification-key-updated"));
        nostrServerSignerVisible = false;
        await loadNostrStatus();
        setStatus(t(replacingExistingNsec ? "toast.notification_nsec_updated" : "dm_signer.key_saved"), "ok");
      } catch (error) {
        setStatus(
          errorToMessage(error) ||
            t("error.nsec_save"),
          "error",
          true,
        );
      } finally {
        nostrNotifyChanging = false;
        if (saveNostrNotifyKeyBtn) {
          saveNostrNotifyKeyBtn.disabled = nostrSecretStoreLocked;
        }
        renderNostrNotificationAction();
        renderNostrStatus();
      }
    }

    async function removeNostrNotifyKey() {
      const current = nostrStatusCache;
      if (nostrNotifyChanging || current?.notify_key_removal !== "available" ||
          !current.notify_pubkey_hex) return;
      nostrNotifyChanging = true;
      if (removeNostrNotifyKeyBtn) removeNostrNotifyKeyBtn.disabled = true;
      if (saveNostrNotifyKeyBtn) saveNostrNotifyKeyBtn.disabled = true;
      try {
        if (!await globalThis.Bolt12NostrPublication.confirmAction(t("notification_key.confirm"),t)) return;
        const response = await fetch("/api/admin/nostr-notify-key/remove",{
          method:"POST",credentials:"same-origin",cache:"no-store",
          headers:{"Content-Type":"application/json","X-CSRF-Token":getCookie("csrf_token") || ""},
          body:JSON.stringify({confirmed:true,pubkey:current.notify_pubkey_hex})
        });
        const data = await response.json();
        if (!response.ok || !data.ok) {
          const code = data.detail?.code;
          const safe = ["environment","legacy","locked","changed","failed","confirm_required"];
          const safeCode = typeof code === "string" && code.startsWith("notification_key.") &&
            safe.includes(code.slice("notification_key.".length)) ? code : "notification_key.unknown";
          throw Object.assign(new Error("notification key removal"),{safeCode});
        }
        if (nostrNotifyNsecInput) nostrNotifyNsecInput.value = "";
        document.dispatchEvent?.(new Event("notification-key-updated"));
        nostrStatusCache = data.status;
        renderNostrStatus();
        setStatus(t(data.access_refreshed ? "notification_key.removed" : "notification_key.refresh_pending"),
          data.access_refreshed ? "ok" : "warn");
      } catch (error) {
        // Do not assume a failed HTTP response means the key was not removed.
        await loadNostrStatus();
        setStatus(t(error.safeCode || "notification_key.check_status"), "error", true);
      } finally {
        nostrNotifyChanging = false;
        renderNostrStatus();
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

    // NIP-39 is bound to the saved source profile, not to an unsaved
    // pubkey/relay draft. No network request is made by ordinary identity save.
    const nip39 = (() => {
      const byId = id => document.getElementById(id);
      const section = byId("nip39Section");
      if (!section) return null;
      const view = byId("nip39View"), editor = byId("nip39Editor");
      const load = byId("nip39Load"), publish = byId("nip39Publish");
      const result = byId("nip39Result"), platform = byId("nip39Platform");
      const identity = byId("nip39Identity"), proof = byId("nip39Proof");
      const cancel = byId("nip39Cancel"), claims = byId("nip39Claims");
      const supported = new Set(["github", "twitter", "mastodon", "telegram", "bluesky", "discord"]);
      let snapshot = null, editing = null, epoch = 0, busy = false;

      function status(key, values) {
        setUiText(result, key, values);
      }
      function clearStatus() {
        delete result.dataset.i18n;
        delete result.dataset.i18nParams;
        result.textContent = "";
      }
      function resetEditor() {
        editing = null;
        platform.value = "";
        hint();
        identity.value = "";
        proof.value = "";
        cancel.hidden = true;
        setUiText(publish, "nip39.add");
      }
      function invalidate() {
        epoch++;
        snapshot = null;
        view.hidden = true;
        claims.replaceChildren();
        byId("nip39LegacyClaims").replaceChildren();
        byId("nip39ProofText").value = "";
        byId("nip39Profile").textContent = "";
        byId("nip39Relays").textContent = "";
        byId("nip39RelayInput").value = "";
        byId("nip39SignerDiagnostic").textContent = "";
        resetEditor();
        clearStatus();
      }
      function setBusy(value) {
        busy = value;
        load.disabled = value;
        editor.disabled = value;
        byId("nip39RelaySave").disabled = value || !!snapshot?.pending;
        // Buttons inside the claim list are outside the fieldset.
        claims.querySelectorAll("button").forEach(button => { button.disabled = value; });
      }
      function hint() {
        const target = byId("nip39PlatformHint");
        target.hidden = !supported.has(platform.value);
        if (!target.hidden) setUiText(target, "nip39.format." + platform.value);
      }
      function nip05Address(tag) {
        if (typeof tag[1] === "string" && /^nip05:[a-z0-9.-]+$/i.test(tag[1]) &&
            typeof tag[2] === "string" && /^[a-z0-9._-]{1,64}$/i.test(tag[2])) {
          return tag[2] + "@" + tag[1].slice(6);
        }
        return "";
      }
      function claimLine(tag) {
        const row = document.createElement("div");
        row.className = "valueBox";
        row.style.overflowWrap = "anywhere";
        // Relay data is never HTML, a navigation target or a fetched URL.
        const name = document.createElement("div");
        const address = nip05Address(tag);
        if (address) name.textContent = address;
        else if (typeof tag[1] === "string" && supported.has(tag[1].split(":")[0]))
          name.textContent = tag[1].replace(":", " · ");
        else setUiText(name, "nip39.other_claim");
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        setUiText(summary, "nip39.address_details");
        const raw = document.createElement("div");
        raw.className = "hint mono";
        raw.textContent = JSON.stringify(tag);
        details.append(summary, raw);
        row.append(name, details);
        return row;
      }
      function actionButton(key, handler) {
        const button = document.createElement("button");
        button.className = "secondary";
        button.type = "button";
        setUiText(button, key);
        button.addEventListener("click", handler);
        return button;
      }
      function signingLabel(data) {
        const method = data.session_signer?.method;
        return t("nostr_connect." + (!method ? "local" : method === "browser" ? "browser" : method === "qr" ? "remote" : "bunker"));
      }
      function render(data) {
        snapshot = data;
        view.hidden = false;
        const writable = data.can_sign && data.state === "ready";
        editor.hidden = !writable;
        byId("nip39Profile").textContent = data.source + " · " + data.npub + (data.can_sign ? " · " + signingLabel(data) : "");
        byId("nip39Relays").replaceChildren();
        byId("nip39RelayInput").value = data.relays.join("\n");
        setUiText(byId("nip39RelaySummary"), "nip39.relay_count", {total: data.relays.length});
        byId("nip39RelayDetails").open = data.state !== "ready";
        byId("nip39SignerDiagnostic").textContent = globalThis.Bolt12NostrPublication.signerDiagnostic(data, t);
        data.relays.forEach((relay, i) => {
          const line = document.createElement("div");
          const name = document.createElement("span");
          name.textContent = relay;
          const result = document.createElement("span");
          const code = data.relay_results?.[i]?.status;
          if (["relay_ok","relay_unreachable","relay_eose","relay_invalid","relay_conflict","relay_closed","relay_http_503","relay_handshake"].includes(code)) {
            setUiText(result, "nip39." + code);
            result.className = "hint";
          }
          line.append(name, result);
          byId("nip39Relays").append(line);
        });
        const proofText = "Verifying that I control the following Nostr public key: " + data.npub;
        byId("nip39ProofText").value = proofText;
        const state = data.state !== "ready" ? data.state :
          !data.can_sign ? "no_signer" : data.copy_legacy ? "copy_legacy" :
          data.partial_first ? "partial_warning" : !data.full_read ? (data.can_remove ? "partial_read" : "remove_unconfirmed") :
          data.has_event ? "current" : "empty";
        setUiText(byId("nip39State"), "nip39." + state);
        claims.replaceChildren();
        for (const item of data.claims) {
          const row = claimLine(item.tag);
          if (writable && (data.can_edit || data.can_remove) && item.editable) {
            const buttons = document.createElement("div");
            buttons.className = "row";
            if (data.can_edit && !item.nip05) buttons.append(actionButton("nip39.edit", () => {
              if (busy || snapshot !== data) return;
              editing = item;
              const separator = item.tag[1].indexOf(":");
              platform.value = item.tag[1].slice(0, separator);
              identity.value = item.tag[1].slice(separator + 1);
              proof.value = item.tag[2];
              hint();
              cancel.hidden = false;
              setUiText(publish, "nip39.update");
              identity.focus();
            }));
            if (data.can_remove) buttons.append(actionButton("nip39.remove", () => mutate("remove", item)));
            row.append(buttons);
          }
          claims.append(row);
        }
        const legacy = byId("nip39LegacyClaims");
        legacy.replaceChildren();
        for (const tag of data.legacy) legacy.append(claimLine(tag));
        byId("nip39Legacy").hidden = !data.legacy.length;
        hint();
      }
      async function request(action, body, connection) {
        const response = await fetch("/api/admin/nip39/" + action, {
          method: "POST", cache: "no-store", credentials: "same-origin",
          headers: {"Content-Type": "application/json", "X-CSRF-Token": getCookie("csrf_token") || "",
            ...(connection ? {"X-Nostr-Connection":connection} : {})},
          body: JSON.stringify(body),
        });
        const data = await response.json();
        if (!response.ok) {
          const code = data.detail?.code;
          const allowed = ["invalid", "no_identity", "private_mode", "relay_scope", "profile_conflict", "busy",
                           "stale", "no_signer", "incomplete", "conflict", "timestamp", "no_relays", "pending", "partial_consent", "evidence_failed", "remove_unconfirmed"];
          throw new Error(allowed.includes(code?.split(".")[1]) && code.startsWith("nip39.") ? code : "nip39.failed");
        }
        return data;
      }
      async function reload(keepResult = false) {
        if (busy) return;
        const alias = identityAliasInput.value.trim().toLowerCase();
        if (!keepResult) invalidate();
        const generation = epoch;
        if (!alias) { status("nip39.no_identity"); return; }
        setBusy(true);
        if (!keepResult) status("nip39.loading");
        try {
          const data = await request("read", {alias});
          if (generation !== epoch) return;
          render(data);
          if (!keepResult) clearStatus();
        } catch (error) {
          if (generation === epoch) status(String(error.message).startsWith("nip39.") ? error.message : "nip39.failed");
        } finally { setBusy(false); }
      }
      async function mutate(action, item = editing) {
        if (busy || !snapshot || !snapshot.can_sign || snapshot.state !== "ready" ||
            (action === "edit" && !snapshot.can_edit) || (action === "remove" && !snapshot.can_remove)) return;
        const current = snapshot;
        const body = {alias: current.alias, revision: current.revision, action, confirmed: true};
        if (item) body.index = item.index;
        if (action !== "remove") {
          body.platform = platform.value;
          body.identity = identity.value.trim();
          body.proof = proof.value.trim();
          if (!supported.has(body.platform) || !body.identity || !body.proof) { status("nip39.invalid"); return; }
        }
        const change = action === "remove" ? (nip05Address(item.tag) || JSON.stringify(item.tag.slice(1))) :
          JSON.stringify([body.platform + ":" + body.identity, body.proof]);
        const before = action === "edit" ? JSON.stringify(item.tag.slice(1)) + "\n→ " : "";
        const confirmation = signingLabel(current) + "\n" + t("nip39.confirm", {npub: current.npub, profile: current.source,
          change: before + change, action: t("nip39.action." + action), relays: current.relays.join(", ")})
          + (current.copy_legacy ? "\n\n" + t("nip39.copy_legacy") : "");
        const generation = epoch;
        setBusy(true);
        try {
          if (!await globalThis.Bolt12NostrPublication.confirmAction(confirmation, t)) return;
          if (current.partial_first) {
            if (!await globalThis.Bolt12NostrPublication.confirmAction(t("nip39.partial_warning"), t)) return;
            body.partial_confirmed = true;
          }
          if (generation !== epoch || snapshot !== current) return;
        } finally { setBusy(false); }
        setBusy(true);
        status("nip39.publishing");
        let published = false;
        try {
          let data;
          if (current.session_signer) {
            const {id, method} = current.session_signer;
            const plan = await request("prepare",body,id);
            if (generation !== epoch || snapshot !== current) return;
            const final = {method:"session",connection:id,token:plan.token};
            if (method === "browser") {
              if (await window.nostr?.getPublicKey() !== plan.event.pubkey) throw new Error("nip39.signer_mismatch");
              final.signed = await window.nostr.signEvent(plan.event);
            }
            if (generation !== epoch || snapshot !== current) return;
            data = await request("address/complete", final);
          } else data = await request("publish", body);
          if (generation !== epoch) return;
          invalidate();
          published = data.status === "published" && data.total === current.relays.length && data.accepted > 0 && data.accepted <= data.total;
          status(published ? (data.accepted === data.total ? (action === "remove" ? "nip39.address_removed" : "nip39.published") : (action === "remove" ? "nip39.removed_partial" : "nip39.published_partial")) : "nip39.unconfirmed",
            {accepted: data.accepted, total: data.total});
        } catch (error) {
          if (generation !== epoch) return;
          const message = String(error.message).startsWith("nip39.") ? error.message : "nip39.failed";
          // A lost response may have reached the relays. Require a new read.
          invalidate();
          status(message);
        } finally { setBusy(false); }
        if (published) await reload(true);
      }
      byId("nip39RelaySave").addEventListener("click", async () => {
        if (busy || !snapshot || snapshot.pending) return;
        const current = snapshot, generation = epoch;
        const relays = byId("nip39RelayInput").value.split(/\s+/).filter(Boolean);
        setBusy(true);
        try {
          if (!await globalThis.Bolt12NostrPublication.confirmAction(t("nip39.relay_scope_confirm"), t)) return;
          if (generation !== epoch || snapshot !== current) return;
        } finally { setBusy(false); }
        setBusy(true);
        let saved = false;
        try {
          await request("relays", {alias:current.alias, previous:current.relays, relays, confirmed:true});
          saved = true;
        } catch (error) {
          if (generation === epoch) { invalidate(); status(error.message); }
        } finally { setBusy(false); }
        if (saved && generation === epoch) await reload();
      });
      load.addEventListener("click", () => reload());
      byId("nip39Copy").addEventListener("click", () => {
        if (snapshot) copyText(byId("nip39ProofText").value, t("nip39.copied"));
      });
      platform.addEventListener("change", hint);
      publish.addEventListener("click", () => mutate(editing ? "edit" : "add"));
      cancel.addEventListener("click", resetEditor);
      for (const input of [identityAliasInput, identityPubkeyInput, identityRelaysInput]) {
        input?.addEventListener("input", invalidate);
      }
      return {invalidate};
    })();

    async function loadIdentityConfig(alias = "") {
      nip39?.invalidate();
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
      nip39?.invalidate();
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
      if (!isNwcUiUnlocked() || nwcRelayMutation || nwcSettingsBusy || nwcEditPublicCheck) return;
      const target = ev.target.closest("[data-nwc-action]");
      if (!target) return;

      const action = target.dataset.nwcAction;

      if (action === "copy-uri" || action === "show-qr") {
        const item = nwcConnectionsCache.find(value => value.id === target.dataset.nwcId);
        if (!pairingAvailable(item)) return;
        await showNwcPairing(item);
        if (!isNwcUiUnlocked() || !pairingAvailable(item) || !nwcConnectionsCache.includes(item) || nwcUriOutput?.value !== item.uri) return;
        if (action === "copy-uri") await copyText(item.uri, t("toast.nwc_uri_copied"));
        else setStatus(t("toast.qr_updated"));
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

    editRelay.Source?.addEventListener("change", () => { nwcEditPublicCheckFailed = ""; syncNwcEditRelayFields(); });
    editRelay.Verify?.addEventListener("click", verifyNwcEditPublic);
    editRelay.Url?.addEventListener("input", syncNwcEditRelayFields);
    editRelay.Recover?.addEventListener("click", () => changeNwcRelay(true));
    editRelay.Refresh?.addEventListener("click", refreshStoredNwcRelay);
    editRelay.Copy?.addEventListener("click", () => copyOrShowEditedRelay(false));
    editRelay.Qr?.addEventListener("click", () => copyOrShowEditedRelay(true));
    nwcEditForm?.addEventListener("submit", saveNwcEdit);
    nwcEditCancel?.addEventListener("click", () => {
      const id = nwcEditItem?.id;
      closeNwcEditor();
      if (id) focusNwcEditAction(id);
    });

    document
      .getElementById("createNwcConnectionBtn")
      ?.addEventListener("click", () => { if (!nwcRelayMutation && !nwcSettingsBusy && !nwcEditPublicCheck) return createNwcConnection(); });
    document
      .getElementById("copyNwcUriBtn")
      ?.addEventListener("click", () => {
        if (!isNwcUiUnlocked() || !nwcConnectionsCache.some(item => pairingAvailable(item) && item.uri === nwcUriOutput?.value)) return;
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

    removeNostrNotifyKeyBtn?.addEventListener("click", removeNostrNotifyKey);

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
      if (!isNwcUiUnlocked() || !nwcConnectionsCache.some(item => pairingAvailable(item) && item.uri === renderedNwcQrValue)) return;
      nwcQrDialog = openNwcQrDialog(renderedNwcQrValue, nwcQrBox, value => {
        if (isNwcUiUnlocked() && nwcConnectionsCache.some(item => pairingAvailable(item) && item.uri === value)) return copyText(value, t('toast.nwc_uri_copied'));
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
      if (!nwcSection.open) { closeNwcUnlockModal(); clearNwcReplayTimer(); }
      else if (nwcEditItem) startNwcReplayCountdown();
    });
    onOpen(zapCard, loadNostrStatus);
    if (!companionNotice) onOpen(companionPushSection, loadCompanionCard);
    window.addEventListener('i18n:language-changed', () => {
      renderCompanionDevices(companionDevicesCache);
      if (isNwcUiUnlocked()) { renderNwcConnections(nwcConnectionsCache); syncNwcEditRelayFields(); updateNwcReplayCountdown(); }
    });
    return {loadWalletNotifications, loadIdentityConfig};
  }

  window.Bolt12SharedTools = {connect};
})();
