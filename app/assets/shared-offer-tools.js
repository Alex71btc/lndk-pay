// BOLT12 offer tools and Cloudflare publication on both management pages.
(() => {
  function normalizeScannedText(raw) {
    let value = String(raw || "").trim();

    // Keep every BIP21 parameter until the wallet parser has validated it.
    if (/^bitcoin:(?!\?)/i.test(value) || /^(?:[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}|(?:bc1|tb1|bcrt1)[02-9ac-hj-np-z]{8,87})$/i.test(value)) return value;

    value = value.replace(/^lightning:/i, "");
    value = value.replace(/^bitcoin:\??/i, "");

    const paymentParamMatch = value.match(
      /(?:^|\?|&)(?:lightning|lno)=([^&]+)/i,
    );
    if (paymentParamMatch && paymentParamMatch[1]) {
      try {
        value = decodeURIComponent(paymentParamMatch[1]).trim();
      } catch {
        value = paymentParamMatch[1].trim();
      }
    }

    if (value.includes("?")) {
      value = value.split("?")[0];
    }
    if (value.includes("&")) {
      value = value.split("&")[0];
    }

    return value.trim();
  }

  function connect({
    setStatus, readJsonOrThrow, errorToMessage, showErrorDetail, getCookie,
    copyText, getCurrentOffer, onUsePay, onQr, normalizeOffer, onPrimaryOfferCreated,
  }) {
    const t = (key, values) => window.Bolt12I18n.t(key, values, 'pay');
    function setUiText(element, key, values) {
      element.dataset.i18n = key;
      if (values) element.dataset.i18nParams = JSON.stringify(values);
      else delete element.dataset.i18nParams;
      element.textContent = t(key, values);
    }

    async function requestOfferAction(action, payload) {
      const response = await fetch(`/api/${action}-offer`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': getCookie('csrf_token')},
        body: JSON.stringify(payload),
      });
      return readJsonOrThrow(response);
    }

    const createButtons = ['createOfferBtn', 'historyCreateOfferBtn']
      .map(id => document.getElementById(id)).filter(Boolean);
    let creatingOffer = false;

    function bindCreate({formId, buttonId, amountId, descriptionId, onCreated}) {
      const button = document.getElementById(buttonId);
      if (!button) return;
      const form = formId && document.getElementById(formId);
      const amountInput = document.getElementById(amountId);
      const descriptionInput = document.getElementById(descriptionId);
      (form || button).addEventListener(form ? 'submit' : 'click', async event => {
        event.preventDefault();
        if (creatingOffer || button.matches(':disabled')) return;
        const backendId = window.LightningBackend?.id;
        if (!backendId) return setStatus(t('backend.unavailable'), 'error');
        if (!amountInput.reportValidity()) return;
        const amount = amountInput.value ? Number(amountInput.value) : null;
        if (amount !== null && !Number.isSafeInteger(amount)) return setStatus(t('toast.invalid_amount'), 'error');
        const description = descriptionInput.value.trim() || 'BOLT12 Pay';

        creatingOffer = true;
        for (const control of createButtons) control.disabled = true;
        setUiText(button, 'btn.create_busy');
        setStatus(t('toast.create_start'), 'warn');
        try {
          const data = await requestOfferAction('create', {
            backend_id: backendId, amount, description, save_history: true,
          });
          onCreated?.(data.offer);
          await renderHistory();
          setStatus(t('toast.create_success'));
        } catch (error) {
          showErrorDetail(errorToMessage(error), error.liquidity);
        } finally {
          creatingOffer = false;
          for (const control of createButtons) control.disabled = false;
          setUiText(button, 'btn.create');
        }
      });
    }

    function bindDecode({formId, buttonId, inputId, outputId}) {
      const button = document.getElementById(buttonId);
      if (!button) return;
      const form = formId && document.getElementById(formId);
      const input = document.getElementById(inputId);
      const output = document.getElementById(outputId);
      async function decode() {
        if (button.matches(':disabled')) return;
        const backendId = window.LightningBackend?.id;
        if (!backendId) return setStatus(t('backend.unavailable'), 'error');
        const offer = normalizeScannedText(input.value);
        if (!offer) return setStatus(t('toast.enter_decode_target'), 'error');

        button.disabled = true;
        output.value = '';
        setUiText(button, 'toast.decoding');
        setStatus(t('toast.decoding'), 'warn');
        try {
          const data = await requestOfferAction('decode', {offer, backend_id: backendId});
          output.value = data.raw_output || '';
          setStatus(t('toast.decode_success'));
        } catch (error) {
          showErrorDetail(errorToMessage(error), error.liquidity);
        } finally {
          button.disabled = false;
          setUiText(button, 'btn.decode');
        }
      }
      (form || button).addEventListener(form ? 'submit' : 'click', event => {
        event.preventDefault();
        return decode();
      });
      output.addEventListener('click', () => {
        const value = output.value.trim();
        if (!value) return setStatus(t('toast.no_decode_output'), 'error');
        return copyText(value, t('toast.decode_copied'));
      });
      return decode;
    }

    bindCreate({buttonId: 'createOfferBtn', amountId: 'amountInput', descriptionId: 'messageInput',
      onCreated: onPrimaryOfferCreated});
    bindCreate({formId: 'historyCreateOfferForm', buttonId: 'historyCreateOfferBtn',
      amountId: 'historyOfferAmount', descriptionId: 'historyOfferDescription'});
    const decodePrimary = bindDecode({buttonId: 'decodeBtn', inputId: 'decodeInput', outputId: 'decodeOutput'});
    bindDecode({formId: 'historyDecodeOfferForm', buttonId: 'historyDecodeBtn',
      inputId: 'historyDecodeInput', outputId: 'historyDecodeOutput'});

    function formatHistoryDate(value) {
      const date = new Date(value);
      return Number.isNaN(date.getTime()) ? String(value || '') : date.toLocaleString(window.getLang());
    }

    const historyList = document.getElementById("historyList");
    const verifyHistoryDnsBtn = document.getElementById(
      "verifyHistoryDnsBtn",
    );
    const verifyHistoryDnsLabel = verifyHistoryDnsBtn?.querySelector(
      "[data-i18n]",
    );
    const historyDnsVerificationResult = document.getElementById(
      "historyDnsVerificationResult",
    );

    const cfRecordNameInput = document.getElementById("cfRecordNameInput");
    const cfOfferInput = document.getElementById("cfOfferInput");
    const cfHumanAddressOutput = document.getElementById(
      "cfHumanAddressOutput",
    );
    const cfResultOutput = document.getElementById("cfResultOutput");

    async function deleteHistoryRequest(url) {
      const send = (query = "") => fetch(url + query, {
        method: "DELETE",
        headers: { "X-CSRF-Token": getCookie("csrf_token") },
      });
      const detail = async response => response.status === 409
        ? (await response.clone().json().catch(() => null))?.detail : null;
      let response = await send();
      let problem = await detail(response);
      if (problem?.code === "history_dns_legacy_confirmation") {
        if (!confirm(t("history.confirm_legacy_dns", {zone: problem.zone_name}))) return false;
        response = await send("?confirm_legacy_dns=" + encodeURIComponent(problem.zone_id));
        problem = await detail(response);
      }
      if (problem?.code === "history_dns_ownership") {
        if (!confirm(t("history.confirm_local_only"))) return false;
        response = await send("?delete_dns=false");
      }
      await readJsonOrThrow(response);
      return true;
    }

    async function loadHistory() {
      try {
        const response = await fetch("/api/history");
        const data = await readJsonOrThrow(response);
        return data.items || [];
      } catch {
        return [];
      }
    }

    function bip353VerificationPresentation(status) {
      const presentations = {
        present: { icon: "✅", key: "bip353.verify.status.present" },
        missing: { icon: "❌", key: "bip353.verify.status.missing" },
        mismatch: { icon: "⚠️", key: "bip353.verify.status.mismatch" },
        invalid: { icon: "⚠️", key: "bip353.verify.status.invalid" },
        error: { icon: "⚠️", key: "bip353.verify.status.error" },
      };
      return presentations[status] || presentations.error;
    }

    function formatBip353VerificationSummary(summary) {
      return t("bip353.verify.summary", {
        checked: summary?.checked || 0,
        present: summary?.present || 0,
        missing: summary?.missing || 0,
        problems: (summary?.mismatch || 0) + (summary?.invalid || 0) + (summary?.error || 0),
      });
    }

    let lastVerification = null;

    function renderHistoryDnsVerification(data) {
      lastVerification = data;
      historyDnsVerificationResult.hidden = false;
      historyDnsVerificationResult.innerHTML = "";

      if (data.status === "disabled") {
        historyDnsVerificationResult.textContent = t(
          "bip353.verify.cloudflare_only",
        );
        return;
      }

      if (!data.items?.length) {
        historyDnsVerificationResult.textContent = t(
          "history.verify.none_published",
        );
        return;
      }

      const summary = document.createElement("div");
      summary.style.fontWeight = "700";
      summary.style.marginBottom = "6px";
      summary.textContent = formatBip353VerificationSummary(data.summary);
      historyDnsVerificationResult.appendChild(summary);

      for (const item of data.items) {
        const presentation = bip353VerificationPresentation(item.status);
        if (data.source === "public") presentation.key = "bip353.public." + item.status;
        const row = document.createElement("div");
        row.className = "dnsVerificationItem";

        const statusLine = document.createElement("div");
        statusLine.textContent = `${presentation.icon} ${item.address || item.name} — ${t(presentation.key, {detail: item.detail || "—"})}`;
        row.appendChild(statusLine);

        const dnsName = document.createElement("div");
        dnsName.className = "mono";
        dnsName.textContent = item.dns_name || "";
        row.appendChild(dnsName);
        historyDnsVerificationResult.appendChild(row);
      }
    }

    async function verifyHistoryDnsRecords() {
      verifyHistoryDnsBtn.disabled = true;
      if (verifyHistoryDnsLabel) {
        setUiText(verifyHistoryDnsLabel, "bip353.verify.checking");
      }

      try {
        const response = await fetch(
          "/api/bip353/verify-published?scope=history&source=public",
          {
            cache: "no-store",
            credentials: "same-origin",
          },
        );
        const data = await readJsonOrThrow(response);
        renderHistoryDnsVerification(data);

        if (data.status === "completed") {
          const hasProblems =
            (data.summary?.missing || 0) +
              (data.summary?.mismatch || 0) +
              (data.summary?.invalid || 0) +
              (data.summary?.error || 0) >
            0;
          setStatus(
            formatBip353VerificationSummary(data.summary),
            hasProblems ? "warn" : "ok",
          );
        }
      } catch (error) {
        setStatus(
          `${t("bip353.verify.failed")}: ${errorToMessage(error)}`,
          "error",
          true,
        );
      } finally {
        verifyHistoryDnsBtn.disabled = false;
        if (verifyHistoryDnsLabel) {
          setUiText(verifyHistoryDnsLabel, "bip353.public.check");
        }
      }
    }

    let offerHistoryItems = [];
    let historyRevision = 0;
    let publicOffer = "";
    const publicOfferQrBtn = document.getElementById("publicOfferQrBtn");

    function setPublicOffer(offer) {
      publicOffer = offer;
      if (publicOfferQrBtn) {
        publicOfferQrBtn.hidden = !publicOffer || offerHistoryItems.some(item => item.offer === publicOffer);
      }
    }

    publicOfferQrBtn?.addEventListener("click", () => {
      if (publicOffer) onQr(publicOffer);
    });

    async function renderHistory() {
      const revision = ++historyRevision;
      const items = await loadHistory();
      if (revision !== historyRevision) return;
      offerHistoryItems = items;
      setPublicOffer(publicOffer);
      renderOfferHistoryItems(offerHistoryItems);
    }

    function renderOfferHistoryItems(items) {
      historyList.innerHTML = "";

      if (!items.length) {
        const empty = document.createElement("div");
        empty.className = "emptyState";
        empty.textContent = t("history.empty");
        historyList.appendChild(empty);
        return;
      }

      for (const item of items) {
        const wrap = document.createElement("div");
        wrap.className = "historyItem";

        const meta = document.createElement("div");
        meta.className = "historyMeta";
        const createdAt = item.createdAt || item.created_at;
        const storedAmount = item.amountText || item.amount_text || "";
        const minimum = /^(\d+) sats min$/.exec(storedAmount);
        const amountText = storedAmount === "Amountless offer"
          ? t("history.amountless")
          : minimum ? t("history.minimum", {amount: minimum[1]}) : storedAmount;

        meta.textContent = [createdAt ? formatHistoryDate(createdAt) : item.timeText, amountText, item.label].filter(Boolean).join(" · ");
        const backend = item.backend_id === 'unassigned' ? null : item.backend_id?.startsWith('phoenixd-') ? 'Phoenixd' : 'LND';
        meta.textContent += (meta.textContent ? ' · ' : '') + (backend ? t('history.original_backend', {backend}) : t('history.unknown_backend'));
        const backendIcon = document.createElement("img");
        backendIcon.className = "historyBackendIcon";
        backendIcon.src = `/assets/backend-icons/${backend === 'Phoenixd' ? 'phoenixd' : 'lnd'}.svg?v=5`;
        backendIcon.alt = "";
        backendIcon.width = backend === 'Phoenixd' ? 18 : 28;
        backendIcon.height = 16;
        backendIcon.onerror = () => { backendIcon.hidden = true; };
        if (backend) meta.prepend(backendIcon);
        const offer = document.createElement("div");
        offer.className = "mono copyable";
        offer.title = t("hint.tap_copy");
        offer.textContent = item.offer || "";

        offer.addEventListener("click", async () => {
          await copyText(item.offer, t("toast.offer_copied"));
        });

        const bip353Box = document.createElement("div");
        if (item.address_managed) {
          const note = document.createElement("div");
          note.className = "historyMeta";
          note.textContent = t("history.address_managed");
          bip353Box.appendChild(note);
          for (const address of item.managed_addresses || []) {
            const row = document.createElement("div");
            row.className = "mono copyable";
            row.textContent = address;
            row.addEventListener("click", () => copyText(address, t("toast.address_copied")));
            bip353Box.appendChild(row);
          }
        }

        const independentPublications = (item.bip353_aliases || []).filter(alias =>
          !item.address_managed || !item.managed_addresses?.includes(alias.address));
        if (independentPublications.length) {
          const title = document.createElement("div");
          title.className = "historyMeta";
          title.style.marginTop = "8px";
          title.textContent = t("history.bip353_address");
          bip353Box.appendChild(title);

          for (const alias of independentPublications) {
            const row = document.createElement("div");
            row.style.marginTop = "4px";

            const addr = document.createElement("span");
            addr.className = "mono copyable";
            addr.textContent = alias.address;

            addr.addEventListener("click", async () => {
              await copyText(
                alias.address,
                t("toast.address_copied"),
              );
            });

            row.appendChild(addr);
            bip353Box.appendChild(row);

            const delBtn = document.createElement("button");
            delBtn.className = "danger";
            delBtn.type = "button";
            delBtn.textContent = t("history.delete");
            delBtn.addEventListener("click", async () => {
              if (!confirm(t("history.delete_address", {address: alias.address}))) {
                return;
              }

              try {
                if (!await deleteHistoryRequest(
                  `/api/history-bip353/${encodeURIComponent(alias.history_id)}/${encodeURIComponent(alias.alias)}`,
                )) return;

                await renderHistory();

                setStatus(t("history.address_removed", {address: alias.address}));
              } catch (error) {
                showErrorDetail(errorToMessage(error), error.liquidity);
              }
            });
            row.style.display = "flex";
            row.style.alignItems = "center";
            row.style.gap = "10px";
            row.appendChild(delBtn);
          }
        }

        const actions = document.createElement("div");
        actions.className = "historyActions";
        const usePayBtn = document.createElement("button");
        usePayBtn.className = "secondary";
        usePayBtn.type = "button";
        usePayBtn.textContent = t("history.in_pay");
        usePayBtn.hidden = !onUsePay;
        usePayBtn.addEventListener("click", () => {
          onUsePay(item.offer || "");
          setStatus(t("toast.history_to_pay"));
        });

        const useQrBtn = document.createElement("button");
        useQrBtn.className = "secondary";
        useQrBtn.type = "button";
        useQrBtn.textContent = t("history.as_qr");
        useQrBtn.addEventListener("click", () => {
          onQr(item.offer || "", item.backend_id);
          setStatus(t("toast.history_to_qr"));
        });

        const copyBtn = document.createElement("button");
        copyBtn.className = "secondary";
        copyBtn.type = "button";
        copyBtn.textContent = t("history.copy");
        copyBtn.addEventListener("click", async () => {
          await copyText(item.offer, t("toast.offer_copied"));
        });

        const publishBtn = document.createElement("button");
        publishBtn.className = "secondary";
        publishBtn.type = "button";
        publishBtn.textContent = "BIP353";

        publishBtn.addEventListener("click", async () => {
          const alias = prompt(
            t("history.publish_prompt"),
          );

          if (!alias) return;

          try {
            const response = await fetch(
              `/api/history/${item.id}/publish-bip353`,
              {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  "X-CSRF-Token": getCookie("csrf_token"),
                },
                body: JSON.stringify({
                  alias: alias.trim(),
                }),
              },
            );

            const data = await readJsonOrThrow(response);

            await renderHistory();

            setStatus(
              `${t("toast.address_created")} ${data.address}`,
            );
          } catch (error) {
            showErrorDetail(errorToMessage(error), error.liquidity);
          }
        });
        const delBtn = document.createElement("button");
        delBtn.className = "danger";
        delBtn.type = "button";
        delBtn.textContent = t("history.delete");
        delBtn.addEventListener("click", async () => {
          try {
            if (!await deleteHistoryRequest(`/api/history/${encodeURIComponent(item.id)}`)) return;
            await renderHistory();
            setStatus(t("toast.history_deleted"));
          } catch (error) {
            showErrorDetail(errorToMessage(error), error.liquidity);
          }
        });
        // The Lightning Address Manager is the only owner of these offers.
        // Duplicate legacy history rows have no unambiguous single delete target.
        const managed = item.address_managed || !item.id || (item.history_ids?.length > 1);
        publishBtn.hidden = delBtn.hidden = Boolean(managed);
        actions.append(usePayBtn, useQrBtn, copyBtn, publishBtn, delBtn);
        wrap.append(meta, offer, bip353Box, actions);
        historyList.appendChild(wrap);
      }
    }

    document
      .getElementById("clearHistoryBtn")
      ?.addEventListener("click", async () => {
        try {
          if (!confirm(t("history.clear_unlinked_confirm"))) return;
          const response = await fetch("/api/history?unpublished_only=true&delete_dns=false", {
            method: "DELETE", headers: {"X-CSRF-Token": getCookie("csrf_token")},
          });
          await readJsonOrThrow(response);
          await renderHistory();
          setStatus(t("history.clear_unlinked_done"));
        } catch (error) {
          showErrorDetail(errorToMessage(error), error.liquidity);
        }
      });

    verifyHistoryDnsBtn?.addEventListener(
      "click",
      verifyHistoryDnsRecords,
    );

    document
      .getElementById("cfUseCurrentOfferBtn")
      ?.addEventListener("click", () => {
        const currentOffer = getCurrentOffer();
        if (!currentOffer || !currentOffer.startsWith("lno")) {
          setStatus(t("toast.no_current_offer_cf"), "error");
          return;
        }

        cfOfferInput.value = currentOffer;
        setStatus(t("toast.cf_offer_used"));
      });

    document
      .getElementById("cfCreateAliasBtn")
      ?.addEventListener("click", async () => {
        const recordName = cfRecordNameInput.value.trim().toLowerCase();
        const offer = normalizeOffer(cfOfferInput.value);

        if (!recordName) {
          setStatus(t("toast.record_name_required"), "error");
          return;
        }

        if (!offer || !offer.startsWith("lno")) {
          setStatus(t("toast.invalid_lno"), "error");
          return;
        }

        const btn = document.getElementById("cfCreateAliasBtn");
        btn.disabled = true;
        setUiText(btn, "btn.identity_save_busy");
        setStatus(
          `${t("toast.saving_cf_alias")} ${recordName}`,
          "warn",
        );

        try {
          const response = await fetch("/api/cloudflare/create-bip353", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": getCookie("csrf_token"),
            },
            body: JSON.stringify({
              record_name: recordName,
              offer: offer,
            }),
          });

          const data = await readJsonOrThrow(response);

          const humanAddress =
            data?.human_readable_address ||
            data?.address ||
            data?.bip353_address ||
            "";

          cfHumanAddressOutput.value = humanAddress;
          cfResultOutput.value = JSON.stringify(data, null, 2);
          setStatus(
            humanAddress
              ? `${t("toast.cf_saved")}: ${humanAddress}`
              : t("toast.cf_saved"),
          );
        } catch (error) {
          const message = errorToMessage(error);
          cfResultOutput.value = String(message);
          showErrorDetail(message, error.liquidity);
        } finally {
          btn.disabled = false;
          setUiText(btn, "btn.save_cloudflare_alias");
        }
      });
    cfHumanAddressOutput?.addEventListener("click", async () => {
      await copyText(
        cfHumanAddressOutput.value,
        t("toast.address_copied"),
      );
    });

    cfResultOutput?.addEventListener("click", async () => {
      await copyText(
        cfResultOutput.value,
        t("toast.cf_result_copied"),
      );
    });

    document
      .getElementById("cfCopyHumanAddressBtn")
      ?.addEventListener("click", async () => {
        await copyText(
          cfHumanAddressOutput.value,
          t("toast.address_copied"),
        );
      });

    const historyCard = document.getElementById('walletTools');
    for (const button of historyCard?.querySelectorAll('button[aria-controls][aria-expanded]') || []) {
      const panel = document.getElementById(button.getAttribute('aria-controls'));
      button.addEventListener('click', () => {
        panel.hidden = !panel.hidden;
        button.setAttribute('aria-expanded', String(!panel.hidden));
      });
    }
    historyCard?.addEventListener('toggle', () => { if (historyCard.open) void renderHistory(); });
    window.addEventListener('i18n:language-changed', () => {
      if (historyCard?.open) renderOfferHistoryItems(offerHistoryItems);
      if (lastVerification) renderHistoryDnsVerification(lastVerification);
    });
    return {renderHistory, setPublicOffer, decodePrimary};
  }
  window.Bolt12OfferTools = {connect, normalizeScannedText};
})();
