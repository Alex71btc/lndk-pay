/* Shared Setup/Pay backend selector for new interactive actions. */
(() => {
  const navigationFallback = {switch: 'Switch', configure: 'Configure', setup: 'Setup',
    switch_lnd: 'Switch to LND', switch_phoenix: 'Switch to Phoenixd'};
  const t = (key) => {
    const value = window.__t ? window.__t(`backend.${key}`) : '';
    return value && value !== `backend.${key}` ? value : navigationFallback[key] || key;
  };
  const cookie = () => document.cookie.split('; ').find(x => x.startsWith('csrf_token='))?.split('=')[1] || '';
  const api = async (path, payload) => {
    const setupMutation = payload !== undefined && path.startsWith("/api/setup/lightning-backend")
      && !path.endsWith("/test");
    if (setupMutation && window.Bolt12SetupBackendGuard?.allow() === false) {
      throw new Error(window.__t("setup.draft.action_blocked"));
    }
    const response = await fetch(path, payload === undefined ? {cache: 'no-store'} : {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': cookie()},
      body: JSON.stringify(payload),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = result.detail;
      const key = detail?.message_key || detail?.code;
      const localized = typeof key === 'string' ? t(key) : '';
      const error = new Error(typeof detail === 'string' ? detail
        : localized && localized !== key ? localized : detail?.message || detail?.code || t('error'));
      error.code = detail?.code;
      error.translationKey = localized && localized !== key ? key : null;
      throw error;
    }
    if (setupMutation) window.Bolt12SetupBackendGuard?.changed();
    return result;
  };
  window.LightningBackend = {
    id: null,
    get lndEnabled() { return lndEnabled(); },
    get lndRevision() { return current?.lnd?.revision ?? null; },
    observe: id => observe(id),
    report: (observation, reachable) => report(observation, reachable),
    isCurrentObservation: observation => Boolean(observation && observation.binding === connectionKey(observation.backend_id)),
    connectionKey: id => connectionKey(id),
    reachable: id => {
      if (!connectionKey(id)) return null;
      return current[id === 'lnd-default' ? 'lnd_reachable' : 'phoenixd_reachable'] ?? null;
    },
    refreshState: () => checkState(),
    checkLndPayment: payment_hash => api('/api/lightning/lnd/reconcile', {payment_hash}),
    get activityWallets() {
      const ids = [];
      if (lndEnabled()) ids.push('lnd-default');
      if(current?.phoenixd?.id && !current.phoenixd.paused) {
        ids.push(current.phoenixd.id);
      }
      return ids;
    }
  };
  document.addEventListener('submit', event => {
    if (event.target?.id === 'payForm' && !window.LightningBackend.id) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);

  let current = null;
  let switching = false;
  let refreshSequence = 0;
  let selectionDirty = false;
  let openedInitialSetup = false;
  let urlDirty = false;
  const lndEnabled = () => Boolean(current?.lnd_configured && current.lnd?.enabled !== false && !current.lnd?.removed);
  const lndAvailable = () => Boolean(current?.lnd_configured || current?.lnd_access_managed);
  const phoenixEnabled = () => Boolean(current?.phoenixd?.id && !current.phoenixd.paused);
  function initialBackendReady(mode, state) {
    if (!state?.active) return false;
    const lnd = Boolean(state.lnd_configured && state.lnd?.enabled !== false && !state.lnd?.removed && state.lnd_reachable !== false);
    const phoenix = Boolean(state.phoenixd?.id && !state.phoenixd.paused && state.phoenixd_reachable !== false);
    return mode === 'lnd' ? lnd : mode === 'phoenixd' ? phoenix : mode === 'dual' && lnd && phoenix;
  }
  const choosingMode = () => Boolean(current?.lifecycle_version && !current.active &&
    !current.phoenixd && current.lnd?.removed && !current.lnd?.revision);
  const canSwitch = () => lndEnabled() && phoenixEnabled() && Boolean(current.active);
  const connectedCount = () => Number(lndEnabled() && current.lnd_reachable !== false)
    + Number(phoenixEnabled() && current.phoenixd_reachable !== false);
  let observationSequence = 0;
  const observations = new Map();
  function connectionKey(id, settings = current) {
    if (!settings || !id) return null;
    const wallet = id === 'lnd-default' ? settings.lnd : settings.phoenixd;
    if (id === 'lnd-default' ? !settings.lnd_configured || wallet?.enabled === false || wallet?.removed
        : !wallet || wallet.id !== id || wallet.paused) return null;
    return JSON.stringify([id, wallet?.revision ?? null, wallet?.node_id ?? null, wallet?.url ?? null]);
  }
  function observe(id) {
    const binding = connectionKey(id);
    return binding ? {backend_id:id, binding, sequence:++observationSequence} : null;
  }
  function emitReachability(id) {
    const sample = observations.get(id);
    window.dispatchEvent(new CustomEvent('lightning:reachability-changed', {detail:{
      backend_id:id, reachable:sample.reachable, sequence:sample.sequence, connection_key:sample.binding,
    }}));
  }
  function report(observation, reachable) {
    if (!observation || typeof reachable !== 'boolean' || observation.binding !== connectionKey(observation.backend_id)) return false;
    const id = observation.backend_id, previous = observations.get(id);
    if (previous?.binding === observation.binding && previous.sequence > observation.sequence) return false;
    observations.set(id, {...observation, reachable, checked_at:Date.now()});
    const key = id === 'lnd-default' ? 'lnd_reachable' : 'phoenixd_reachable';
    if (current[key] !== reachable) {
      current[key] = reachable;
      render();
      emitReachability(id);
    }
    return true;
  }
  const expectedState = () => ({
    expected_backend_id: current?.active ?? null,
    expected_lnd_revision: current?.lnd?.revision ?? null,
    expected_phoenixd_revision: current?.phoenixd?.revision ?? null,
  });
  async function switchBackend(button,showError) {
    if(switching || !canSwitch()) return;
    const expected=current.active;
    switching=true;
    document.querySelectorAll('[data-lightning-backend-switch]').forEach(el=>{el.disabled=true;});
    button.disabled=true;
    try {
      await api('/api/setup/lightning-backend',{active:expected==='lnd-default'?'phoenixd':'lnd-default',...expectedState()});
      await refresh();
      window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{message:t('saved'),type:'ok'}}));
    }catch(error) {showError(error.message);}
    finally {
      switching=false;button.disabled=false;
      document.querySelectorAll('[data-lightning-backend-switch]').forEach(el=>{el.disabled=false;});
    }
  }
  function render() {
    const phoenix = phoenixEnabled() && current.active === current.phoenixd.id;
    const available = phoenix || current?.active === 'lnd-default' && lndEnabled();
    const connected = connectedCount();
    document.querySelectorAll('[data-backend-required]').forEach(el => {
      el.disabled = !available;
    });
    const label = available ? (phoenix ? 'Phoenixd' : 'LND') : t(current ? 'no_wallet' : 'unavailable');
    const offline = available && (phoenix ? current.phoenixd_reachable === false : current.lnd_reachable === false);
    const setupStatus = document.getElementById('setupBackendStatus');
    if (setupStatus) {
      const summary = available ? `${t('active')}: ${label}${offline ? ' · ' + t('offline') : ''}` : label;
      if (setupStatus.textContent !== summary) setupStatus.textContent = summary;
      if (!openedInitialSetup && choosingMode()) {
        setupStatus.closest('details').open = true;
        openedInitialSetup = true;
      }
    }
    document.querySelectorAll('[data-lightning-backend-label]').forEach(el => {
      if (el.dataset.backendSwitchOnly !== undefined) {
        el.hidden = !canSwitch();
        if (el.hidden) { el.style.display = 'none'; return; }
      }
      el.textContent = '';
      el.style.display = 'flex';
      el.style.alignItems = 'center';
      el.style.flexWrap = 'wrap';
      el.style.gap = '6px 9px';
      el.style.fontSize = '16px';
      el.style.lineHeight = '1.5';
      const caption = document.createElement('span');
      caption.textContent = `${t('active')}:`;
      caption.style.cssText = 'color:#cbd5e1;font-weight:400';
      const identity = document.createElement('span');
      identity.style.cssText = 'display:inline-flex;align-items:center;gap:7px;white-space:nowrap;font-weight:600';
      if (available) {
        const icon = document.createElement('img');
        icon.src = `/assets/backend-icons/${phoenix ? 'phoenixd' : 'lnd'}.svg?v=5`;
        icon.alt = phoenix ? '' : 'LND';
        if (phoenix) icon.setAttribute('aria-hidden', 'true');
        icon.width = phoenix ? 27 : 34;
        icon.height = phoenix ? 24 : 20;
        icon.style.cssText = 'display:block;object-fit:contain;flex:none';
        if (!phoenix) {
          // The wordmark supplies the visible and accessible backend name.
          icon.onerror = () => { identity.textContent = 'LND'; };
        }
        identity.append(icon);
      }
      if (!available || phoenix) identity.append(document.createTextNode(label));
      el.append(caption, identity);
      if (offline) {
        const status = document.createElement('span');
        status.textContent = t('offline');
        status.style.cssText = 'font-size:13px;color:#94a3b8';
        el.append(status);
      }
      if (!el.closest('#lightningBackendPanel')) {
        const setupLink = document.createElement('a');
        setupLink.href = '/app?setup=1#lightningBackendPanel';
        setupLink.textContent = t(!available || connected === 0 ? 'recovery' : 'configure');
        setupLink.style.cssText = 'font-size:13px;color:#94a3b8;text-underline-offset:3px';
        if (canSwitch()) {
          const switchButton = document.createElement('button');
          switchButton.type = 'button';
          switchButton.className = 'secondary lightningBackendSwitch';
          switchButton.dataset.lightningBackendSwitch = '';
          switchButton.textContent = t('switch');
          switchButton.title = t(phoenix ? 'switch_lnd' : 'switch_phoenix');
          switchButton.setAttribute('aria-label', switchButton.title);
          switchButton.onclick = () => switchBackend(switchButton, message => {
              const notice = document.createElement('span');
              notice.setAttribute('role', 'alert');
              notice.textContent = message;
              notice.style.cssText = 'flex-basis:100%;color:#ff7b72;font-size:13px';
              el.querySelector('[role="alert"]')?.remove();
              el.append(notice);
          });
          el.append(switchButton);
        }
        if (!available || connected !== 1) {
          const setupRow = document.createElement('span');
          setupRow.style.cssText = 'flex-basis:100%;line-height:1.25;margin-top:2px';
          setupRow.append(setupLink);
          el.append(setupRow);
        }
      }


    });
    const walletSwitch=document.getElementById('walletBackendSwitch');
    const walletIdentity=document.getElementById('walletBackendIdentity');
    if(walletIdentity) walletIdentity.hidden=!canSwitch();
    if(walletSwitch) {
      walletSwitch.hidden=!canSwitch();walletSwitch.disabled=switching;
      walletSwitch.textContent=t('switch');
      walletSwitch.title=t(phoenix?'switch_lnd':'switch_phoenix');
      walletSwitch.setAttribute('aria-label',walletSwitch.title);
      walletSwitch.onclick=()=>switchBackend(walletSwitch,message=>{
        const target=document.getElementById('walletMessage');if(target) target.textContent=message;
      });
    }
    document.querySelectorAll('[data-phoenix-tools]').forEach(el => { el.hidden = !available; });
    updateSelection();
    document.querySelectorAll('#lightningBackendPanel [data-backend-text], [data-phoenix-tools] [data-backend-text]').forEach(el => {
      el.textContent = t(el.dataset.backendText);
    });
  }
  function updateSelection() {
    const select = document.getElementById('lightningBackendSelect');
    if (!select) return;
    const mode = document.getElementById('lightningInstallMode');
    const choosing = choosingMode();
    const phoenix = choosing ? ['phoenixd', 'dual'].includes(mode.value) : select.value === 'phoenixd';
    if (mode) {
      document.getElementById('lightningModeField').hidden = !choosing;
      document.getElementById('lightningSelectionField').hidden = choosing;
      for (const value of ['lnd', 'dual']) {
        mode.querySelector(`option[value="${value}"]`).disabled = !lndAvailable();
      }
    }
    const paused = Boolean(current?.phoenixd?.paused);
    const lndOption = select.querySelector('option[value="lnd-default"]');
    const lndStatus = current?.lnd?.removed
      ? current.lnd_add_pending ? 'lnd_adding' : current.lnd.removed_at ? 'lnd_removed' : 'lnd_missing'
      : current?.lnd?.enabled === false ? 'lnd_disabled'
      : !current?.lnd_configured ? 'lnd_missing'
      : current.lnd_reachable === false ? 'offline' : 'connected';
    lndOption.disabled = !lndEnabled();
    lndOption.textContent = lndStatus === 'connected' ? 'LND' : `LND · ${t(lndStatus)}`;
    const lndManagement = document.getElementById('lndManagement');
    lndManagement.hidden = !current || choosing;
    document.getElementById('lndStatus').textContent = lndStatus === 'connected' ? '' : t(lndStatus);
    const lndAction = document.getElementById('toggleLnd');
    document.getElementById('removeLnd').disabled = false;
    document.getElementById('pausePhoenixdBtn').disabled = false;
    document.getElementById('removePhoenixdBtn').disabled = false;
    lndAction.textContent = t(current?.lnd?.removed ? 'add_lnd'
      : current?.lnd?.enabled === false ? 'resume_lnd' : 'pause_lnd');
    lndAction.disabled = Boolean(current?.lnd?.removed && !lndAvailable());
    const remove = document.getElementById('removeLnd');
    if (remove) remove.hidden = Boolean(current?.lnd?.removed && !current?.lnd_add_pending);
    const mountWarning = document.getElementById('lndStaticMount');
    if (mountWarning) mountWarning.hidden = !current?.lnd_static_mount || lndEnabled();
    const phoenixStatus = document.getElementById('phoenixdOffline');
    phoenixStatus.hidden = paused || current?.phoenixd_reachable !== false;
    select.querySelector('option[value="phoenixd"]').disabled = paused;
    const fields = document.getElementById('phoenixdFields');
    fields.hidden = !phoenix;
    fields.querySelectorAll('input, button').forEach(el => { el.disabled = !phoenix; });
    document.getElementById('lndBackendHint').hidden = phoenix || choosing && !mode.value;
    const saved = current?.active === 'lnd-default' && lndEnabled() ? 'lnd-default'
      : phoenixEnabled() && current.active === current.phoenixd.id ? 'phoenixd' : null;
    const pending = document.getElementById('backendUnsaved');
    pending.textContent = saved && select.value !== saved ? t('unsaved') : '';
    document.getElementById('phoenixdManagement').hidden = !current?.phoenixd;
    const toggle = document.getElementById('pausePhoenixdBtn');
    toggle.dataset.backendText = paused ? 'resume_phoenixd' : 'pause_phoenixd';
    toggle.textContent = t(toggle.dataset.backendText);
    document.getElementById('phoenixdPaused').hidden = !paused;
    const save = document.getElementById('saveBackendBtn');
    save.disabled = choosing ? !mode.value || (mode.value !== 'phoenixd' && !lndAvailable())
      : phoenix ? paused : !lndEnabled();
    const privacy = document.getElementById('backendPrivacy');
    if (privacy) {
      const ids = current?.privacy_retained || [];
      const status = current?.privacy_cleanup || 'idle';
      const pending = status === 'pending' || status === 'applying';
      const picker = document.getElementById('privacyBackend');
      const selected = picker.value;
      picker.replaceChildren(...ids.map(id => {
        const option = document.createElement('option');
        option.value = id;
        option.textContent = id === 'lnd-default' ? 'LND' : `Phoenixd · ${id.slice(-8)}`;
        return option;
      }));
      if (ids.includes(selected)) picker.value = selected;
      privacy.hidden = !ids.length && status === 'idle' && !current?.privacy_public_unassigned;
      picker.hidden = !ids.length || pending;
      document.getElementById('privacyDelete').hidden = !ids.length || pending;
      document.getElementById('privacyCancel').hidden = status !== 'pending';
      const notice = document.getElementById('privacyStatus');
      notice.textContent = status === 'idle' ? '' : t('privacy_' + status);
      if (current?.privacy_manual_dns_count) notice.textContent += ' ' + t('privacy_manual_dns');
      document.getElementById('privacyPublicNotice').hidden = !current?.privacy_public_unassigned;
      if (pending) for (const id of ['toggleLnd','removeLnd','pausePhoenixdBtn','removePhoenixdBtn','saveBackendBtn']) {
        document.getElementById(id).disabled = true;
      }
    }
  }
  async function refresh(probe = true, probeBackend = null) {
    const sequence = ++refreshSequence;
    const probeSequence = probe ? ++observationSequence : 0;
    const next = await api(!probe ? '/api/lightning-backend?probe=false'
      : '/api/lightning-backend' + (probeBackend ? '?probe_backend=' + encodeURIComponent(probeBackend) : ''));
    if (sequence !== refreshSequence) return;
    const previous = current;
    const changed = [];
    for (const [id, key] of [['lnd-default', 'lnd_reachable'], [next.phoenixd?.id, 'phoenixd_reachable']]) {
      const binding = connectionKey(id, next);
      if (!binding) continue;
      let sample = observations.get(id);
      if (sample?.binding !== binding) sample = null;
      if (probe && typeof next[key] === 'boolean' && (!sample || probeSequence >= sample.sequence)) {
        sample = {backend_id:id, binding, sequence:probeSequence, reachable:next[key], checked_at:Date.now()};
        observations.set(id, sample);
      }
      // Config reads carry no reachability evidence. An older probe must
      // also yield to newer, already completed wallet/liquidity reads.
      if (sample) next[key] = sample.reachable;
      if (sample && (connectionKey(id, previous) !== binding || previous?.[key] !== sample.reachable)) changed.push(id);
    }
    for (const [id, sample] of observations) {
      if (sample.binding !== connectionKey(id, next)) observations.delete(id);
    }
    if (!probe && JSON.stringify(next) === JSON.stringify(current)) return;
    current = next;
    window.LightningBackend.id = current.active === 'lnd-default' && lndEnabled()
      || phoenixEnabled() && current.active === current.phoenixd.id ? current.active : null;
    const select = document.getElementById('lightningBackendSelect');
    if (select && !selectionDirty) {
      select.value = current.active === 'lnd-default' && lndEnabled() ? 'lnd-default' : 'phoenixd';
    }
    const url = document.getElementById('phoenixdUrl');
    if (url && !urlDirty) url.value = current.phoenixd?.url || '';
    render();
    window.dispatchEvent(new CustomEvent('lightning:backend-changed', {detail: {backend_id: window.LightningBackend.id}}));
    changed.forEach(emitReachability);
  }
  let stateTimer = null;
  let stateRequest = null;
  function checkState() {
    if (document.hidden) return Promise.resolve();
    if (stateRequest) return stateRequest;
    clearTimeout(stateTimer);
    stateRequest = (async () => {
      await refresh(false);
      // Existing display reads normally recover status. Retry only an idle,
      // enabled wallet that remains offline, using this same lifecycle timer.
      const retry = Array.from(observations.values()).find(sample => sample.reachable === false &&
        sample.binding === connectionKey(sample.backend_id) && Date.now() - sample.checked_at >= 60000);
      if (retry && !document.hidden) await refresh(true, retry.backend_id);
    })().catch(() => {
      // A failed app request is not evidence that a wallet was deactivated.
    }).finally(() => {
      stateRequest = null;
      if (!document.hidden) stateTimer = setTimeout(checkState, 30000);
    });
    return stateRequest;
  }
  async function init() {
    for (const buttonId of ['payOfferBtn', 'createInvoiceBtn']) {
      const button = document.getElementById(buttonId);
      if (button) {
        const label = document.createElement('p');
        label.dataset.lightningBackendLabel = '';
        label.setAttribute('role', 'status');
        label.style.cssText = 'font-size:16px;line-height:1.5;overflow-wrap:anywhere';
        const tools = buttonId === 'payOfferBtn' ? document.querySelector('.payBackendTools') : null;
        if (tools) tools.prepend(label);
        else button.parentElement.insertAdjacentElement('beforebegin', label);
      }
    }
    const style = document.createElement('style');
    style.textContent = `
      button.lightningBackendSwitch {
        width:auto;color:var(--muted,#94a3b8);
      }
      [data-phoenix-tools] .lnurl-lock-shackle { transform-origin:16px 11px;transition:transform .2s ease; }
      [data-phoenix-tools][open] .lnurl-lock-shackle { transform:rotate(28deg); }
      @media (prefers-reduced-motion:reduce) {
        [data-phoenix-tools] .lnurl-lock-shackle { transition:none; }
      }
      #lightningBackendPanel > h2 { margin:0 0 4px; }
      #lightningBackendPanel > p { margin:0;line-height:1.5; }
      #lightningBackendPanel > p:empty { display:none; }
      #lightningBackendPanel > .row { margin-top:4px; }
      #lightningModeField, #lightningSelectionField { min-width:0; }
      #lightningModeField select, #lightningSelectionField select { width:100%; }
      #phoenixdManagement, #lndManagement { display:flex;align-items:center;gap:6px 10px;flex-wrap:wrap; }
      #phoenixdManagement[hidden], #lndManagement[hidden] { display:none; }
      #phoenixdPaused { font-size:.85rem;color:#94a3b8; }
      #phoenixdManagement button, #lndManagement button {
        width:auto;
      }
      #pausePhoenixdBtn, #confirmPhoenixdAction[data-action="pause"] {
        color:#bfdbfe;background:#172b48;border:1px solid #35649a;
      }
      #pausePhoenixdBtn:hover, #confirmPhoenixdAction[data-action="pause"]:hover { background:#203b60; }
      #removePhoenixdBtn, #removeLnd, #confirmPhoenixdAction[data-action="remove"] {
        color:#fecaca;background:#3b2029;border:1px solid #8b4553;
      }
      #removePhoenixdBtn:hover, #removeLnd:hover, #confirmPhoenixdAction[data-action="remove"]:hover { background:#522936; }
      #phoenixdOptions, #privacyDialog {
        box-sizing:border-box;width:min(440px, calc(100% - 32px));max-height:calc(100% - 32px);
        padding:16px;border:1px solid #475569;border-radius:14px;background:#0f172a;color:#e2e8f0;
      }
      #phoenixdOptions::backdrop, #privacyDialog::backdrop { background:rgba(0,0,0,.6); }
      #phoenixdOptions h3, #privacyDialog h3 { margin:0 0 8px; }
      #phoenixdOptions p, #privacyDialog p { margin:0 0 12px; }
      #phoenixdOptions label { display:flex;align-items:center;gap:8px; }
      #phoenixdOptions input { width:auto;flex:none; }
      #phoenixdOptions small { display:block;margin:6px 0 0 24px;color:#cbd5e1; }
      #privacyPassword { width:100%;margin:6px 0 12px; }
      #backendPrivacy .privacyActions { display:flex;align-items:center;gap:8px;flex-wrap:wrap; }
      #privacyBackend { width:auto;max-width:100%;flex:0 1 auto; }
      #privacyDelete, #privacyCancel { width:auto; }
      #privacyDelete { color:#fca5a5; }
      #backendBindings { margin:0 0 12px;padding-inline-start:22px;font-size:.85rem;overflow-wrap:anywhere; }
      #backendResult[data-error] { color:#fca5a5; }
      #phoenixdOptions .row, #privacyDialog .row { justify-content:flex-end; }
      @media (max-width: 640px) {
        #phoenixdOptions, #privacyDialog { max-width:calc(100vw - 32px); overflow:auto; }
      }
    `;
    document.head.append(style);
    const setup = document.getElementById('setupCard');
    if (setup) {
      const panel = document.createElement('section');
      panel.id = 'lightningBackendPanel';
      panel.style.cssText = 'border:1px solid #475569;border-radius:14px;padding:16px;margin:20px 0;display:grid;gap:10px';
      panel.innerHTML = `
        <h2 data-backend-text="title"></h2>
        <p data-backend-text="hint"></p>
        <p id="lndStaticMount" hidden data-backend-text="lnd_static_mount"></p>
        <p data-lightning-backend-label role="status" style="font-size:16px;padding:10px 0"></p>
        <div id="lndManagement" hidden>
          <strong>LND</strong>
          <span id="lndStatus"></span>
          <button id="toggleLnd" type="button" class="secondary"></button>
          <button id="removeLnd" type="button" class="secondary" data-backend-text="remove_lnd"></button>
        </div>
        <div id="phoenixdManagement" hidden>
          <strong>Phoenixd</strong>
          <span id="phoenixdOffline" hidden data-backend-text="offline"></span>
          <span id="phoenixdPaused" hidden data-backend-text="phoenixd_paused"></span>
          <button id="pausePhoenixdBtn" type="button" class="secondary" data-backend-text="pause_phoenixd"></button>
          <button id="removePhoenixdBtn" type="button" class="secondary" data-backend-text="remove_phoenixd"></button>
        </div>
        <div id="backendPrivacy" hidden style="border-top:1px solid #475569;padding-top:12px">
          <strong id="privacySectionTitle" data-backend-text="privacy_title"></strong>
          <p id="privacyStatus" role="status" aria-live="polite"></p>
          <p id="privacyPublicNotice" hidden data-backend-text="privacy_public_unassigned"></p>
          <div class="privacyActions">
            <select id="privacyBackend" aria-labelledby="privacySectionTitle"></select>
            <button id="privacyDelete" type="button" class="secondary" data-backend-text="privacy_delete_short"></button>
            <button id="privacyCancel" type="button" class="secondary" hidden data-backend-text="privacy_cancel"></button>
          </div>
        </div>
        <dialog id="privacyDialog" aria-labelledby="privacyTitle">
          <form method="dialog">
            <h3 id="privacyTitle" data-backend-text="privacy_delete"></h3>
            <p id="privacyTarget"></p>
            <p data-backend-text="privacy_warning"></p>
            <label for="privacyPassword" data-backend-text="privacy_password"></label>
            <input id="privacyPassword" type="password" autocomplete="current-password" required>
            <div class="row">
              <button value="cancel" formnovalidate class="secondary" data-backend-text="cancel" autofocus></button>
              <button value="confirm" style="background:#692e36;color:#fff" data-backend-text="privacy_schedule"></button>
            </div>
          </form>
        </dialog>
        <div id="lightningModeField" hidden>
          <label for="lightningInstallMode" data-backend-text="choose_mode"></label>
          <select id="lightningInstallMode">
            <option value="" data-backend-text="select_mode"></option>
            <option value="lnd">LND + LNDK</option>
            <option value="phoenixd" data-backend-text="phoenix_only"></option>
            <option value="dual" data-backend-text="dual_mode"></option>
          </select>
          <small data-backend-text="phoenix_only_hint"></small>
        </div>
        <div id="lightningSelectionField">
          <label for="lightningBackendSelect" data-backend-text="selection"></label>
          <select id="lightningBackendSelect"><option value="lnd-default">LND</option><option value="phoenixd">Phoenixd</option></select>
        </div>
        <p id="backendUnsaved" role="status"></p>
        <p id="lndBackendHint" data-backend-text="lnd_hint"></p>
        <fieldset id="phoenixdFields" style="border:0;padding:0;margin:0">
        <div style="display:grid;gap:10px">
        <label for="phoenixdUrl" data-backend-text="url"></label>
        <input id="phoenixdUrl" type="url" placeholder="http://host.docker.internal:9740" autocomplete="off">
        <form method="dialog" id="phoenixdCredential" autocomplete="off" style="display:contents">
          <label for="phoenixdPassword" data-backend-text="password"></label>
          <input id="phoenixdPassword" type="text" style="-webkit-text-security:disc" disabled
            autocomplete="off" autocapitalize="none" spellcheck="false">
        </form>
        <small data-backend-text="keep_password"></small>
        <div class="row"><button id="testPhoenixdBtn" type="button" data-backend-text="test"></button></div>
        </div></fieldset>
        <div class="row"><button id="saveBackendBtn" type="button" data-backend-text="save"></button></div>
        <p id="backendResult" role="status" style="overflow-wrap:anywhere;white-space:pre-line"></p>
        <a id="backendActivityLink" href="/pay?view=activity&amp;wallet=lnd" hidden data-backend-text="open_activity"></a>
        <dialog id="phoenixdOptions" aria-labelledby="phoenixdOptionsTitle" aria-describedby="phoenixdOptionsMessage">
          <form method="dialog">
            <h3 id="phoenixdOptionsTitle">Phoenixd</h3>
            <p id="phoenixdOptionsMessage"></p>
            <p id="backendRemovePrivacyHint" hidden data-backend-text="remove_privacy_hint"></p>
            <ul id="backendBindings" hidden></ul>
            <div id="hideLndAliasesOption" hidden>
              <label><input id="hideLndAliases" type="checkbox">
                <span data-backend-text="hide_lnd_aliases"></span>
              </label>
              <small data-backend-text="hide_lnd_aliases_hint"></small>
            </div>
            <div id="hidePhoenixdAliasesOption">
              <label><input id="hidePhoenixdAliases" type="checkbox">
                <span data-backend-text="hide_phoenixd_aliases"></span>
              </label>
              <small data-backend-text="hide_phoenixd_aliases_hint"></small>
            </div>
            <div class="row">
              <button value="cancel" class="secondary" data-backend-text="cancel" autofocus></button>
              <button value="confirm" id="confirmPhoenixdAction"></button>
            </div>
          </form>
        </dialog>`;
      if (!globalThis.CSS?.supports('-webkit-text-security', 'disc')) {
        panel.querySelector('#phoenixdPassword').type = 'password';
      }
      // Backend choice comes before domain/DNS settings on a fresh installation.
      // Keep both Save buttons independent; do not reset the selected wallet.
      const generalSetup = setup.querySelector(':scope > section.section');
      const backendGroup = document.getElementById('setupBackendGroup');
      if (backendGroup) {
        panel.querySelector('h2')?.remove();
        backendGroup.querySelector('summary').after(panel);
      } else if (generalSetup) setup.insertBefore(panel, generalSetup);
      else setup.append(panel);
      const result = panel.querySelector('#backendResult');
      const activityLink = panel.querySelector('#backendActivityLink');
      let resultKey;
      let initialInstallMode = "";
      function finishInitialSetup() {
        if (!initialInstallMode || !backendGroup) return;
        if (!initialBackendReady(initialInstallMode, current)) return;
        initialInstallMode = "";
        backendGroup.open = false;
        backendGroup.querySelector('summary').focus?.({preventScroll: true});
      }
      function showResult(message, error) {
        result.textContent = message;
        resultKey = error?.translationKey;
        result.toggleAttribute('data-error', Boolean(error));
        activityLink.hidden = error?.code !== 'lnd_error_payments';
        if (error) {
          if (backendGroup) backendGroup.open = true;
          (activityLink.hidden ? result : activityLink).scrollIntoView?.({block: 'nearest'});
        }
      }
      window.addEventListener('i18n:language-changed', () => {
        if (resultKey) result.textContent = t(resultKey);
      });
      const privacyDialog = panel.querySelector('#privacyDialog');
      const privacyPassword = panel.querySelector('#privacyPassword');
      let privacyTarget = null;
      panel.querySelector('#privacyDelete').onclick = () => {
        const picker = panel.querySelector('#privacyBackend');
        privacyTarget = picker.value;
        if (!current?.privacy_retained?.includes(privacyTarget)) return;
        panel.querySelector('#privacyTarget').textContent = picker.selectedOptions[0]?.textContent || '';
        privacyPassword.value = '';
        privacyDialog.returnValue = '';
        privacyDialog.showModal();
      };
      async function privacyAction(payload) {
        const button = panel.querySelector('#privacyDelete');
        const cancel = panel.querySelector('#privacyCancel');
        button.disabled = cancel.disabled = true;
        try {
          await api('/api/setup/lightning-backend/privacy', payload);
          await refresh();
          showResult(t(payload.action === 'schedule' ? 'privacy_pending' : 'privacy_cancelled'));
        } catch (error) { showResult(error.message, error); }
        finally { button.disabled = cancel.disabled = false; }
      }
      privacyDialog.addEventListener('close', () => {
        const password = privacyPassword.value;
        privacyPassword.value = '';
        const target = privacyTarget;
        privacyTarget = null;
        if (privacyDialog.returnValue === 'confirm' && target && password) {
          void privacyAction({action:'schedule', backend_id:target, password, confirmed:true});
        }
      });
      panel.querySelector('#privacyCancel').onclick = () => void privacyAction({action:'cancel'});
      async function submit(test) {
        const mode = choosingMode() ? panel.querySelector('#lightningInstallMode').value : '';
        if (!test && mode) initialInstallMode = mode;
        if (!test && mode === 'lnd') {
          await previewOptions('lnd', 'add', panel.querySelector('#saveBackendBtn'));
          return;
        }
        const buttons = panel.querySelectorAll('button');
        buttons.forEach(button => { button.disabled = true; });
        showResult(t('working'));
        try {
          const active = mode ? 'phoenixd' : panel.querySelector('#lightningBackendSelect').value;
          const data = {active, url: panel.querySelector('#phoenixdUrl').value.trim(), password: panel.querySelector('#phoenixdPassword').value};
          // Selecting LND must work even when the configured Phoenixd is offline.
          const payload = !test && active === 'lnd-default' ? {active,...expectedState()} : {...data,...expectedState()};
          await api('/api/setup/lightning-backend' + (test ? '/test' : ''), payload);
          result.textContent = t(test ? 'connected' : 'saved');
          if (!test) {
            const password = panel.querySelector('#phoenixdPassword');
            if (password.value === data.password) password.value = '';
            if (mode || panel.querySelector('#lightningBackendSelect').value === active) selectionDirty = false;
            if (panel.querySelector('#phoenixdUrl').value.trim() === data.url && active === 'phoenixd') urlDirty = false;
            await refresh();
            if (mode === 'dual') await previewOptions('lnd', 'add', panel.querySelector('#toggleLnd'));
            else finishInitialSetup();
          }
        } catch (error) { showResult(error.message, error); }
        finally { buttons.forEach(button => { button.disabled = false; }); updateSelection(); }
      }
      panel.querySelector('#lightningInstallMode').onchange = updateSelection;
      panel.querySelector('#lightningBackendSelect').onchange = () => { selectionDirty = true; updateSelection(); };
      panel.querySelector('#phoenixdUrl').oninput = () => { urlDirty = true; };
      panel.querySelector('#testPhoenixdBtn').onclick = () => submit(true);
      panel.querySelector('#saveBackendBtn').onclick = () => submit(false);
      async function manage({wallet, action, snapshot, bindings}) {
        if (current !== snapshot) {
          showResult(t('lnd_error_stale'), true);
          return;
        }
        const hideAliasPages = action === 'pause'
          ? panel.querySelector(wallet === 'lnd' ? '#hideLndAliases' : '#hidePhoenixdAliases').checked : undefined;
        const buttons = panel.querySelectorAll('button');
        buttons.forEach(button => { button.disabled = true; });
        showResult(t('working'));
        try {
          if (wallet === 'lnd') {
            const updated = await api('/api/setup/lightning-backend/lnd', {
              action, revision: snapshot.lnd?.revision,
              expected_backend_id: snapshot.active, phoenixd_revision: snapshot.phoenixd?.revision,
              bindings, hide_alias_pages: hideAliasPages,
            });
            showResult(t(updated.lnd_provisioning_required ? 'lnd_provisioning' :
              action === 'remove' ? 'lnd_removed_done' : 'saved'));
            try { await refresh(); } catch (error) {
              if (!updated.lnd_provisioning_required && action !== 'remove') throw error;
            }
            if (action === 'add' && !updated.lnd_provisioning_required) finishInitialSetup();
            return;
          }
          const previousUrl = snapshot.phoenixd.url;
          const updated = await api('/api/setup/lightning-backend/phoenixd', {
            action, backend_id: snapshot.phoenixd.id, revision: snapshot.phoenixd.revision,
            bindings, hide_alias_pages: hideAliasPages,
          });
          if (action === 'remove' && !urlDirty && panel.querySelector('#phoenixdUrl').value === previousUrl) {
            panel.querySelector('#phoenixdUrl').value = '';
          }
          await refresh();
          result.textContent = action === 'pause' ? '' : t(action === 'remove' ? 'phoenixd_removed' : 'connected');
          if (updated.manual_dns_names?.length) {
            result.textContent += '\n' + t('check_manual_dns') + '\n' + updated.manual_dns_names.join('\n');
          }
        } catch (error) {
          try { await refresh(); } catch (_) {}
          showResult(error.message, error);
        }
        finally { buttons.forEach(button => { button.disabled = false; }); updateSelection(); }
      }
      const options = panel.querySelector('#phoenixdOptions');
      const optionsMessage = panel.querySelector('#phoenixdOptionsMessage');
      let pendingAction;
      const updateOptionsMessage = () => {
        if (!pendingAction) return;
        const {wallet, action} = pendingAction;
        const key = wallet === 'lnd'
          ? action === 'add' ? 'add_lnd_hint'
          : action === 'pause' ? 'lnd_binding_warning'
          : action === 'remove' ? 'remove_lnd_hint' : 'resume_lnd_hint'
          : action === 'pause' ? 'phoenixd_management_hint'
          : action === 'resume' ? 'resume_phoenixd_hint'
          : 'confirm_remove';
        optionsMessage.dataset.backendText = key;
        optionsMessage.textContent = t(key);
      };
      function showOptions(wallet, action, snapshot, bindings) {
        pendingAction = {wallet, action, snapshot, bindings};
        options.returnValue = '';
        panel.querySelector('#phoenixdOptionsTitle').textContent = wallet === 'lnd' ? 'LND' : 'Phoenixd';
        const list = panel.querySelector('#backendBindings');
        list.replaceChildren();
        list.hidden = !bindings;
        if (bindings) {
          for (const [key, value] of [['lnd_offers', bindings.offers], ['lnd_aliases', bindings.aliases],
            ['lnd_addresses', bindings.addresses], [null, bindings.nwc]]) {
            const item = document.createElement('li');
            const label = document.createElement('span');
            if (key) label.dataset.backendText = key;
            label.textContent = key ? t(key) : 'NWC';
            item.append(label, document.createTextNode(' · ' + (Array.isArray(value) ? value.join(', ') || '–' : value)));
            list.append(item);
          }
        }
        panel.querySelector('#backendRemovePrivacyHint').hidden = action !== 'remove';
        panel.querySelector('#hideLndAliases').checked = snapshot.lnd?.alias_pages_hidden !== false;
        panel.querySelector('#hideLndAliasesOption').hidden = wallet !== 'lnd' || action !== 'pause';
        panel.querySelector('#hidePhoenixdAliases').checked = Boolean(snapshot.phoenixd?.alias_pages_hidden);
        panel.querySelector('#hidePhoenixdAliasesOption').hidden = wallet !== 'phoenixd' || action !== 'pause';
        const confirm = panel.querySelector('#confirmPhoenixdAction');
        confirm.dataset.action = action;
        confirm.dataset.backendText = `${action}_${wallet}`;
        confirm.textContent = t(confirm.dataset.backendText);
        updateOptionsMessage();
        options.showModal();
      }
      options.addEventListener('close', () => {
        const action = pendingAction;
        pendingAction = undefined;
        if (options.returnValue === 'confirm' && action) void manage(action);
        else initialInstallMode = '';
      });
      let previewLoading = false;
      async function previewOptions(wallet, action, button) {
        if (!current || options.open || previewLoading) return;
        const snapshot = current;
        if (wallet === 'lnd' && snapshot.lnd?.enabled !== false && ['pause', 'remove'].includes(action)
            && phoenixEnabled() && snapshot.active !== snapshot.phoenixd.id) {
          showResult(t('lnd_select_phoenix'), true);
          return;
        }
        previewLoading = true;
        button.disabled = true;
        try {
          const preview = await api('/api/setup/lightning-backend/' + wallet);
          if (current !== snapshot || wallet === 'phoenixd' && (
            snapshot.phoenixd.id !== preview.backend_id
            || (snapshot.phoenixd.revision ?? null) !== preview.revision
          )) showResult(t('lnd_error_stale'), true);
          else if (!options.open)
            showOptions(wallet, action, snapshot, wallet === 'lnd' ? preview : preview.bindings);
        } catch (error) { showResult(error.message, error); }
        finally { previewLoading = false; button.disabled = false; }
      }
      panel.querySelector('#toggleLnd').onclick = event =>
        previewOptions('lnd', current?.lnd?.removed ? 'add'
          : current?.lnd?.enabled === false ? 'resume' : 'pause', event.currentTarget);
      panel.querySelector('#removeLnd').onclick = event =>
        previewOptions('lnd', 'remove', event.currentTarget);
      panel.querySelector('#pausePhoenixdBtn').onclick = event => current?.phoenixd &&
        previewOptions('phoenixd', current.phoenixd.paused ? 'resume' : 'pause', event.currentTarget);
      panel.querySelector('#removePhoenixdBtn').onclick = event => current?.phoenixd &&
        previewOptions('phoenixd', 'remove', event.currentTarget);
    }
    const payButton = document.getElementById('payOfferBtn');
    if (payButton) {
      const tools = document.createElement('details');
      tools.dataset.phoenixTools = '';
      tools.hidden = true;
      tools.style.cssText = 'margin:16px 0;border:1px solid #334155;border-radius:12px;background:#111c2e;padding:0 14px';
      tools.innerHTML = `<summary style="cursor:pointer;padding:13px 0;font-weight:600;color:#e2e8f0;line-height:1.5">
          <svg aria-hidden="true" width="24" height="26" viewBox="0 0 24 26" fill="none" stroke="#5eead4" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-7px;margin:0 8px 0 3px;overflow:visible"><path class="lnurl-lock-shackle" d="M8 11V7a4 4 0 0 1 8 0v4"/><rect x="5" y="11" width="14" height="11" rx="3" fill="rgba(94,234,212,.1)"/><circle cx="12" cy="16" r="1" fill="#5eead4" stroke="none"/><path d="M12 17v2"/></svg><span data-backend-text="lnurl_tools"></span></summary>
        <div style="display:grid;gap:10px;padding:4px 0 14px">
          <p data-backend-text="lnurl_hint"></p>
          <label data-backend-text="lnurl_input" for="phoenixLnurl"></label>
          <input id="phoenixLnurl" type="text" placeholder="lnurl1…" autocomplete="off">
          <div class="row"><button type="button" data-lnurl-scan aria-label="Scan LNURL QR">▣ QR</button><button type="button" data-lnurl-action="withdraw" data-backend-text="withdraw"></button>
          <button type="button" data-lnurl-action="auth" data-backend-text="auth"></button>
          <button type="button" class="secondary" data-lnurl-inspect data-backend-text="inspect"></button></div>
          <p role="status" aria-live="polite" id="phoenixLnurlResult" style="margin:0;overflow-wrap:anywhere"></p>
        </div>`;
      payButton.closest('.row').insertAdjacentElement('afterend', tools);
      tools.querySelector('[data-lnurl-inspect]').onclick = async () => {
        const result = tools.querySelector('#phoenixLnurlResult');
        result.style.cssText = 'margin:0;overflow-wrap:anywhere';
        result.textContent = t('working');
        try {
          const backendId = window.LightningBackend.id;
          if (!backendId) throw new Error(t('unavailable'));
          const info = await api('/api/lightning/lnurl-inspect', {backend_id: backendId,
            lnurl: tools.querySelector('input').value.trim(), action: 'withdraw'});
          result.textContent = `${t('inspect_result')}: ${info.host} · HTTP ${info.http_status} · ${info.tag || info.content_type}` +
            (info.callback_host ? ` · Callback: ${info.callback_host}` : '') +
            (info.html ? ` · ${t('inspect_html')}` : '') +
            (info.callback_host && info.callback_host !== info.host ? ` · ${t('inspect_host')}` : '');
        } catch (error) { result.textContent = error.message; }
      };
      tools.querySelector('[data-lnurl-scan]').onclick = () => window.dispatchEvent(new Event('lightning:scan-lnurl'));
      window.addEventListener('lightning:lnurl-scanned', async () => {
        try {
          const backendId = window.LightningBackend.id;
          if (!backendId) throw new Error(t('unavailable'));
          const info = await api('/api/lightning/lnurl-info', {backend_id: backendId,
            lnurl: tools.querySelector('input').value.trim(), action: 'auth'});
          if (window.LightningBackend.id === backendId && info.action === 'auth')
            tools.querySelector('[data-lnurl-action="auth"]').click();
        } catch (error) { tools.querySelector('#phoenixLnurlResult').textContent = error.message; }
      });
      tools.querySelectorAll('[data-lnurl-action]').forEach(button => {
        button.onclick = async () => {
          const result = tools.querySelector('#phoenixLnurlResult');
          tools.querySelectorAll('button').forEach(el => { el.disabled = true; });
          result.style.cssText = 'margin:0;overflow-wrap:anywhere';
          result.textContent = t('working');
          const backendId = window.LightningBackend.id;
          const lnurl = tools.querySelector('input').value.trim();
          try {
            if (!backendId) throw new Error(t('unavailable'));
            if (button.dataset.lnurlAction === 'auth') {
              const info = await api('/api/lightning/lnurl-info', {backend_id: backendId,
                lnurl, action: 'auth'});
              if (!window.confirm(`${t('auth')}: ${info.domain}?`)) { result.textContent = ''; return; }
              if (window.LightningBackend.id !== backendId) throw new Error(t('lnd_error_stale'));
            }
            await api('/api/lightning/lnurl-action', {backend_id: backendId,
              lnurl, action: button.dataset.lnurlAction});
            const message = t(button.dataset.lnurlAction === 'auth' ? 'auth_done' : 'lnurl_done');
            result.textContent = message;
            result.style.cssText += ';color:#8fe388;padding:12px;border:1px solid #365648;border-radius:8px;background:rgba(143,227,136,.06)';
            if (window.matchMedia('(max-width: 640px)').matches) {
              requestAnimationFrame(() => result.scrollIntoView({block: 'center',
                behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'}));
            }
            window.dispatchEvent(new CustomEvent('lightning:toast', {detail: {message, type: 'ok'}}));
          } catch (error) {
            result.textContent = error.message;
            window.dispatchEvent(new CustomEvent('lightning:toast', {detail: {message: error.message, type: 'error'}}));
          }
          finally { tools.querySelectorAll('button').forEach(el => { el.disabled = false; }); }
        };
      });
    }
    render();
    try {
      await refresh();
      if (setup) {
        updateSelection();
        if (location.hash === '#lightningBackendPanel') {
          const scrollToBackend = () => requestAnimationFrame(() => {
            const panel = document.getElementById('lightningBackendPanel');
            const details = panel.closest('details');
            if (details) details.open = true;
            panel.scrollIntoView({block: 'start'});
          });
          if (setup.hidden) {
            const observer = new MutationObserver(() => {
              if (!setup.hidden) { observer.disconnect(); scrollToBackend(); }
            });
            observer.observe(setup, {attributes: true, attributeFilter: ['hidden']});
          } else { scrollToBackend(); }
        }
      }
    } catch (_) {
      const result = document.getElementById('backendResult');
      if (result) result.textContent = t('login_first');
      render();
    }
  }
  document.addEventListener('DOMContentLoaded', () => {
    void init().finally(() => {
      if (!document.hidden && !stateRequest) {
        clearTimeout(stateTimer);
        stateTimer = setTimeout(checkState, 30000);
      }
    });
  });
  document.addEventListener('visibilitychange', () => {
    clearTimeout(stateTimer);
    if (!document.hidden) void checkState();
  });
  window.addEventListener('focus', () => { void checkState(); });
  window.addEventListener('i18n:language-changed', render);
})();
