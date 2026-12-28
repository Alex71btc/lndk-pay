/* Private Pay wallet. Display preferences never change protocol amounts. */
(() => {
  const walletText = (key, values) => window.__t(key, values);
  const statusText = value => walletText(`wallet.status_${value}`);
  const $ = id => document.getElementById(id);
  // Match the Lightning payment input actions, including their accessible labels.
  const actionIcon = paths => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
  const clipboardIcon=actionIcon('<rect x="6" y="5" width="12" height="16" rx="2"></rect><path d="M9 5V3.8A1.8 1.8 0 0 1 10.8 2h2.4A1.8 1.8 0 0 1 15 3.8V5"></path>');
  const copyIcon=actionIcon('<rect x="8" y="8" width="13" height="13" rx="2"></rect><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"></path>');
  const cameraIcon=actionIcon('<path d="M5 7h3l1.2-2h5.6L16 7h3a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2Z"></path><circle cx="12" cy="13" r="3.25"></circle>');
  const copiedToast=key=>window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'ok',message:walletText(key)}}));
  const state = {backend: null, epoch: 0, overview: null, quote: null, activity: null,
    intent: null, busy: false, watch: null, watchBusy: false, watchError: null, explorer: null, explorerBusy: false, explorerSequence: 0, explorerAttempts: new Set(), activitySequence: 0, history: new Map(), historyRequests: new Map(), historyParams: [], explorerOverrides: new Map(), unit: 'sats', currency: 'eur', provider: 'kraken', balanceHidden: false, collapsed: false};
  let activityRequest=null,refreshRequest=null,manualRefreshToken=0;
  let walletConnection=null;

  // The selected history wallet never changes the payment wallet.
  let activityBackend=null, viewedActivity=null, activityFocus=null;
  const viewedActivityCache=new Map();
  let viewedActivityRequest=null, viewedActivityError=null;
  let activityExportRequest=null;
  const onchainFiatCache=new Map(),onchainFiatRequests=new Map();
  let targetRequest=null;
  let notificationRefresh=null;
  const identity = item => [item.backend_id || 'lnd-default', item.direction || '', item.payment_hash || ''].join('|');
  const spliceNoticesKey='bolt12pay.splice-in.notices.v1',spliceNoticesOpenedAt=Date.now(),spliceNoticesSeen=new Set();
  async function notifySplices(events,epoch) {
    if(window.Bolt12OnchainNotifications) return;
    if(!Array.isArray(events) || !events.length || state.backend==='lnd-default' || document.hidden || epoch!==state.epoch) return;
    const claim=()=>{
      if(document.hidden || epoch!==state.epoch) return;
      try {
        const saved=JSON.parse(stored(spliceNoticesKey) || stored(spliceNoticesKey,undefined,true) || '[]');
        if(Array.isArray(saved)) for(const id of saved) if(typeof id==='string') spliceNoticesSeen.add(id);
      }catch(_) {/* A corrupt preference must not interrupt wallet refresh. */}
      let count=0;
      for(const event of events) {
        if(event.status!=='confirmed' || !/^[a-f0-9]{64}$/.test(event.id || '') || spliceNoticesSeen.has(event.id)) continue;
        spliceNoticesSeen.add(event.id);
        if(Number(event.completed_at)*1000>=spliceNoticesOpenedAt-30000) count++;
      }
      const recent=Array.from(spliceNoticesSeen).slice(-250);
      spliceNoticesSeen.clear();for(const id of recent) spliceNoticesSeen.add(id);
      if(!stored(spliceNoticesKey,JSON.stringify(recent))) stored(spliceNoticesKey,JSON.stringify(recent),true);
      if(count) window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'ok',message:walletText(count>1?'wallet.splice_many_toast':'wallet.splice_toast',{count})}}));
    };
    try {
      if(navigator.locks?.request) await navigator.locks.request(spliceNoticesKey,claim);else claim();
    }catch(_) {claim();}
  }
  const withdrawalNotices=new Set();
  function notifyWithdrawal(tx,phase) {
    if(window.Bolt12OnchainNotifications) return;
    if(document.hidden || !tx?.txid || !/^[a-f0-9]{64}$/.test(tx.txid)) return;
    const key=[state.backend,activeNetwork(),tx.txid,phase].join('|'),storageKey='bolt12pay.withdrawal.notices.v1';
    try {for(const value of JSON.parse(stored(storageKey)||'[]')) withdrawalNotices.add(value);}catch(_) {}
    if(withdrawalNotices.has(key)) return;
    withdrawalNotices.add(key);stored(storageKey,JSON.stringify(Array.from(withdrawalNotices).slice(-250)));
    window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'ok',message:walletText(phase==='accepted'?'wallet.withdrawal_submitted_toast':'wallet.withdrawal_confirmed_toast')}}));
  }
  const language = () => window.getLang?.() || 'en';
  function stored(key, value, session=false) {
    try {
      const storage = session ? sessionStorage : localStorage;
      if (value === undefined) return storage.getItem(key);
      if (value === null) storage.removeItem(key); else storage.setItem(key, value);
      return true;
    } catch (_) {return value===undefined?null:false;}
  }
  function fiatValue(value, currency=state.currency) {
    const formatter = new Intl.NumberFormat(language(), {style:'currency', currency:currency.toUpperCase()});
    const number = Number(value);
    const cent = 10 ** -formatter.resolvedOptions().maximumFractionDigits;
    return number > 0 && number < cent / 2 ? '<' + formatter.format(cent) : formatter.format(number);
  }
  function fiat(sats, quote=state.quote) {
    if (!quote || !Number.isFinite(Number(quote.rate)) || Number(quote.rate)<=0 ||
        !Number.isFinite(Number(quote.fetched_at)) || Date.now()/1000-Number(quote.fetched_at)>300 ||
        Number(quote.fetched_at)>Date.now()/1000+60 || quote.currency && quote.currency.toLowerCase()!==state.currency) return null;
    return fiatValue(Number(sats) / 100000000 * Number(quote.rate));
  }
  // Display only: use the existing fresh quote, never request a price on input.
  function renderPayFiatPreview() {
    const input=$('payAmountInput'), preview=$('payFiatPreview');
    if (!input || !preview) return;
    const raw=input.value.trim(), sats=Number(raw);
    const converted=!input.disabled && /^[1-9]\d*$/.test(raw) && Number.isSafeInteger(sats)
      ? fiat(sats) : null;
    preview.hidden=converted===null;
    preview.textContent=converted===null?'':`≈ ${converted}`;
    preview.title=converted===null?'':walletText('wallet.current_value',{source:state.quote.source || ''});
  }
  function amount(sats) {
    if (sats === null || sats === undefined) return '—';
    if (state.unit === 'fiat') return fiat(sats) || `${new Intl.NumberFormat(language()).format(sats)} sats`;
    if (state.unit === 'btc') {
      const raw = BigInt(sats), exact = raw<0n?-raw:raw;
      return `${raw<0n?'-':''}${exact / 100000000n}.${String(exact % 100000000n).padStart(8,'0')} BTC`;
    }
    return `${new Intl.NumberFormat(language()).format(sats)} sats`;
  }
  async function api(path, payload, root='/api/wallet') {
    const response = await fetch(root + path, payload === undefined ? {cache:'no-store', credentials:'same-origin'} : {
      method:'POST', cache:'no-store', credentials:'same-origin', headers:{'Content-Type':'application/json',
        'X-CSRF-Token':document.cookie.split('; ').find(x=>x.startsWith('csrf_token='))?.split('=')[1] || ''},
      body:JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) {
      const key = result.detail?.code || (response.status === 401 ? 'wallet.session_expired' : 'wallet.unavailable');
      const error = new Error(walletText(key) || walletText('wallet.unavailable'));
      error.key = key;error.status=response.status;
      throw error;
    }
    return result;
  }
  function message(error) {
    $('walletMessage').textContent = error?.message || '';
  }
  async function copyValue(value) {
    const text=String(value || '');
    if(!text) throw new Error('Nothing to copy');
    try {
      await navigator.clipboard.writeText(text);
      return;
    }catch(_) {
      const input=document.createElement('textarea'),focused=document.activeElement;
      input.value=text;input.setAttribute('readonly','');
      Object.assign(input.style,{position:'fixed',opacity:'0',pointerEvents:'none',left:'0',top:'0'});
      // A modal makes the rest of the page inert. The selectable fallback
      // must be inside that dialog for browser focus/copy to work.
      (document.querySelector('.paymentQrDialog[open], .receiveQrZoom[open]') || $('walletDialog') || document.body).appendChild(input);
      try {
        input.focus();input.select();input.setSelectionRange(0,text.length);
        if(document.execCommand('copy')!==true) throw new Error('Copy failed');
      }finally {input.remove();focused?.focus?.({preventScroll:true});}
    }
  }
  function line(target, label, value) {
    const p = document.createElement('div');
    p.textContent = `${label}: ${value}`;
    target.appendChild(p);
  }
  function activeNetwork() {return state.overview?.network || state.activity?.network || null;}
  function defaultExplorer(network) {
    const paths={mainnet:'',testnet:'testnet/',testnet4:'testnet4/',signet:'signet/'};
    return Object.hasOwn(paths,network)?'https://mempool.space/'+paths[network]:null;
  }
  function normalizedExplorer(value) {
    if(/[\s\u0000-\u001f\u007f]/.test(value)) throw new Error();
    const url=new URL(value);
    if(!['http:','https:'].includes(url.protocol) || !url.hostname || url.username || url.password || url.search || url.hash) throw new Error();
    url.pathname=url.pathname.replace(/\/+$/,'')+'/';
    return url.href;
  }
  function explorerOverride(network) {
    if(network===activeNetwork() && (state.explorer?.configured || state.explorer?.legacy)) return state.explorer.source;
    return state.explorerOverrides.has(network)?state.explorerOverrides.get(network):stored('bolt12pay.wallet.explorer_url.'+network);
  }
  function explorerEnabled() {return state.explorer?.enabled===true;}
  function explorerUrl(network,kind,value,scope=null) {
    if(!['mainnet','testnet','testnet4','signet','regtest'].includes(network)) return null;
    if(kind==='tx'?!/^[a-f0-9]{64}$/i.test(value || ''):kind!=='address' || !/^[a-z0-9]{14,100}$/i.test(value || '')) return null;
    if(scope) {
      const preferences=scope.explorer;

      // Do not fall back to a public explorer if another
      // wallet's explorer preferences could not be obtained.
      if(!preferences || scope.network!==network) return null;

      let source;

      if(preferences.configured || preferences.legacy) {
        source=preferences.source;
      }else {
        source=state.explorerOverrides.get(network) ||
          stored('bolt12pay.wallet.explorer_url.'+network) ||
          scope.watch?.source ||
          preferences.source ||
          defaultExplorer(network);
      }

      if(!source) return null;

      try {
        return new URL(
          kind+'/'+encodeURIComponent(value),
          normalizedExplorer(source)
        ).href;
      }catch(_) {return null;}
    }

    const custom=explorerOverride(network);
    let base=state.watch?.source && activeNetwork()===network?state.watch.source:defaultExplorer(network);
    // An invalid stored override must never silently send wallet links to a
    // public explorer when the user selected a private one.
    if(custom) {try {base=normalizedExplorer(custom);} catch(_) {return null;}}
    return base?new URL(kind+'/'+encodeURIComponent(value),base).href:null;
  }
  function explorerLink(value,label,network,kind='tx',scope=null) {
    const url=explorerUrl(network,kind,value,scope);
    const node=document.createElement(url?'a':'span');node.textContent=label;
    if(url) {
      node.className='walletExplorerLink';node.href=url;node.target='_blank';node.rel='noopener noreferrer';node.referrerPolicy='no-referrer';
      node.title=walletText('wallet.open_explorer');node.onclick=event=>event.stopPropagation();
    }
    return node;
  }
  function renderExplorerSettings() {
    const network=activeNetwork(),input=$('walletExplorerUrl');
    input.disabled=!network || state.explorerBusy;$('walletExplorerSave').disabled=!network || state.explorerBusy;
    const revision=state.explorer?.revision || '';
    if(input.dataset.network!==(network || '') || input.dataset.revision!==revision) {
      input.dataset.network=network || '';input.dataset.revision=revision;
      const source=network?explorerOverride(network):null;
      input.value=source===defaultExplorer(network)?'':source || '';
      $('walletExplorerMessage').textContent='';delete $('walletExplorerMessage').dataset.i18n;
    }
    $('walletExplorerEnabled').checked=explorerEnabled();
    $('walletExplorerEnabled').disabled=!network || state.explorerBusy;
    input.placeholder=defaultExplorer(network) || 'http://localhost:3006/';
    $('walletExplorerNetwork').textContent=network?'· '+network:'';
    const source=state.explorer?.source || '';
    if($('walletExplorerCaFile').dataset.source!==source) {
      $('walletExplorerCaFile').dataset.source=source;$('walletExplorerCaFile').value='';
      $('walletExplorerCaMessage').textContent='';delete $('walletExplorerCaMessage').dataset.i18n;
    }
    $('walletExplorerTrust').hidden=!state.explorer?.configured || !source.startsWith('https://');
    $('walletExplorerCaScope').textContent=source?walletText('wallet.ca_scope',{source}):'';
    $('walletExplorerCaStatus').textContent=state.explorer?.ca_fingerprint?
      walletText('wallet.ca_fingerprint',{fingerprint:state.explorer.ca_fingerprint}):walletText('wallet.ca_default');
    $('walletExplorerCaFile').disabled=state.explorerBusy;
    $('walletExplorerCaImport').disabled=state.explorerBusy || !$('walletExplorerCaFile').files?.length;
    $('walletExplorerCaRemove').disabled=state.explorerBusy;
    $('walletExplorerCaRemove').hidden=!state.explorer?.ca_fingerprint;
    renderCertificateGuidance();
  }
  function certificateProblem() {
    return Boolean(explorerEnabled() && state.watch?.source===state.explorer?.source &&
      (state.watch?.error==='certificate' || state.watch?.live_error==='certificate'));
  }
  function localHttpsExplorer(source) {
    try {
      const url=new URL(source),host=url.hostname.toLowerCase().replace(/^\[|\]$/g,'');
      if(url.protocol!=='https:') return false;
      return host==='localhost' || /\.(local|localhost|lan|home|internal)$/.test(host) ||
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) ||
        host==='::1' || /^(f[cd][0-9a-f]{2}:|fe80:)/.test(host);
    }catch(_) {return false;}
  }
  function renderCertificateGuidance() {
    const source=state.explorer?.source || '',https=state.explorer?.configured && source.startsWith('https://');
    const problem=https && certificateProblem(),saved=https && state.explorer?.ca_fingerprint;
    const notice=$('walletExplorerCaNotice'),trust=$('walletExplorerTrust');
    notice.hidden=!https || !(problem || saved || localHttpsExplorer(source));
    notice.dataset.state=problem?'error':saved?'ready':'setup';
    $('walletExplorerCaNoticeTitle').textContent=walletText(problem?'wallet.ca_problem_title':saved?'wallet.ca_ready':'wallet.ca_startos_title');
    $('walletExplorerCaNoticeText').textContent=walletText(problem?'wallet.ca_problem_help':'wallet.ca_startos_help');
    $('walletExplorerCaNoticeAction').textContent=walletText(saved&&!problem?'wallet.ca_manage':'wallet.ca_setup');
    $('walletExplorerCaNoticeAction').disabled=state.explorerBusy;
    $('walletActivityCertificateNotice').hidden=!problem;
    if(problem && trust.dataset.errorSource!==source) {trust.open=true;trust.dataset.errorSource=source;}
    if(!problem) delete trust.dataset.errorSource;
  }
  function openExplorerCertificate() {
    if(state.collapsed) {state.collapsed=false;stored('bolt12pay.wallet.privacy.collapsed','0');renderOverview();}
    $('walletDetails').open=true;$('walletExplorerTrust').open=true;
    $('walletExplorerTrust').scrollIntoView({block:'center',behavior:'smooth'});
    $('walletExplorerCaFile').focus({preventScroll:true});
  }
  function activityVisible() {
    return state.backend && ($('onchainActivitySection').open || (!window.Bolt12CombinedActivity && state.backend!=='lnd-default' && $('txHistorySection')?.open) || ($('walletDetails').open && !state.balanceHidden && !state.collapsed));
  }
  function stopNotificationRefresh() {
    if(notificationRefresh?.timer!==null && notificationRefresh?.timer!==undefined) clearTimeout(notificationRefresh.timer);
    notificationRefresh=null;
  }
  function notificationReflected(event) {
    const item=state.activity?.items.find(item=>item.txid===event.txid);
    if(!item || item.stale || item.status_stale) return false;
    if(['confirmed','sent_confirmed'].includes(event.stage)) return item.status==='confirmed';
    if(event.stage==='lightning_available') return item.splice?.stage==='confirmed' && !item.splice.stale;
    return true;
  }
  async function refreshNotifiedWallet(job) {
    const current=()=>notificationRefresh===job && job.epoch===state.epoch && !document.hidden && job.network===activeNetwork();
    if(!current()) {if(notificationRefresh===job) stopNotificationRefresh();return;}
    job.running=true;job.timer=null;
    try {
      // A response already in flight may predate the event. Let it finish,
      // then fetch fresh native history rather than reusing that response.
      await Promise.allSettled([activityRequest?.epoch===job.epoch?activityRequest.promise:null,
        refreshRequest?.epoch===job.epoch?refreshRequest.promise:null]);
      if(!current()) return;
      await Promise.allSettled([refresh(true),activity(true)]);
      if(!current()) return;
      for(const [id,event] of job.events) if(notificationReflected(event)) job.events.delete(id);
    } finally {
      job.running=false;
      if(!current()) {if(notificationRefresh===job) stopNotificationRefresh();return;}
      if(!job.events.size || ++job.attempts>=4) {stopNotificationRefresh();return;}
      // Only a recent event enables this short burst; normal polling stays
      // at 30 seconds and retries stop once the notified stage is visible.
      job.timer=setTimeout(()=>void refreshNotifiedWallet(job),2000);
    }
  }
  function onchainNotification(event) {
    if(document.hidden || !state.backend || event?.backend_id!==state.backend || event.network!==activeNetwork() ||
      !/^[a-f0-9]{64}$/.test(event.id || '') || !/^[a-f0-9]{64}$/.test(event.txid || '') ||
      !['received','confirmed','lightning_available','sent','sent_confirmed'].includes(event.stage)) return;
    if(!notificationRefresh) notificationRefresh={epoch:state.epoch,network:event.network,events:new Map(),attempts:0,timer:null,running:false};
    const job=notificationRefresh;job.events.set(event.id,event);job.attempts=0;
    if(!job.running) {
      if(job.timer!==null) clearTimeout(job.timer);
      void refreshNotifiedWallet(job);
    }
  }
  function withdrawalFlowActive() {
    return state.backend && (state.activity?.items || []).some(item=>item.kind==='splice_out' &&
      ['broadcast','pending'].includes(item.status) && item.timestamp && Date.now()/1000-item.timestamp<86400);
  }
  function depositFlowActive() {
    if(!state.backend || state.backend==='lnd-default' || !explorerEnabled()) return false;
    const swap=state.overview?.swapin;
    return Object.values(swap || {}).some(value=>Number(value)>0) || state.watch?.poll_interval===15 ||
      (state.activity?.items || []).some(item=>item.kind==='swapin_deposit' &&
        (item.status==='pending' || item.status==='confirmed' && ['waiting','pending','partial'].includes(item.splice?.stage)));
  }
  function renderPendingDeposit() {
    const target=$('walletPendingDeposit');if(!target) return;
    const reported=state.backend!=='lnd-default'?Number(state.overview?.swapin?.unconfirmed_sat || 0):0;
    const detailed=(state.activity?.items || []).filter(item=>item.kind==='swapin_deposit' && item.status==='pending')
      .reduce((sum,item)=>sum+(item.outputs || []).filter(output=>output.is_ours===true).reduce((total,output)=>total+Number(output.amount_sat || 0),0),0);
    target.hidden=state.balanceHidden || state.collapsed || reported<=0 || detailed>=reported;
    const text=target.hidden?'':walletText('wallet.pending_deposit_reported',{amount:amount(reported)});
    if(target.textContent!==text) target.textContent=text;
  }
  function renderPendingReceipts() {
    const target=$('walletPendingReceipts');target.replaceChildren();
    if(state.balanceHidden || state.collapsed || !$('walletDetails').open || state.backend!=='lnd-default' || state.activity?.backend_id!==state.backend) return;
    const pending=state.activity.items.filter(item=>item.direction==='incoming' && item.status==='pending');
    if(!pending.length) return;
    const title=document.createElement('strong');title.textContent=walletText('wallet.pending_receipts');target.appendChild(title);
    for(const item of pending) {
      const row=document.createElement('div');row.className='walletPendingReceipt';
      const tx=document.createElement('div');tx.appendChild(explorerLink(item.txid,String(item.txid).slice(0,12)+'…'+String(item.txid).slice(-8),state.activity.network));row.appendChild(tx);
      for(const output of item.outputs || []) if(output.is_ours===true) {
        const address=document.createElement('code');address.appendChild(explorerLink(output.address,output.address,state.activity.network,'address'));row.appendChild(address);
        if(output.amount_sat!==null && output.amount_sat!==undefined) {const value=document.createElement('span');value.textContent=amount(output.amount_sat);row.appendChild(value);}
      }
      target.appendChild(row);
    }
  }
  function renderOverview() {
    renderPayFiatPreview();
    const value = state.overview;
    const privateBalance=state.balanceHidden || state.collapsed;
    document.documentElement.dataset.walletHidden=state.balanceHidden?'1':'0';
    document.documentElement.dataset.walletCollapsed=state.collapsed?'1':'0';
    $('walletContents').hidden=state.collapsed;
    $('walletPreferences').hidden=state.collapsed;
    $('walletPrivacyToggle').hidden=state.collapsed;
    $('walletToggle').setAttribute('aria-expanded',String(!state.collapsed));
    const foldLabel=state.collapsed?'wallet.expand':'wallet.collapse';
    $('walletToggle').dataset.i18nTitle=foldLabel;$('walletToggle').dataset.i18nAriaLabel=foldLabel;
    $('walletToggle').title=walletText(foldLabel);$('walletToggle').setAttribute('aria-label',walletText(foldLabel));
    const privacyLabel=state.balanceHidden?'wallet.show_balances':'wallet.hide_balances';
    $('walletPrivacyToggle').dataset.i18nTitle=privacyLabel;$('walletPrivacyToggle').dataset.i18nAriaLabel=privacyLabel;
    $('walletPrivacyToggle').title=walletText(privacyLabel);$('walletPrivacyToggle').setAttribute('aria-label',walletText(privacyLabel));
    $('walletPrivacyToggle').setAttribute('aria-pressed',String(state.balanceHidden));
    const backendIcon=$('walletBackendIcon'),phoenix=state.backend!=='lnd-default';
    backendIcon.hidden=!state.backend;
    backendIcon.src=state.backend?`/assets/backend-icons/${phoenix?'phoenixd':'lnd'}.svg?v=5`:'';
    backendIcon.alt=state.backend && !phoenix?'LND':'';
    backendIcon.width=phoenix?20:28;backendIcon.height=18;
    $('walletBackendName').textContent=state.backend && phoenix?'Phoenixd':'';
    $('walletBackendName').hidden=!state.backend || !phoenix;
    backendIcon.onerror=()=>{backendIcon.hidden=true;$('walletBackendName').textContent=state.backend?(phoenix?'Phoenixd':'LND'):'';$('walletBackendName').hidden=!state.backend;};
    const alias=!privateBalance && typeof value?.node_alias==='string'?value.node_alias:'';
    const color=!privateBalance && /^#[0-9a-f]{6}$/i.test(value?.node_color || '')?value.node_color:'';
    $('walletNodeIdentity').hidden=!alias;
    $('walletNodeAlias').textContent=alias;
    $('walletNodeAlias').title=alias;
    $('walletNodeColor').hidden=!color;
    $('walletNodeColor').style.backgroundColor=color;
    $('walletLightning').textContent = privateBalance?'••••••':value ? amount(value.lightning_sat) : '—';
    $('walletOnchain').textContent = privateBalance?'••••••':value ? amount(value.onchain_sat) : '—';
    $('walletLightning').title = value && !privateBalance ? `${value.lightning_sat} sats` : '';
    $('walletOnchain').title = value && value.onchain_sat !== null && !privateBalance ? `${value.onchain_sat} sats` : '';
    $('walletOnchainLabel').textContent = walletText(state.backend === 'lnd-default' ? 'wallet.onchain' : 'wallet.deposits');
    $('walletSign').hidden=state.backend!=='lnd-default';
    $('walletBreakdown').replaceChildren();
    if(privateBalance) $('walletBreakdown').textContent=walletText('wallet.balances_hidden');
    if (value && !privateBalance) {
      const target = $('walletBreakdown');
      line(target, walletText('wallet.network'), `${value.network} · ${value.version}`);
      if(value.node_id) {
        const identity=document.createElement('div');identity.className='walletNodeId';
        const label=document.createElement('span');label.textContent=walletText('wallet.node_id')+': ';
        const key=document.createElement('code');key.textContent=value.node_id;
        const copy=document.createElement('button');copy.type='button';copy.className='secondary walletNodeCopy';copy.innerHTML=copyIcon;
        copy.title=walletText('wallet.copy_node_id');copy.setAttribute('aria-label',copy.title);
        copy.onclick=async()=>{
          if(copy.disabled) return;copy.disabled=true;
          try {await copyValue(value.node_id);copiedToast('wallet.node_id_copied');}
          catch(_) {message(new Error(walletText('wallet.copy_node_id_failed')));}
          finally {copy.disabled=false;}
        };
        identity.append(label,key,copy);target.appendChild(identity);
      }
      const labels = {confirmed_sat:'wallet.confirmed', unconfirmed_sat:'wallet.unconfirmed', locked_sat:'wallet.locked',
        reserved_sat:'wallet.reserved', fee_credit_sat:'wallet.fee_credit', unsettled_sat:'wallet.unsettled', pending_open_sat:'wallet.pending_open'};
      for (const [key,label] of Object.entries(labels)) if (value[key] !== undefined && value[key] !== null)
        line(target, walletText(label), amount(value[key]));
      if (value.swapin) {
        line(target, walletText('wallet.unconfirmed'), amount(value.swapin.unconfirmed_sat));
        line(target, walletText('wallet.confirming'), amount(value.swapin.confirming_sat));
        line(target, walletText('wallet.swap_ready'), amount(value.swapin.ready_sat));
      }
    }
    $('walletRateInfo').textContent = fiat(0)!==null
      ? walletText('wallet.rate_info', {source:state.quote.source || '', time:new Date(state.quote.fetched_at*1000).toLocaleTimeString(language())})
      : walletText('wallet.rate_missing');
    $('walletRateFallback').textContent = state.quote?.fallback
      ? walletText('wallet.rate_fallback', {source:state.quote.source, preferred:state.provider === 'auto' ? walletText('wallet.automatic') : $('walletProvider').selectedOptions?.[0]?.textContent || state.provider}) : '';
    renderExplorerSettings();renderPendingReceipts();renderPendingDeposit();
  }
  function refresh(onlyBalance=false, force=false) {
    renderPayFiatPreview();
    if (!state.backend) return Promise.resolve();
    const epoch = state.epoch, currency = state.currency, provider = state.provider;
    if(!force && refreshRequest?.balancePending && refreshRequest.epoch===epoch && refreshRequest.currency===currency && refreshRequest.provider===provider) return refreshRequest.promise;
    const request={epoch,currency,provider,explorerSequence:state.explorerSequence,balancePending:true,
      observation:window.LightningBackend?.observe?.(state.backend)};refreshRequest=request;
    const current=()=>epoch===state.epoch && refreshRequest===request;
    request.promise=(async()=>{
      try {
        // A slow fiat provider must not hold back a fresh backend balance.
        const balance = api('/overview?backend_id=' + encodeURIComponent(state.backend)).then(async value=>{
          request.balancePending=false;
          if(!current()) return;
          if(request.observation && !window.LightningBackend.isCurrentObservation(request.observation)) return;
          const accepted=window.LightningBackend?.report?.(request.observation,true);
          if(accepted===false && window.LightningBackend?.reachable?.(state.backend)===false) return;
          const previous=state.overview?.swapin;
          state.overview=value;message(null);renderOverview();
          if(state.overview?.explorer && request.explorerSequence===state.explorerSequence && !state.explorerBusy) {
            adoptExplorer(state.overview.explorer);
            const network=activeNetwork();
            if(!state.explorer.configured && !state.explorerAttempts.has(network)) {
              state.explorerAttempts.add(network);
              const source=explorerOverride(network) || state.explorer.source;
              await configureExplorer({enabled:state.explorer.enabled,source,initialize:true});
              if(!current()) return;
            }
          }
          renderOverview();renderHistoryFiat();
          if(state.activity) renderActivity();
          void notifySplices(value.splice_events,epoch);
          const next=value.swapin;
          const changed=next && JSON.stringify(previous)!==JSON.stringify(next) &&
            (Object.values(previous || {}).some(value=>Number(value)>0) || Object.values(next).some(value=>Number(value)>0));
          if(changed || depositFlowActive() || withdrawalFlowActive() ||
             !state.activity && (activityVisible() || state.backend!=='lnd-default') ||
             activityVisible() && activityRequest && activityRequest.sequence!==state.activitySequence) await activity(Boolean(changed));
        }, error=>{
          request.balancePending=false;
          if(!current()) return;
          if(error.key==='wallet.unavailable' && [502,503,504].includes(error.status))
            window.LightningBackend?.report?.(request.observation,false);
          state.overview=null;message(error);renderOverview();
        });
        const price=onlyBalance?Promise.resolve():api('/rate?currency=' + currency + '&provider=' + provider).then(result=>{
          if(!current()) return;
          state.quote=result.quote;if(fiat(0)===null) state.quote=null;renderOverview();renderHistoryFiat();
          if(state.activity) renderActivity();
        }, ()=>{
          if(!current()) return;
          state.quote=null;renderOverview();renderHistoryFiat();if(state.activity) renderActivity();
        });
        await Promise.allSettled([balance,price]);
      }finally {if(refreshRequest===request) refreshRequest=null;}
    })();
    return request.promise;
  }
  function historicalReference(value) {
    if (!value.reference_at) return `${value.day} (UTC) · ${value.source || ''}`;
    return `${new Date(value.reference_at * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC')} · ${value.source || ''}`;
  }
  function historicalBasis(value) {
    const keys = {cached_spot:'wallet.cached_spot',minute_close:'wallet.minute_close',hourly_close:'wallet.hourly_close',hourly_sample:'wallet.hourly_sample',daily_open:'wallet.daily_open',daily_snapshot:'wallet.daily_snapshot'};
    return walletText(keys[value.basis] || 'wallet.historical_missing');
  }
  function historicalNotes(target, value, onchain=false) {
    const times={settled:'wallet.time_settled',created:'wallet.time_created',backend:'wallet.time_backend',observed:'wallet.time_observed',submitted:'wallet.time_submitted',prepared:'wallet.time_prepared'};
    if (onchain || value.time_basis === 'created') line(target, walletText('wallet.transaction_time_basis'), walletText(times[value.time_basis] || 'wallet.time_backend'));
  }
  function historicalDetails(target, value, onchain=false) {
    const details=document.createElement('details');details.className='small';
    const summary=document.createElement('summary');summary.textContent=walletText('wallet.rate_details');
    details.appendChild(summary);
    line(details,walletText('wallet.historical_reference'),historicalReference(value));
    line(details,walletText('wallet.rate_basis'),historicalBasis(value));
    historicalNotes(details,value,onchain);
    target.appendChild(details);
  }
  function renderHistoryFiat() {
    document.querySelectorAll('[data-wallet-current]').forEach(el => {
      el.textContent = fiat(el.dataset.amountSat) || '';
      el.title = fiat(0)!==null ? walletText('wallet.current_value', {source:state.quote.source || ''}) : '';
      if (fiat(0)!==null) el.setAttribute('aria-label', walletText('wallet.current_value', {source:state.quote.source || ''}) + ': ' + el.textContent);
      else el.removeAttribute('aria-label');
    });
    document.querySelectorAll('[data-wallet-historical]').forEach(el => {
      el.hidden = el.dataset.paymentStatus !== 'settled';
      el.replaceChildren();
      if (el.hidden) return;
      const heading = document.createElement('strong');heading.textContent = walletText('wallet.historical_comparison');el.appendChild(heading);
      const item = state.history.get(el.dataset.walletHistorical);
      const value = item?.fiat;
      if (value?.value !== null && value?.value !== undefined) {
        line(el, walletText('wallet.at_payment'), fiatValue(value.value, value.currency));
        if (value.rate) line(el, walletText('wallet.historical_rate'), `1 BTC = ${fiatValue(value.rate, value.currency)}`);
        historicalDetails(el,value);
      } else {
        const info = document.createElement('div');info.textContent = walletText(value?.retry_later ? 'wallet.historical_pending' : !item || value?.pending ? 'wallet.loading' : 'wallet.historical_missing');el.appendChild(info);
      }
    });
  }
  function loadHistoryFiat(params, items, remember=true, retry=0) {
    if (!items?.length) return;
    const saved = new URLSearchParams(params);
    if (remember && !state.historyParams.some(p=>p.toString()===saved.toString())) {
      state.historyParams.push(saved);if(state.historyParams.length > 20) state.historyParams.shift();
    }
    const query = new URLSearchParams(saved);
    query.set('currency', state.currency);
    query.set('provider', state.provider);
    const currency = state.currency, provider = state.provider, key = query.toString();
    if (state.historyRequests.has(key)) return;
    const request = api('/fiat-history?' + key).then(data => {
      if (currency !== state.currency || provider !== state.provider) return;
      data.items.forEach(item=>{if(item.fiat?.pending && retry>=2) item.fiat.retry_later=true;state.history.set(identity(item),item);});
      renderHistoryFiat();
      if (retry<2 && data.items.some(item=>item.fiat?.pending)) setTimeout(()=>{
        if(currency === state.currency && provider === state.provider) loadHistoryFiat(saved,items,false,retry+1);
      },2000*(retry+1));
    }).catch(()=>renderHistoryFiat()).finally(()=>state.historyRequests.delete(key));
    state.historyRequests.set(key, request);
  }
  function dialog(kind, body) {
    const node = document.createElement('dialog');
    node.className = 'walletDialog';
    node.id = 'walletDialog';
    node.dataset.titleKey = kind;
    node.innerHTML = `<h2 id="walletDialogTitle"></h2>${body}<p id="walletDialogMessage" class="small" role="status"></p><div class="row"><button type="button" class="secondary" id="walletClose" data-i18n="wallet.close"></button></div>`;
    node.setAttribute('aria-labelledby','walletDialogTitle');
    document.body.appendChild(node);
    $('walletDialogTitle').textContent = walletText(kind);
    window.applyTranslations(node);
    const cleanup=()=> {
      const toast=$('toastWrap');
      if(!node.open && toast?.parentElement===node) document.body.appendChild(toast);
      if (!node.isConnected || node.open || node.dataset.scanning) return;
      const intent = node.walletIntent;
      node.remove();
      if (state.busy) return;
      const boost=node.walletAcceleration;
      if(boost?.status==='prepared') void api('/acceleration/cancel',{backend_id:boost.backend_id,token:boost.token}).catch(()=>{});
      if (intent?.status === 'prepared') void api('/cancel', {backend_id:intent.backend_id,token:intent.token}).catch(()=>{});
      if (intent?.status === 'prepared') {stored('bolt12pay.wallet.intent.'+intent.backend_id,null,true);stored('bolt12pay.wallet.request.'+intent.backend_id,null,true);if(state.intent===intent) state.intent=null;}
    };
    // Native close events are queued. Remove normal dialogs synchronously so
    // a newly opened form never shares IDs with the previous closed dialog.
    node.dismiss=()=>{delete node.dataset.scanning;node.close();cleanup();};
    $('walletClose').onclick = node.dismiss;
    if(['wallet.receive','wallet.deposit','wallet.send','wallet.withdraw','receive.title','receive.choose_path'].includes(kind)) {
      // Require both ends of the click on the backdrop: dragging from the form
      // must not discard a review. Reuse cancellation to release prepared inputs.
      const outside=event=>{
        if(event.target!==node) return false;
        const rect=node.getBoundingClientRect();
        return event.clientX<rect.left || event.clientX>rect.right || event.clientY<rect.top || event.clientY>rect.bottom;
      };
      let backdropDown=false;
      node.addEventListener('pointerdown',event=>{backdropDown=outside(event);});
      node.addEventListener('pointercancel',()=>{backdropDown=false;});
      node.addEventListener('click',event=>{
        const dismiss=backdropDown && outside(event);backdropDown=false;
        if(dismiss && node.open && !state.busy && !node.dataset.scanning) node.dismiss();
      });
    }
    node.addEventListener('close',cleanup);
    node.showModal();
    return node;
  }
  function signMessage() {
    const backend=state.backend,epoch=state.epoch;
    const node=dialog('wallet.sign_title',`
      <p class="small" data-i18n="wallet.sign_hint"></p>
      <form id="walletSignForm"><label for="walletSignMessage" data-i18n="wallet.sign_message"></label>
        <textarea id="walletSignMessage" rows="5" maxlength="16384" required spellcheck="false" autocomplete="off"></textarea>
        <button id="walletSignSubmit" type="submit" data-i18n="wallet.sign_action"></button></form>
      <div id="walletSignResult" hidden>
        <p class="small" data-i18n="wallet.node_id"></p><code id="walletSignNode"></code>
        <label for="walletSignature" data-i18n="wallet.sign_signature"></label>
        <textarea id="walletSignature" rows="4" readonly spellcheck="false"></textarea>
        <p class="small" data-i18n="wallet.sign_format"></p>
        <button id="walletSignatureCopy" type="button" class="secondary" data-i18n="wallet.sign_copy"></button>
      </div>`);
    let signing=false;
    const alive=()=>node.isConnected && epoch===state.epoch && state.backend===backend && $('walletDialog')===node;
    $('walletSignMessage').oninput=()=>{node.walletSignature=null;$('walletSignResult').hidden=true;$('walletDialogMessage').textContent='';};
    $('walletSignForm').onsubmit=async event=>{
      event.preventDefault();if(signing || state.busy || !alive()) return;
      const text=$('walletSignMessage').value;if(!text) return;
      signing=true;node.walletSignature=null;$('walletSignResult').hidden=true;
      $('walletSignSubmit').disabled=true;$('walletSignMessage').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.loading');
      try {
        const result=await api('/sign-message',{backend_id:backend,message:text});
        if(!alive() || $('walletSignMessage').value!==text) return;
        node.walletSignature=result.signature;$('walletSignature').value=result.signature;
        $('walletSignNode').textContent=result.node_id;$('walletSignResult').hidden=false;$('walletDialogMessage').textContent='';
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {signing=false;if(alive()) {$('walletSignSubmit').disabled=false;$('walletSignMessage').disabled=false;}}
    };
    $('walletSignatureCopy').onclick=async()=>{
      if(!node.walletSignature) return;
      try {await copyValue(node.walletSignature);if(alive()) $('walletDialogMessage').textContent=walletText('wallet.copied');}
      catch(_) {if(alive()) $('walletDialogMessage').textContent=walletText('wallet.copy_failed');}
    };
  }
  async function receivePayment() {
    if (!state.backend || $('walletDialog')) return;
    const backend=state.backend,epoch=state.epoch;
    const backendLabel=id=>id==='lnd-default'?'LND':'Phoenixd';
    const node=dialog('receive.title', `
      <div id="receiveBackend"></div>
      <div class="receiveOptions" role="group" data-i18n-aria-label="receive.method">
        <button type="button" class="secondary" id="receiveBolt11">BOLT11</button>
        <button type="button" class="secondary" id="receiveBolt12">BOLT12</button>
        <button type="button" class="secondary" id="receiveLnurl">LNURL</button>
        <button type="button" class="secondary" id="receiveOnchain" data-i18n="receive.onchain"></button>
      </div>
      <section id="receiveInvoicePanel">
        <form id="receiveInvoiceForm">
          <div id="receiveAmpOption" hidden>
            <label class="walletFeeToggle"><input id="receiveAmp" type="checkbox"> <span data-i18n="receive.amp_option"></span></label>
          </div>
          <div id="receiveVariableOption">
            <label class="walletFeeToggle"><input id="receiveVariableAmount" type="checkbox"> <span data-i18n="receive.variable_amount"></span></label>
          </div>
          <div id="receiveInvoiceAmountField">
            <label for="receiveInvoiceAmount" data-i18n="receive.amount"></label>
            <input id="receiveInvoiceAmount" type="text" inputmode="numeric" autocomplete="off" aria-describedby="receiveAmountlessHint">
          </div>
          <p id="receiveAmountlessHint" class="small" data-i18n="receive.amountless_hint"></p>
          <label for="receiveInvoiceDescription" data-i18n="receive.description"></label>
          <input id="receiveInvoiceDescription" maxlength="200" autocomplete="off">
          <div id="receiveAmpExpiryOption" hidden>
            <label for="receiveAmpExpiry" data-i18n="receive.amp_expiry"></label>
            <select id="receiveAmpExpiry">
              <option value="3600" data-i18n="receive.amp_expiry_hour"></option>
              <option value="86400" data-i18n="receive.amp_expiry_day"></option>
              <option value="604800" data-i18n="receive.amp_expiry_week"></option>
              <option value="2592000" selected data-i18n="receive.amp_expiry_month"></option>
              <option value="31536000" data-i18n="receive.amp_expiry_year"></option>
            </select>
            <p class="small" data-i18n="receive.amp_hint"></p>
          </div>
          <button type="submit" id="receiveCreateInvoice" data-i18n="receive.create_invoice"></button>
        </form>
        <div id="receiveInvoiceResult"></div>
      </section>
      <section id="receiveStandardPanel" hidden>
        <section id="receiveStandardAssignment" class="receiveAssignment" hidden>
          <h3 data-i18n="receive.choose_standard_backend"></h3>
          <p class="small" data-i18n="receive.assign_standard_hint"></p>
          <code id="receiveAssignmentAddress" class="receiveValue"></code>
          <form id="receiveAssignmentForm">
            <label for="receiveAssignmentBackend" data-i18n="receive.standard_backend"></label>
            <select id="receiveAssignmentBackend"></select>
            <p id="receiveAssignmentUnavailable" class="small" data-i18n="receive.republish_requires_cloudflare" hidden></p>
            <button type="submit" id="receiveRepublishStandard" data-i18n="receive.republish_standard"></button>
          </form>
        </section>
        <div id="receiveStandardValues"></div>
        <section id="receiveBip353Aliases" hidden>
          <h3 data-i18n="receive.alternative_bip353_addresses"></h3>
          <div id="receiveBip353AliasValues"></div>
        </section>
        <details class="receiveCreate" id="receiveOfferCreate">
          <summary id="receiveOfferSummary" data-i18n="receive.create_offer_for"></summary>
          <form id="receiveOfferForm">
            <label for="receiveOfferAmount" data-i18n="receive.amount_optional"></label>
            <input id="receiveOfferAmount" type="number" min="1" max="2100000000000000" step="1" inputmode="numeric">
            <label for="receiveOfferDescription" data-i18n="receive.description"></label>
            <input id="receiveOfferDescription" maxlength="${backend==='lnd-default'?200:128}" autocomplete="off">
            <button type="submit" id="receiveCreateOffer" data-i18n="btn.create"></button>
          </form>
          <div id="receiveNewOfferResult"></div>
        </details>
        <details class="receiveCreate" id="receiveBip353Create" hidden>
          <summary id="receiveBip353Summary" data-i18n="receive.create_bip353_for"></summary>
          <p class="small" data-i18n="receive.bip353_publication_hint"></p>
          <form id="receiveBip353Form">
            <label for="receiveBip353Name" data-i18n="receive.alias_name"></label>
            <input id="receiveBip353Name" maxlength="64" autocomplete="off" required>
            <label for="receiveBip353Description" data-i18n="receive.description"></label>
            <input id="receiveBip353Description" maxlength="200" autocomplete="off">
            <label for="receiveBip353Amount" data-i18n="receive.amount_optional"></label>
            <input id="receiveBip353Amount" type="number" min="1" max="2100000000000000" step="1" inputmode="numeric">
            <button type="submit" id="receiveCreateBip353" data-i18n="receive.create_bip353"></button>
          </form>
        </details>
        <aside class="small dnssecNotice" style="margin:10px 0;font-size:.85rem;line-height:1.45;">
          <details>
            <summary data-i18n="dnssec.notice.title" style="cursor:pointer;"></summary>
            <div data-i18n="dnssec.notice.body"></div>
            <a href="https://github.com/Alex71btc/lndk-pay#dnssec-setup-for-bip353-addresses" target="_blank" rel="noopener noreferrer" style="color:#a476e0;" data-i18n="dnssec.notice.guide"></a>
            <div style="font-size:.85em;margin-top:4px;" data-i18n="dnssec.notice.policy"></div>
          </details>
        </aside>
        <p class="receiveManagerShortcut"><a href="/app#aliasManagerTitle"><img src="/assets/icons/lightning-address.svg?rev=2" alt="" aria-hidden="true"><span data-i18n="receive.manage_aliases"></span></a></p>
      </section>
      <section id="receiveLnurlPanel" hidden>
        <div id="receiveLnurlDefault"></div>
        <div id="receiveAliasControls" hidden>
          <label for="receiveAliasSelect" data-i18n="receive.alias_select"></label>
          <select id="receiveAliasSelect"></select>
          <div id="receiveAliasResult"></div>
        </div>
        <details class="receiveCreate" id="receiveAliasCreate" hidden>
          <summary id="receiveAliasSummary" data-i18n="receive.create_alias_for"></summary>
          <p class="small" data-i18n="receive.alias_publication_hint"></p>
          <form id="receiveAliasForm">
            <label for="receiveAliasName" data-i18n="receive.alias_name"></label>
            <input id="receiveAliasName" maxlength="64" autocomplete="off" required>
            <label for="receiveAliasDescription" data-i18n="receive.description"></label>
            <input id="receiveAliasDescription" maxlength="200" autocomplete="off">
            <label for="receiveAliasAmount" data-i18n="receive.amount_optional"></label>
            <input id="receiveAliasAmount" type="number" min="1" max="2100000000000000" step="1" inputmode="numeric">
            <button type="submit" id="receiveCreateAlias" data-i18n="receive.create_alias"></button>
          </form>
        </details>
        <p class="receiveManagerShortcut"><a href="/app#aliasManagerTitle"><img src="/assets/icons/lightning-address.svg?rev=2" alt="" aria-hidden="true"><span data-i18n="receive.manage_aliases"></span></a></p>
      </section>
      <dialog id="receiveOfferQrZoom" class="walletDialog receiveQrZoom" data-i18n-aria-label="receive.qr">
        <button id="receiveQrCopyImage" type="button" class="receiveQrCopyImage" data-i18n-aria-label="wallet.copy">
          <img id="receiveOfferQrZoomImage" class="receiveQrZoomImage" alt="">
        </button>
        <button id="receiveQrCopyValue" type="button" class="receiveQrCopyValue" data-i18n-title="wallet.copy"></button>
        <p id="receiveQrCopyError" class="walletWarning" role="status" hidden></p>
        <button id="receiveOfferQrZoomClose" type="button" class="secondary" data-i18n="wallet.close" autofocus></button>
      </dialog>`);
    const alive=()=>epoch===state.epoch && node.isConnected && $('walletDialog')===node;
    const appApi=(path,payload)=>api(path,payload,'/api');
    const label=(element,key,params)=>{
      element.dataset.i18n=key;
      if(params) element.dataset.i18nParams=JSON.stringify(params);
      element.textContent=walletText(key,params);
    };
    const walletBadge=(parent,owner)=>{
      const badge=document.createElement('div');badge.className='receiveWallet';
      const known=owner==='lnd-default' || typeof owner==='string' && owner.startsWith('phoenixd-');
      if(known) {
        const kind=owner==='lnd-default'?'lnd':'phoenixd';badge.dataset.backend=kind;
        const icon=document.createElement('img');icon.src='/assets/backend-icons/'+kind+'.svg?v=5';icon.alt='';icon.setAttribute('aria-hidden','true');badge.appendChild(icon);
      }
      const text=document.createElement('span');
      label(text,known?'receive.wallet':'receive.unknown_wallet',known?{backend:owner==='lnd-default'?'LND':'Phoenixd'}:undefined);
      badge.appendChild(text);parent.appendChild(badge);
    };
    const renderBackendLabels=()=>{
      $('receiveBackend').replaceChildren();walletBadge($('receiveBackend'),backend);
      for(const id of ['receiveOfferSummary','receiveAliasSummary','receiveBip353Summary']) {
        const element=$(id);label(element,element.dataset.i18n,{backend:backendLabel(backend)});
      }
      const maxDescription=backend==='lnd-default'?200:128;
      $('receiveOfferDescription').maxLength=maxDescription;
      $('receiveBip353Description').maxLength=maxDescription;
    };
    renderBackendLabels();
    const options=[['receiveBolt11','receiveInvoicePanel'],['receiveBolt12','receiveStandardPanel'],['receiveLnurl','receiveLnurlPanel']];
    const select=id=>{
      for(const [button,panel] of options) {$(panel).hidden=button!==id;$(button).setAttribute('aria-pressed',String(button===id));}
      $('receiveBackend').hidden=id!=='receiveBolt11';$('walletDialogMessage').textContent='';
      if(id==='receiveBolt12') void window.Bolt12DnssecNotice?.refresh(node);
    };
    for(const [button] of options) $(button).onclick=()=>select(button);
    select('receiveBolt11');
    $('receiveOnchain').onclick=()=>{if(alive() && !assignmentBusy) {node.dismiss();void receive();}};
    const qrZoom=$('receiveOfferQrZoom'),qrZoomImage=$('receiveOfferQrZoomImage');
    let qrZoomTrigger;
    QrDialog.dismissOnBackdrop(qrZoom);
    $('receiveOfferQrZoomClose').onclick=()=>qrZoom.close();
    qrZoom.addEventListener('close',()=>{
      if(qrZoom.open) return;
      const toast=$('toastWrap');
      if(toast?.parentElement===qrZoom) (node.open ? node : document.body).appendChild(toast);
      if(alive() && node.open && qrZoomTrigger?.isConnected) qrZoomTrigger.focus({preventScroll:true});
      qrZoomTrigger=null;
    });
    node.addEventListener('close',()=>{if(qrZoom.open) qrZoom.close();});
    const copyKinds={invoice:['receive.copy_invoice','receive.invoice_copied'],offer:['receive.copy_offer','toast.offer_copied'],address:['btn.copy_address','toast.address_copied']};
    const valueBlock=(parent,value,labelKey,kind)=>{
      const heading=document.createElement('h3');label(heading,labelKey);parent.appendChild(heading);
      const output=document.createElement('code');output.className='receiveValue';output.textContent=value;parent.appendChild(output);
      const qr=document.createElement('img');qr.alt=walletText('receive.qr');qr.dataset.i18nAlt='receive.qr';
      qr.width=qr.height=kind==='offer'?320:192;
      qr.src='/api/qr/'+encodeURIComponent(value);qr.className='receiveQr';
      {
        const zoom=document.createElement('button');
        zoom.type='button';zoom.className=kind==='offer'?'receiveOfferQr':'receiveSmallQr';
        zoom.dataset.i18nAriaLabel='receive.enlarge_qr';
        zoom.dataset.i18nTitle='receive.enlarge_qr';
        zoom.setAttribute('aria-label',walletText('receive.enlarge_qr'));
        zoom.setAttribute('title',walletText('receive.enlarge_qr'));
        zoom.setAttribute('aria-haspopup','dialog');
        qr.setAttribute('aria-hidden','true');
        zoom.appendChild(qr);parent.appendChild(zoom);
        zoom.onclick=()=>{
          if(!alive() || qrZoom.open) return;
          qrZoomTrigger=zoom;
          qrZoomImage.src=qr.src;
          const qrValue=$('receiveQrCopyValue'), error=$('receiveQrCopyError');
          qrValue.textContent=value;
          error.hidden=true;
          $('receiveQrCopyImage').onclick=qrValue.onclick=async()=>{
            try {await copyValue(value);error.hidden=true;copiedToast(copyKinds[kind][1]);}
            catch (_) {error.textContent=walletText('wallet.copy_failed');error.hidden=false;}
          };
          qrZoom.showModal();
        };
      }
      const [copyKey,toastKey]=copyKinds[kind];
      const copy=document.createElement('button');copy.type='button';copy.className='secondary';label(copy,copyKey);parent.appendChild(copy);
      let copying=false;
      const performCopy=async()=>{
        if(!alive() || copying) return;copying=true;copy.disabled=true;
        try {await copyValue(value);if(alive()) {copiedToast(toastKey);$('walletDialogMessage').textContent=walletText(toastKey);}}
        catch(_) {if(alive()) $('walletDialogMessage').textContent=walletText('wallet.copy_failed');}
        finally {copying=false;if(alive()) copy.disabled=false;}
      };
      copy.onclick=performCopy;
      for(const element of [output]) {
        element.setAttribute('role','button');element.setAttribute('tabindex','0');
        element.dataset.i18nAriaLabel=copyKey;element.dataset.i18nTitle=copyKey;
        element.setAttribute('aria-label',walletText(copyKey));element.setAttribute('title',walletText(copyKey));
        element.onclick=performCopy;
        element.onkeydown=event=>{if(event.key==='Enter'||event.key===' ') {event.preventDefault();void performCopy();}};
      }
    };
    const show=(id,data,entries)=>{
      const panel=$(id);panel.replaceChildren();walletBadge(panel,data.backend_id);
      if(data.backend_id && data.backend_id!==backend) {
        const warning=document.createElement('p');warning.className='walletWarning';
        label(warning,'receive.other_wallet');panel.appendChild(warning);
      }
      if(!data.available || !entries.some(([value])=>value)) {
        const missing=document.createElement('p');
        label(missing,id==='receiveStandardValues'?'receive.no_standard':'receive.unavailable');
        panel.appendChild(missing);return;
      }
      for(const [value,key,kind] of entries) if(value) valueBlock(panel,value,key,kind);
    };
    const optionalAmount=id=>{
      const raw=$(id).value.trim(),amount=Number(raw);
      if(!raw) return null;
      if(!/^[1-9]\d*$/.test(raw) || !Number.isSafeInteger(amount) || amount>2100000000000000) throw new Error(walletText('receive.invalid_amount'));
      return amount;
    };
    let invoiceBusy=false,offerBusy=false,aliasBusy=false,bip353Busy=false,assignmentBusy=false;
    let aliasAllowed=false,aliases=[],bip353Aliases=[],assignment=null;
    const renderAssignment=()=>{
      const panel=$('receiveStandardAssignment'),select=$('receiveAssignmentBackend');
      const required=assignment?.required===true;
      panel.hidden=!required;select.replaceChildren();
      if(!required) return;
      $('receiveAssignmentAddress').textContent=assignment.address || '';
      for(const choice of assignment.backends || []) {
        const option=document.createElement('option');option.value=choice.id;option.textContent=choice.name;select.appendChild(option);
      }
      if((assignment.backends || []).some(choice=>choice.id===backend)) select.value=backend;
      const enabled=assignment.can_republish===true && select.children.length>0;
      $('receiveAssignmentUnavailable').hidden=assignment.can_republish===true;
      $('receiveRepublishStandard').disabled=!enabled;
    };
    const renderBip353Aliases=()=>{
      const panel=$('receiveBip353Aliases'),values=$('receiveBip353AliasValues');values.replaceChildren();
      panel.hidden=!bip353Aliases.length;
      for(const alias of bip353Aliases) {
        const pair=document.createElement('section');
        valueBlock(pair,alias.address,'receive.alternative_bip353','address');
        valueBlock(pair,alias.offer,'history.bolt12_offer','offer');
        values.appendChild(pair);
      }
    };
    const renderStandard=(standard,error)=>{
      renderAssignment();
      $('receiveStandardValues').hidden=assignment?.required===true;
      show('receiveStandardValues',standard || {backend_id:backend,available:false},[
        [standard?.address,'receive.bip353','address'],
        [standard?.offer,'receive.standard_offer','offer']]);
      if(error) {
        const notice=document.createElement('p');notice.className='walletWarning';
        label(notice,error);$('receiveStandardValues').replaceChildren(notice);
      }
      label($('receiveOfferSummary'),standard?'receive.create_another_offer_for':'receive.create_offer_for',
        {backend:backendLabel(backend)});
    };
    const applyInfo=info=>{
      assignment=info.standard_assignment || null;
      const standard=info.standard?.backend_id===backend && info.standard.available===true ? info.standard : null;
      renderStandard(standard,info.standard?.error);
      show('receiveLnurlDefault',info.lnurl || {backend_id:backend,available:false},[
        [info.lnurl?.address,'receive.standard_lightning_address','address']]);
      bip353Aliases=standard?[]:(info.bip353_aliases || []).filter(alias=>
        alias.backend_id===backend && alias.address && /^lno1/.test(alias.offer || ''));
      renderBip353Aliases();
      $('receiveBip353Create').hidden=Boolean(standard) || info.bip353_alias_creation_available!==true;
      aliases=(info.aliases || []).filter(alias=>alias.backend_id===backend && alias.lnurl_address);
      renderAliases();aliasAllowed=info.alias_creation_available===true;$('receiveAliasCreate').hidden=!aliasAllowed;
    };
    $('receiveAssignmentForm').onsubmit=async event=>{
      event.preventDefault();
      if(assignmentBusy || invoiceBusy || offerBusy || aliasBusy || bip353Busy ||
         assignment?.required!==true || assignment.can_republish!==true || !alive()) return;
      const selected=$('receiveAssignmentBackend').value;
      if(!(assignment.backends || []).some(choice=>choice.id===selected)) return;
      assignmentBusy=true;$('receiveRepublishStandard').disabled=true;
      $('walletDialogMessage').textContent=walletText('receive.republishing_standard');
      try {
        const result=await appApi('/receive/standard/republish',{
          backend_id:selected,expected_backend_id:backend,address:assignment.address});
        if(!alive()) return;
        if(result.backend_id!==selected || result.standard?.backend_id!==selected ||
           result.standard.available!==true) throw new Error(walletText('wallet.unavailable'));
        assignment=null;
        // The confirmation belongs to the target wallet. Only render its
        // payment details when that wallet is already active.
        const standard=selected===backend ? result.standard : null;
        renderStandard(standard);
        if(standard) {
          bip353Aliases=[];renderBip353Aliases();$('receiveBip353Create').hidden=true;
        }
        $('walletDialogMessage').textContent=walletText('receive.standard_republished');
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {
        assignmentBusy=false;
        if(alive() && assignment?.required===true) $('receiveRepublishStandard').disabled=assignment.can_republish!==true;
      }
    };
    let ampAvailable=false;
    $('receiveAmpExpiry').value='2592000';
    const ampMode=()=>ampAvailable && $('receiveAmp').checked;
    const updateAmpFields=()=>{
      const amp=ampMode(), variable=$('receiveVariableAmount').checked;
      $('receiveAmpOption').hidden=!ampAvailable;
      $('receiveAmpExpiryOption').hidden=!amp;
      $('receiveInvoiceAmount').disabled=invoiceBusy || variable;
      $('receiveInvoiceAmountField').hidden=variable;
      const raw=$('receiveInvoiceAmount').value.trim();
      $('receiveAmountlessHint').hidden=!(variable || raw==='' || /^0+$/.test(raw));
      $('receiveAmp').disabled=invoiceBusy;
      $('receiveVariableAmount').disabled=invoiceBusy;
      $('receiveAmpExpiry').disabled=invoiceBusy;
      $('receiveInvoiceDescription').disabled=invoiceBusy;
      $('receiveCreateInvoice').disabled=invoiceBusy;
      label($('receiveCreateInvoice'),amp?'receive.amp_create':'receive.create_invoice');
    };
    $('receiveAmp').onchange=()=>{
      if(invoiceBusy) return;
      updateAmpFields();
    };
    $('receiveVariableAmount').onchange=()=>{
      if(invoiceBusy) return;
      if($('receiveVariableAmount').checked) $('receiveInvoiceAmount').value='';
      updateAmpFields();
    };
    $('receiveInvoiceAmount').oninput=updateAmpFields;
    updateAmpFields();
    $('receiveInvoiceForm').onsubmit=async event=>{
      event.preventDefault();if(assignmentBusy || invoiceBusy || !alive()) return;
      try {
        const amp=ampMode(), variable=$('receiveVariableAmount').checked;
        const raw=$('receiveInvoiceAmount').value.trim();
        // Text input preserves invalid input instead of the number control
        // sanitizing it to an empty (now valid amountless) value.
        const amount=variable || raw==='' || /^0+$/.test(raw)?null:optionalAmount('receiveInvoiceAmount');
        const memo=$('receiveInvoiceDescription').value;
        if(memo.length>200) throw new Error(walletText('wallet.invalid_target'));
        const payload={backend_id:backend,amount_sat:amount,memo};
        if(amp) {
          const expiry=Number($('receiveAmpExpiry').value);
          if(![3600,86400,604800,2592000,31536000].includes(expiry)) throw new Error(walletText('receive.amp_invalid_expiry'));
          Object.assign(payload,{is_amp:true,expiry});
        }
        invoiceBusy=true;updateAmpFields();$('walletDialogMessage').textContent=walletText('wallet.loading');
        const result=await appApi('/create-invoice',payload);
        if(!alive()) return;
        if(!/^ln(?:bc|tb|bcrt)/i.test(result.payment_request || '') || (amp && result.is_amp!==true)) throw new Error(walletText(amp?'receive.amp_invalid_response':'wallet.unavailable'));
        const target=$('receiveInvoiceResult');target.replaceChildren();valueBlock(target,result.payment_request,amp?'receive.amp_invoice':'receive.invoice','invoice');$('walletDialogMessage').textContent='';
        if(amp) {
          const hint=document.createElement('p');hint.className='small';label(hint,'receive.amp_hint');target.appendChild(hint);
        }
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {invoiceBusy=false;if(alive()) updateAmpFields();}
    };
    $('receiveOfferForm').onsubmit=async event=>{
      event.preventDefault();if(assignmentBusy || offerBusy || !alive()) return;
      try {
        const amount=optionalAmount('receiveOfferAmount'),description=$('receiveOfferDescription').value.trim() || 'BOLT12 Pay';
        if(description.length>(backend==='lnd-default'?200:128)) throw new Error(walletText('wallet.invalid_target'));
        offerBusy=true;$('receiveCreateOffer').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.loading');
        const result=await appApi('/create-offer',{backend_id:backend,amount,description,save_history:true});
        // History was saved by the existing offer endpoint even if this view closed.
        if(!alive()) return;
        if(!/^lno1/.test(result.offer || '')) throw new Error(walletText('wallet.unavailable'));
        const target=$('receiveNewOfferResult');target.replaceChildren();walletBadge(target,backend);
        valueBlock(target,result.offer,'receive.new_offer','offer');$('walletDialogMessage').textContent=walletText('toast.create_success');
        void window.renderHistory?.();
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {offerBusy=false;if(alive()) $('receiveCreateOffer').disabled=false;}
    };
    $('receiveBip353Form').onsubmit=async event=>{
      event.preventDefault();if(assignmentBusy || bip353Busy || $('receiveBip353Create').hidden || !alive()) return;
      try {
        const name=$('receiveBip353Name').value.trim().toLowerCase();
        const description=$('receiveBip353Description').value.trim() || 'Lightning payment';
        if(!name || description.length>$('receiveBip353Description').maxLength)
          throw new Error(walletText('wallet.invalid_target'));
        const amount_sat=optionalAmount('receiveBip353Amount');
        bip353Busy=true;$('receiveCreateBip353').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.loading');
        const published=await appApi('/alias',{backend_id:backend,name,description,amount_sat,publish_dns:true});
        if(!alive()) return;
        if(published.backend_id!==backend || published.name!==name || published.published!==true ||
           !published.bip353_address || !/^lno1/.test(published.last_offer || ''))
          throw new Error(walletText('wallet.unavailable'));
        bip353Aliases=bip353Aliases.filter(alias=>alias.name!==published.name);
        bip353Aliases.push({name:published.name,address:published.bip353_address,offer:published.last_offer,backend_id:backend});
        renderBip353Aliases();$('receiveBip353Create').open=false;
        $('walletDialogMessage').textContent=walletText('receive.bip353_created');
      }catch(error) {
        if(alive()) $('walletDialogMessage').textContent=error.message;
      }finally {bip353Busy=false;if(alive()) $('receiveCreateBip353').disabled=false;}
    };
    const renderAliases=(selected='')=>{
      const select=$('receiveAliasSelect');select.replaceChildren();
      const placeholder=document.createElement('option');placeholder.value='';label(placeholder,'receive.alias_select');select.appendChild(placeholder);
      for(const alias of aliases) {const option=document.createElement('option');option.value=alias.name;option.textContent=alias.lnurl_address;select.appendChild(option);}
      select.value=selected;$('receiveAliasControls').hidden=!aliases.length;
    };
    $('receiveAliasSelect').onchange=()=>{
      const alias=aliases.find(item=>item.name===$('receiveAliasSelect').value);
      $('receiveAliasResult').replaceChildren();
      if(alias) show('receiveAliasResult',{backend_id:alias.backend_id,available:true},[[alias.lnurl_address,'receive.lightning_address','address']]);
    };
    $('receiveAliasForm').onsubmit=async event=>{
      event.preventDefault();if(assignmentBusy || aliasBusy || !aliasAllowed || !alive()) return;
      try {
        const name=$('receiveAliasName').value.trim().toLowerCase(),description=$('receiveAliasDescription').value.trim() || 'Lightning payment';
        if(!name || description.length>200) throw new Error(walletText('wallet.invalid_target'));
        const amount_sat=optionalAmount('receiveAliasAmount');
        aliasBusy=true;$('receiveCreateAlias').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.loading');
        const result=await appApi('/alias',{backend_id:backend,kind:'lnurl',name,description,amount_sat,publish_dns:false});
        if(!alive()) return;
        if(result.backend_id!==backend || !result.lnurl_address) throw new Error(walletText('wallet.unavailable'));
        aliases=aliases.filter(alias=>alias.name!==result.name);aliases.push(result);renderAliases(result.name);$('receiveAliasSelect').onchange();
        $('walletDialogMessage').textContent=walletText('receive.alias_created');
      }catch(error) {
        if(alive()) $('walletDialogMessage').textContent=
          error.status===409 && error.key==='wallet.unavailable' ? walletText('receive.alias_conflict') : error.message;
      }
      finally {aliasBusy=false;if(alive()) $('receiveCreateAlias').disabled=false;}
    };
    for(const id of ['receiveStandardValues','receiveLnurlDefault']) $(id).textContent=walletText('wallet.loading');
    try {
      const info=await api('/receive-options?backend_id='+encodeURIComponent(backend));
      if(!alive() || info.backend_id!==backend) return;
      ampAvailable=backend==='lnd-default' && info.amp_available===true;
      updateAmpFields();
      applyInfo(info);
    }catch(error) {if(alive()) for(const id of ['receiveStandardValues','receiveLnurlDefault']) $(id).textContent=error.message;}
  }

  async function openTarget(value,amountText='') {
    if(!state.backend || targetRequest) return;
    if($('walletDialog')) {$('walletDialogMessage').textContent=walletText('wallet.scan_pending');return;}
    const backend=state.backend,epoch=state.epoch,request={};targetRequest=request;
    try {
      if(amountText && (!/^[1-9]\d*$/.test(amountText) || !Number.isSafeInteger(Number(amountText)))) throw new Error(walletText('wallet.invalid_target'));
      const result=await api('/parse-target',{backend_id:backend,target:String(value).trim(),amount_sat:amountText?Number(amountText):null});
      if(epoch!==state.epoch || result.backend_id!==backend || $('walletDialog')) return;
      if(!result.lightning) {void send(value,result.amount_sat);return;}
      const node=dialog('receive.choose_path', '<p data-i18n="receive.path_hint"></p><p id="paymentPathWallet"></p><code id="paymentPathAddress" class="receiveValue"></code><p id="paymentPathAmount"></p><div class="row"><button type="button" class="secondary" id="chooseOnchainPath" data-i18n="receive.onchain_route"></button><button type="button" class="secondary" id="chooseLightningPath" data-i18n="receive.lightning_route"></button></div>');
      const renderPath=()=>{
        $('paymentPathWallet').textContent=walletText('wallet.backend')+': '+(backend==='lnd-default'?'LND':'Phoenixd')+' · '+result.network;
        $('paymentPathAmount').textContent=walletText('receive.onchain_amount')+': '+(result.amount_sat===null?'—':result.amount_sat+' sats')+' · '+walletText('receive.lightning_amount')+': '+(result.lightning_amount_sat==null?'—':result.lightning_amount_sat+' sats');
      };
      $('paymentPathAddress').textContent=result.address;
      node.renderPath=renderPath;renderPath();
      $('chooseOnchainPath').onclick=()=>{if(epoch===state.epoch) {node.dismiss();void send(value,result.amount_sat);}};
      $('chooseLightningPath').onclick=()=>{
        if(epoch!==state.epoch) return;
        node.dismiss();
        // Selection only fills the field. A fresh Send click starts Lightning.
        const input=$('payOfferInput');input.value=result.lightning;
        $('payAmountInput').value=result.lightning_amount_sat==null && result.amount_sat!==null?String(result.amount_sat):'';
        input.dispatchEvent(new Event('input',{bubbles:true}));
        window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'warn',message:walletText('receive.review_lightning')}}));
      };
    }catch(error) {if(epoch===state.epoch) window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'error',message:error.message}}));}
    finally {if(targetRequest===request) targetRequest=null;}
  }

  async function receive() {
    const backend = state.backend, epoch = state.epoch;
    const node = dialog(backend === 'lnd-default' ? 'wallet.receive' : 'wallet.deposit',
      '<p id="walletReceiveHint" class="small"></p><div class="walletQr" id="walletReceiveQr" hidden></div><code id="walletReceiveAddress"></code><p id="walletReceiveExplorer"></p><p id="walletReceiveNetwork"></p><button type="button" class="secondary" id="walletCopyAddress" data-i18n="wallet.copy"></button><details id="walletReceivePrevious" hidden><summary data-i18n="wallet.saved_addresses"></summary><div id="walletReceiveSaved"></div></details>');
    $('walletDialogMessage').textContent = walletText('wallet.loading');
    $('walletCopyAddress').disabled = true;
    try {
      const result = await api('/receive', {backend_id:backend});
      if (epoch !== state.epoch || !node.isConnected) return;
      let displayedAddress=result.address;
      const showAddress=(address, qrData)=>{
        if(epoch!==state.epoch || !node.isConnected) return;
        displayedAddress=address;$('walletReceiveAddress').textContent=address;
        $('walletReceiveExplorer').replaceChildren(explorerLink(address,walletText('wallet.open_explorer'),result.network,'address'));
        const qr=$('walletReceiveQr');
        qr.replaceChildren();qr.hidden=true;
        if (typeof qrData!=='string' || !/^data:image\/png;base64,[A-Za-z0-9+/]+=*$/.test(qrData)) return;
        const img=document.createElement('img');
        img.alt='';img.width=240;img.height=240;
        img.onload=()=>{if(qr.firstElementChild===img) qr.hidden=false;};
        qr.appendChild(img);img.src=qrData;
      };
      showAddress(result.address,result.qr_data);
      $('walletReceiveNetwork').textContent = `${walletText('wallet.network')}: ${result.network}`;
      $('walletReceiveHint').dataset.i18n = result.kind === 'swapin' ? 'wallet.swapin_hint' : 'wallet.receive_hint';
      window.applyTranslations(node);
      $('walletDialogMessage').textContent = result.address_saved===false?walletText('wallet.watch_limit'):'';
      $('walletCopyAddress').disabled = false;
      let copying=false;
      const copyAddress = async()=> {
        if(copying) return;copying=true;
        const button=$('walletCopyAddress');button.disabled=true;
        try {await copyValue(displayedAddress);copiedToast('wallet.address_copied');if(node.isConnected) $('walletDialogMessage').textContent=walletText('wallet.copied');}
        catch (_) {if(node.isConnected) $('walletDialogMessage').textContent=walletText('wallet.copy_failed');}
        finally {copying=false;if(node.isConnected) button.disabled=false;}
      };
      $('walletCopyAddress').onclick=copyAddress;
      for(const id of ['walletReceiveAddress']) {
        const target=$(id);target.setAttribute('role','button');target.setAttribute('tabindex','0');
        target.dataset.i18nAriaLabel='wallet.copy';target.dataset.i18nTitle='wallet.copy';
        target.setAttribute('aria-label',walletText('wallet.copy'));target.setAttribute('title',walletText('wallet.copy'));
        target.onclick=copyAddress;
        target.onkeydown=event=>{if(event.key==='Enter'||event.key===' ') {event.preventDefault();void copyAddress();}};
      }
      const qrTrigger=$('walletReceiveQr');
      QrDialog.bindTrigger(qrTrigger,walletText('receive.enlarge_qr'),()=>QrDialog.open({
        image:qrTrigger.firstElementChild,value:displayedAddress,trigger:qrTrigger,
        copy:async value=>{
          try {await copyValue(value);copiedToast('wallet.address_copied');}
          catch (_) {window.dispatchEvent(new CustomEvent('lightning:toast',{detail:{type:'error',message:walletText('wallet.copy_failed')}}));}
        },
        closeLabel:walletText('wallet.close'),copyLabel:walletText('wallet.copy'),
      }));
      if(result.kind==='swapin') {
        const saved=await api('/receive-addresses?backend_id='+encodeURIComponent(backend));
        if(epoch!==state.epoch || !node.isConnected) return;
        state.watch=saved.watch;renderWatch();
        let addressRequest=0;
        const followAddress=async address=>{
          const request=++addressRequest;
          $('walletDialogMessage').textContent=walletText('wallet.loading');
          try {
            const followed=await api('/receive-addresses/live',{backend_id:backend,address});
            if(epoch!==state.epoch || !node.isConnected || request!==addressRequest) return;
            state.watch=followed.watch;renderWatch();showAddress(address,followed.qr_data);$('walletDialogMessage').textContent='';
          }catch(error) {if(epoch===state.epoch && node.isConnected && request===addressRequest) $('walletDialogMessage').textContent=error.message;}
        };
        node.renderAddresses=()=>renderAddresses($('walletReceiveSaved'),saved.watch?.addresses || [],result.network,followAddress);
        $('walletReceivePrevious').hidden=false;node.renderAddresses();
      }
    } catch(error) {if(node.isConnected) $('walletDialogMessage').textContent=error.message;}
  }
  function confirmation(intent) {
    const target = $('walletConfirmation');
    if (!target) return;
    target.replaceChildren();
    const labels = {backend_id:'wallet.backend', network:'wallet.network', address:'wallet.target',
      subtract_fee:'wallet.fee_mode', requested_amount_sat:'wallet.total_budget', amount_sat:'wallet.recipient_amount',
      fee_rate:'wallet.fee_rate',fee_sat:'wallet.fee', total_sat:'wallet.total',status:'wallet.status',txid:'wallet.txid'};
    for (const [key,label] of Object.entries(labels)) {
      if(key==='requested_amount_sat' && !intent.subtract_fee) continue;
      let value = intent[key];
      if (value === null || value === undefined) continue;
      const dt=document.createElement('dt'),dd=document.createElement('dd');
      dt.textContent=walletText(label);
      if (key.endsWith('_sat')) value=`${value} sats`;
      if (key==='backend_id') value=value==='lnd-default'?'LND':'Phoenixd';
      if (key==='fee_rate') value=`${value} sat/vB`;
      if (key==='subtract_fee') value=walletText(value?'wallet.fee_subtract':'wallet.fee_add');
      if (key==='status') value=statusText(value);
      if(key==='txid' || key==='address') dd.appendChild(explorerLink(String(value),String(value),intent.network,key==='txid'?'tx':'address'));
      else dd.textContent=String(value);
      target.append(dt,dd);
    }
    if (intent.inputs?.length) {
      const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=walletText('wallet.selected_utxos');
      for (const value of intent.inputs) {const code=document.createElement('code');code.textContent=value;dd.appendChild(code);}
      target.append(dt,dd);
    }
    $('walletSendResult').replaceChildren();
    if (intent.confirmation_status) line($('walletSendResult'),walletText('wallet.status'),
      (intent.confirmation_status==='unknown'?walletText('wallet.confirmation_unknown'):statusText(intent.confirmation_status)) + (intent.confirmations !== null && intent.confirmations !== undefined ? ` · ${intent.confirmations}` : ''));
    if(intent.status_stale) {const hint=document.createElement('p');hint.textContent=walletText('wallet.withdrawal_status_stale');$('walletSendResult').appendChild(hint);}
    $('walletFeeWarning').textContent = intent.status==='prepared' && !intent.fee_estimate_available ? walletText('wallet.fee_unavailable') : '';
    if(intent.status==='broadcast') {
      const hint=document.createElement('p');hint.className='small';hint.textContent=walletText('wallet.submitted_hint');$('walletSendResult').appendChild(hint);
    }
    $('walletConfirm').hidden = intent.status !== 'prepared';
    $('walletStatus').hidden = !['sending','unknown','broadcast'].includes(intent.status);
    $('walletNew').hidden = ['sending','unknown','prepared'].includes(intent.status);
    $('walletViewActivity').hidden = intent.status!=='broadcast' || !/^[a-f0-9]{64}$/.test(intent.txid || '');
    if (intent.error) $('walletDialogMessage').textContent=walletText(intent.error);
  }
  function rememberIntent(intent) {
    if(intent.confirmation_status==='confirmed' && !intent.status_stale && state.intent?.txid===intent.txid && state.intent.confirmation_status!=='confirmed') notifyWithdrawal(intent,'confirmed');
    state.intent=intent;
    const node=$('walletDialog');if(node) node.walletIntent=intent;
    stored('bolt12pay.wallet.intent.'+intent.backend_id, intent.token, true);
    confirmation(intent);
  }
  async function updateStatus() {
    const intent=state.intent, epoch=state.epoch, node=$('walletDialog');
    if (!intent || !node || node.walletStatusChecking) return;
    node.walletStatusChecking=true;
    const button=$('walletStatus');button.disabled=true;button.textContent=walletText('wallet.checking_status');
    $('walletDialogMessage').textContent=walletText('wallet.checking_status');
    try {
      const result=await api('/intent/'+encodeURIComponent(intent.token)+'?backend_id='+encodeURIComponent(intent.backend_id));
      if (epoch!==state.epoch || !node.isConnected || $('walletDialog')!==node || state.intent?.token!==intent.token) return;
      rememberIntent(result);$('walletDialogMessage').textContent=result.error?walletText(result.error):walletText('wallet.status_checked');
      await refresh();
    } catch(error) {if (epoch===state.epoch && node.isConnected && $('walletDialog')===node && state.intent?.token===intent.token) $('walletDialogMessage').textContent=error.message;}
    finally {
      node.walletStatusChecking=false;
      if(node.isConnected && $('walletDialog')===node) {button.disabled=false;button.textContent=walletText('wallet.check_status');}
    }
  }
  function applyOnchainTarget(value) {
    $('walletTarget').value=String(value || '').trim();
    try {
      const url=new URL($('walletTarget').value);
      if(url.protocol.toLowerCase()==='bitcoin:' && url.searchParams.has('amount')) {
        const amountText=url.searchParams.get('amount');
        $('walletAmount').value='';
        if(/^(?:0|[1-9]\d*)(?:\.\d{1,8})?$/.test(amountText)) {
          const [whole,fraction='']=amountText.split('.');
          const sats=BigInt(whole)*100000000n+BigInt(fraction.padEnd(8,'0'));
          if(sats>0n && sats<=2100000000000000n) $('walletAmount').value=String(sats);
        }
      }
    }catch(_) {/* The server validates the complete address/BIP21 before quoting. */}
    $('walletDialog')?.renderFeeMode?.();
  }
  async function send(scannedTarget=null,scannedAmount=null) {
    const backend=state.backend, epoch=state.epoch;
    const node=dialog(backend==='lnd-default'?'wallet.send':'wallet.withdraw', `
      <form id="walletSendForm">
        <div id="walletSendFields">
          <label for="walletTarget" data-i18n="wallet.target"></label><input id="walletTarget" autocomplete="off" required>
          <div class="walletTargetTools"><button type="button" class="secondary" id="walletScan" data-i18n-title="wallet.scan" data-i18n-aria-label="wallet.scan">${cameraIcon}</button>
          <button type="button" class="secondary" id="walletPaste" data-i18n-title="wallet.paste" data-i18n-aria-label="wallet.paste">${clipboardIcon}</button></div>
          <label id="walletAmountLabel" for="walletAmount" data-i18n="wallet.amount_sats"></label><input id="walletAmount" type="number" inputmode="numeric" min="1" step="1">
          <div id="walletFeeTreatment"><label class="walletFeeToggle" for="walletSubtractFee"><input id="walletSubtractFee" type="checkbox" aria-describedby="walletFeeModeHint"><span data-i18n="wallet.fee_subtract"></span></label>
            <p id="walletFeeModeHint" class="small" hidden></p></div>
          <label for="walletFeePriority" data-i18n="wallet.fee_priority"></label>
          <div class="walletFeeControls"><select id="walletFeePriority"></select><button type="button" class="secondary" id="walletFeeRefresh" data-i18n="wallet.refresh_fees"></button></div>
          <p id="walletFeeInfo" class="small" role="status"></p><p id="walletFeeRounding" class="small" data-i18n="wallet.fee_rounding" hidden></p>
          <label for="walletFeeRate" data-i18n="wallet.fee_rate"></label><input id="walletFeeRate" type="number" inputmode="numeric" min="1" max="10000" step="1" required>
          <div id="walletCoinControl"><label for="walletCoins" data-i18n="wallet.coin_control"></label>
            <select id="walletCoins"><option value="auto" data-i18n="wallet.automatic"></option><option value="manual" data-i18n="wallet.manual"></option></select>
            <div class="walletUtxos" id="walletUtxos" hidden></div>
          </div>
          <button type="submit" id="walletPreview" data-i18n="wallet.preview"></button>
        </div>
      </form>
      <dl id="walletConfirmation"></dl><p id="walletFeeWarning" class="walletWarning"></p><div id="walletSendResult" class="small"></div>
      <div class="row"><button type="button" id="walletConfirm" data-i18n="wallet.confirm" hidden></button>
        <button type="button" class="secondary" id="walletStatus" data-i18n="wallet.check_status" hidden></button>
        <button type="button" class="secondary" id="walletViewActivity" data-i18n="wallet.view_activity" hidden></button>
        <button type="button" class="secondary" id="walletNew" data-i18n="wallet.new_payment" hidden></button></div>`);
    $('walletCoinControl').hidden=backend!=='lnd-default';
    $('walletSubtractFee').checked=false;
    const renderFeeMode=()=>{
      let fixedAmount=false;
      try {const target=$('walletTarget').value.trim();fixedAmount=target.toLowerCase().startsWith('bitcoin:')&&new URL(target).searchParams.has('amount');}catch(_){}
      const control=$('walletSubtractFee');
      $('walletFeeTreatment').hidden=backend!=='lnd-default';
      control.disabled=backend!=='lnd-default'||fixedAmount;
      if(control.disabled) control.checked=false;
      const subtract=control.checked;
      const label=$('walletAmountLabel');label.dataset.i18n=subtract?'wallet.total_budget_sats':'wallet.amount_sats';label.textContent=walletText(label.dataset.i18n);
      $('walletFeeModeHint').hidden=!subtract&&!fixedAmount;
      $('walletFeeModeHint').textContent=walletText(backend!=='lnd-default'?'wallet.fee_subtraction_unavailable':fixedAmount?'wallet.fee_subtraction_bip21':subtract?'wallet.fee_subtract_hint':'wallet.fee_add_hint');
    };
    $('walletSubtractFee').onchange=renderFeeMode;
    $('walletTarget').oninput=renderFeeMode;
    node.renderFeeMode=renderFeeMode;renderFeeMode();
    if(scannedTarget) applyOnchainTarget(scannedTarget);
    if(scannedAmount!==null) $('walletAmount').value=String(scannedAmount);
    $('walletPaste').onclick=async()=>{
      const button=$('walletPaste');if(button.disabled || state.busy) return;button.disabled=true;
      try {
        const value=(await navigator.clipboard.readText()).trim();
        if(epoch!==state.epoch || !node.isConnected || $('walletDialog')!==node || $('walletSendFields').hidden || state.busy) return;
        if(!value) {$('walletDialogMessage').textContent=walletText('wallet.paste_empty');return;}
        if(value.length>2048) {$('walletDialogMessage').textContent=walletText('wallet.invalid_target');return;}
        applyOnchainTarget(value);$('walletDialogMessage').textContent='';
      }catch(_) {if(epoch===state.epoch && node.isConnected && $('walletDialog')===node) {$('walletDialogMessage').textContent=walletText('wallet.paste_failed');$('walletTarget').focus();}}
      finally {if(node.isConnected) button.disabled=false;}
    };
    let feeChoice='medium',feeQuote=null,feeLoading=false,feeError=null,feeRequest=0;
    const priorities={fast:'wallet.fee_fast',medium:'wallet.fee_medium',slow:'wallet.fee_slow',economy:'wallet.fee_economy',manual:'wallet.fee_manual'};
    const renderFees=()=>{
      if(!node.isConnected) return;
      const select=$('walletFeePriority');
      select.replaceChildren(...Object.entries(priorities).map(([value,key])=>{
        const option=document.createElement('option');option.value=value;option.textContent=walletText(key);
        const rate=feeQuote?.rates[value];
        if(rate) option.textContent+=' · '+new Intl.NumberFormat(language(),{maximumFractionDigits:3}).format(Number(rate.rate))+' sat/vB';
        option.disabled=value!=='manual'&&!rate;return option;
      }));
      select.value=feeChoice;$('walletFeeRefresh').disabled=feeLoading || !explorerEnabled();
      let info=feeLoading?walletText('wallet.fee_loading'):feeError?walletText(feeError):'';
      if(!feeLoading && !feeError && feeQuote) {
        info=walletText('wallet.fee_quote_info',{source:new URL(feeQuote.source).host,time:new Date(feeQuote.fetched_at*1000).toLocaleTimeString(language())});
        if(feeQuote.minimum_rate) info+=' · '+walletText('wallet.fee_minimum',{rate:new Intl.NumberFormat(language(),{maximumFractionDigits:3}).format(Number(feeQuote.minimum_rate))});
      }
      $('walletFeeInfo').textContent=info;
      $('walletFeeRounding').hidden=!feeQuote || !Object.values(feeQuote.rates).some(rate=>Number(rate.rate)!==rate.fee_rate);
    };
    const loadFees=async(refresh=false)=>{
      if(feeLoading || state.busy || $('walletSendFields').hidden) return;
      const network=activeNetwork(),request=++feeRequest;
      if(!explorerEnabled()) {feeQuote=null;feeError='wallet.explorer_disabled';feeChoice='manual';renderFees();return;}
      if(!network) {feeError='wallet.fee_suggestions_unavailable';feeChoice='manual';renderFees();return;}
      feeLoading=true;feeError=null;renderFees();
      try {
        const override=explorerOverride(network);
        let source=null;
        if(override) {try {source=normalizedExplorer(override);} catch(_) {const error=new Error();error.key='wallet.fee_source_invalid';throw error;}}
        const result=await api('/fees',{backend_id:backend,explorer_url:source,refresh});
        if(epoch!==state.epoch || request!==feeRequest || !node.isConnected || network!==activeNetwork() || result.network!==network || result.backend_id!==backend) return;
        feeQuote=result;
        if(feeChoice!=='manual' && !state.busy && !$('walletSendFields').hidden) $('walletFeeRate').value=String(feeQuote.rates[feeChoice].fee_rate);
      }catch(error) {
        if(epoch!==state.epoch || request!==feeRequest || !node.isConnected) return;
        feeQuote=null;feeError=error.key || 'wallet.fee_suggestions_unavailable';feeChoice='manual';
      }finally {
        if(epoch===state.epoch && request===feeRequest && node.isConnected) {feeLoading=false;renderFees();}
      }
    };
    $('walletFeePriority').onchange=()=>{
      feeChoice=$('walletFeePriority').value;
      if(feeChoice!=='manual' && feeQuote?.rates[feeChoice]) $('walletFeeRate').value=String(feeQuote.rates[feeChoice].fee_rate);
      renderFees();
    };
    $('walletFeeRate').oninput=()=>{feeChoice='manual';renderFees();};
    $('walletFeeRefresh').onclick=()=>loadFees(true);
    node.renderFeeSuggestions=renderFees;
    node.explorerChanged=()=>{feeRequest++;feeLoading=false;feeQuote=null;feeError=null;void loadFees();};
    node.refreshFeeSuggestions=()=>{if(node.open && !feeLoading && (!feeQuote || Date.now()/1000-feeQuote.fetched_at>=60)) void loadFees();};
    renderFees();
    // The scanner overlays the dialog; keep form values and its element intact.
    $('walletScan').onclick=()=>{node.dataset.scanning='true';node.close();window.dispatchEvent(new Event('wallet:scan'));};
    $('walletCoins').onchange=async()=> {
      const list=$('walletUtxos');list.hidden=$('walletCoins').value!=='manual';
      if (list.hidden) return;
      list.replaceChildren();list.textContent=walletText('wallet.loading');
      try {
        const result=await api('/utxos?backend_id='+encodeURIComponent(backend));
        if(epoch!==state.epoch || !node.isConnected) return;
        list.replaceChildren();
        if(!result.items.length) list.textContent=walletText('wallet.no_utxos');
        for(const item of result.items) {
          const label=document.createElement('label');label.className='walletUtxo';
          const checkbox=document.createElement('input');checkbox.type='checkbox';checkbox.value=item.outpoint;checkbox.disabled=item.locked;
          const span=document.createElement('span'),code=document.createElement('code');
          const exactAmount = `${item.amount_sat} sats`;
          span.textContent=[exactAmount, walletText('wallet.confirmations', {count:item.confirmations}), item.locked?walletText('wallet.locked'):''].filter(Boolean).join(' · ');
          code.textContent=item.outpoint;span.appendChild(code);label.append(checkbox,span);list.appendChild(label);
        }
      }catch(error){if(node.isConnected) list.textContent=error.message;}
    };
    let requestId=stored('bolt12pay.wallet.request.'+backend,undefined,true) || crypto.randomUUID();
    stored('bolt12pay.wallet.request.'+backend,requestId,true);
    $('walletSendForm').onsubmit=async event=> {
      event.preventDefault();if(state.busy) return;
      state.busy=true;$('walletPreview').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.loading');
      try {
        renderFeeMode();
        const amountText=$('walletAmount').value.trim(),rate=$('walletFeeRate').value.trim();
        if((amountText && !/^\d+$/.test(amountText)) || !/^\d+$/.test(rate)) throw new Error(walletText('wallet.invalid_target'));
        const result=await api('/prepare', {backend_id:backend,request_id:requestId,target:$('walletTarget').value.trim(),
          amount_sat:amountText?Number(amountText):null,fee_rate:Number(rate),subtract_fee:$('walletSubtractFee').checked,
          utxos:backend==='lnd-default' && $('walletCoins').value==='manual'
            ? Array.from($('walletUtxos').querySelectorAll('input:checked')).map(el=>el.value):null});
        if(epoch!==state.epoch || !node.isConnected) return;
        $('walletDialogMessage').textContent='';$('walletSendFields').hidden=true;rememberIntent(result);
      }catch(error){if(node.isConnected) $('walletDialogMessage').textContent=error.message;}
      finally{if(epoch===state.epoch) state.busy=false;if(node.isConnected) $('walletPreview').disabled=false;}
    };
    $('walletConfirm').onclick=async()=> {
      if(state.busy || !state.intent) return;
      const intent=state.intent;
      state.busy=true;$('walletConfirm').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.submitting');
      try {
        const result=await api('/confirm',{backend_id:backend,token:intent.token});
        if(epoch!==state.epoch || !node.isConnected) return;
        $('walletDialogMessage').textContent='';rememberIntent(result);if(result.status==='broadcast') notifyWithdrawal(result,'accepted');void updateStatus();
      }catch(error) {
        if(node.isConnected) {$('walletDialogMessage').textContent=error.message;$('walletConfirm').hidden=true;$('walletStatus').hidden=false;}
      }finally{if(epoch===state.epoch) state.busy=false;if(node.isConnected) $('walletConfirm').disabled=false;}
    };
    $('walletStatus').onclick=updateStatus;
    $('walletViewActivity').onclick=async()=>{
      const intent=node.walletIntent;
      if(state.busy || !intent?.txid || !node.isConnected) return;
      node.dismiss();
      setActivityBackend(backend);
      renderActivity();
      const section=$('onchainActivitySection');section.open=true;
      await activity(true);
      if(epoch!==state.epoch || state.backend!==backend ||
         viewedBackend()!==backend || !section.open) return;
      const details=state.activity?.backend_id===backend && state.activity.network===intent.network
        ?Array.from($('walletActivityList').querySelectorAll('details[data-wallet-txid]')).find(el=>el.dataset.walletTxid===intent.txid):null;
      if(details) {
        details.open=true;details.setAttribute('tabindex','-1');details.focus({preventScroll:true});
        details.scrollIntoView({block:'center',behavior:'smooth'});
      }else {
        $('walletActivityHint').textContent+=' '+walletText('wallet.activity_not_yet_visible');
        section.scrollIntoView({block:'start',behavior:'smooth'});
      }
    };
    $('walletNew').onclick=()=>{stored('bolt12pay.wallet.intent.'+backend,null,true);stored('bolt12pay.wallet.request.'+backend,null,true);state.intent=null;node.dismiss();void send(scannedTarget);};
    let token=scannedTarget?null:stored('bolt12pay.wallet.intent.'+backend,undefined,true);
    try {
      const pending=await api('/intents?backend_id='+encodeURIComponent(backend));
      if(epoch!==state.epoch || !node.isConnected) return;
      if(pending.items.length) token=pending.items[0].token;
    }catch(error){if(node.isConnected) $('walletDialogMessage').textContent=error.message;}
    if(token) {
      $('walletSendFields').hidden=true;
      state.intent={token,backend_id:backend,status:'unknown'};
      $('walletStatus').hidden=false;
      await updateStatus();
      if(scannedTarget && node.isConnected) $('walletDialogMessage').textContent=walletText('wallet.scan_pending');
    } else {
      if(scannedTarget) {
        stored('bolt12pay.wallet.intent.'+backend,null,true);
        stored('bolt12pay.wallet.request.'+backend,null,true);
        state.intent=null;
      }
      void loadFees();
    }
  }
  function activityWalletIds() {
    return Array.from(new Set([
      ...(window.LightningBackend?.activityWallets || []),
      state.backend
    ].filter(Boolean)));
  }

  function viewedBackend() {
    return activityBackend || state.backend;
  }

  function activityExportMessage(key=null) {
    const status=$('walletActivityExportStatus');
    if(!status) return;

    status.hidden=!key;
    status.textContent=key?walletText(key):'';

    if(key) status.dataset.i18n=key;
    else delete status.dataset.i18n;
  }

  function resetActivityExport() {
    activityExportRequest=null;
    const button=$('walletActivityExportDownload');
    if(button) button.disabled=false;
    activityExportMessage();
  }

  async function exportActivity(event) {
    event.preventDefault();

    const backend=viewedBackend();
    if(!backend || !activityWalletIds().includes(backend) ||
       activityExportRequest) return;

    const from=$('walletActivityExportFrom').value;
    const through=$('walletActivityExportTo').value;
    const params=new URLSearchParams({backend_id:backend,currency:state.currency,provider:state.provider});

    // Dates represent the user's local calendar days,
    // including daylight-saving transitions.
    function dayStart(value,nextDay=false) {
      const date=new Date(value+'T00:00:00');
      if(nextDay) date.setDate(date.getDate()+1);
      return Math.floor(date.getTime()/1000);
    }

    const since=from?dayStart(from):null;
    const before=through?dayStart(through,true):null;

    if((from && !Number.isFinite(since)) ||
       (through && !Number.isFinite(before)) ||
       (since!==null && before!==null && since>=before)) {
      activityExportMessage('wallet.invalid_target');
      return;
    }

    if(since!==null) params.set('since',String(since));
    if(before!==null) params.set('before',String(before));

    const request={backend,epoch:state.epoch};
    activityExportRequest=request;

    const current=()=>activityExportRequest===request &&
      state.epoch===request.epoch &&
      viewedBackend()===backend;

    const button=$('walletActivityExportDownload');
    button.disabled=true;
    activityExportMessage('wallet.loading');

    try {
      const response=await fetch(
        '/api/wallet/activity/export.csv?'+params.toString(),
        {credentials:'same-origin',cache:'no-store'}
      );

      if(!response.ok ||
         !response.headers.get('content-type')?.includes('text/csv')) {
        throw new Error('Export unavailable');
      }

      const blob=await response.blob();
      if(!current()) return;

      const url=URL.createObjectURL(blob);
      const link=document.createElement('a');
      link.href=url;
      link.download='bolt12-pay-onchain-'+
        (backend==='lnd-default'?'lnd':'phoenixd')+'.csv';

      document.body.appendChild(link);

      try {link.click();}
      finally {
        link.remove();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
      }

      const partial=response.headers.get(
        'X-Wallet-History-Partial'
      )==='1';

      const omitted=Number(response.headers.get(
        'X-Wallet-History-Unknown-Dates'
      ))>0;

      activityExportMessage(
        partial || omitted?'wallet.export_partial':null
      );

    }catch(_) {
      if(current()) activityExportMessage('wallet.export_failed');
    }finally {
      if(current()) {
        activityExportRequest=null;
        button.disabled=false;
      }
    }
  }

  function setActivityBackend(id) {
    if(!activityWalletIds().includes(id) ||
       id===viewedBackend()) return false;

    resetActivityExport();
    activityBackend=id;
    activityFocus=null;

    const cached=id!==state.backend
      ? viewedActivityCache.get(id)
      : null;

    // A cached history is immediately useful for reading,
    // but not for transaction acceleration or explorer actions.
    viewedActivity=cached?{
      ...cached,
      explorer:null,
      view_cache_pending:true,
      items:cached.items.map(item=>({...item,status_stale:true}))
    }:null;

    viewedActivityError=null;
    $('walletActivityList').replaceChildren();
    return true;
  }

  function renderActivityControls() {
    const picker=$('walletActivityBackendPicker');
    if(!picker) return;

    const ids=activityWalletIds();
    const phoenix=ids.find(id=>id!=='lnd-default');
    const selected=viewedBackend();
    const other=selected!==state.backend;

    picker.hidden=!(ids.includes('lnd-default') && phoenix);

    $('walletActivityLnd').setAttribute(
      'aria-pressed',String(selected==='lnd-default'));

    $('walletActivityPhoenix').setAttribute(
      'aria-pressed',String(Boolean(phoenix && selected===phoenix)));

    $('walletActivityActiveTools').hidden=other;
    $('walletActivityOtherHint').hidden=!other;
  }

  function refreshViewedActivity(force=false) {
    const backend=viewedBackend();

    if(!backend || backend===state.backend ||
       !$('onchainActivitySection').open) {
      return Promise.resolve();
    }

    const focus=activityFocus;
    if(viewedActivityRequest?.backend===backend && viewedActivityRequest.focus===focus) {
      return viewedActivityRequest.promise;
    }

    const request={backend,epoch:state.epoch,focus};
    viewedActivityRequest=request;
    viewedActivityError=null;

    const valid=()=>viewedActivityRequest===request &&
      request.epoch===state.epoch &&
      activityWalletIds().includes(backend);

    const current=()=>valid() && viewedBackend()===backend && activityFocus===focus;

    request.promise=(async()=>{
      try {
        const result=await api(activityPath(backend,force,focus));

        if(!valid()) return;

        if(result.backend_id!==backend ||
           !Array.isArray(result.items)) {
          throw new Error(walletText('wallet.unavailable'));
        }

        if(!focus) viewedActivityCache.set(backend,result);

        if(current()) {
          viewedActivity=result;
          renderActivity();
        }
      }catch(error) {
        if(valid()) viewedActivityCache.delete(backend);

        if(current()) {
          viewedActivity=null;
          viewedActivityError=error.key || 'wallet.unavailable';
          renderActivity();
        }
      }finally {
        if(viewedActivityRequest===request) {
          viewedActivityRequest=null;
        }
      }
    })();

    return request.promise;
  }

  function chooseActivityBackend(id) {
    if(!activityWalletIds().includes(id)) {
      return Promise.resolve();
    }

    setActivityBackend(id);
    renderActivity();

    return id===state.backend
      ? activity(id!=='lnd-default')
      : refreshViewedActivity(id!=='lnd-default');
  }

  function activityPath(backend,force,focus) {
    const params=new URLSearchParams({backend_id:backend});
    if(force) params.set('refresh','true');
    if(focus) params.set('focus_txid',focus);
    return '/activity?'+params;
  }

  function activity(force=false) {
    if(!state.backend || state.explorerBusy) return Promise.resolve();
    const epoch=state.epoch, backend=state.backend;
    const focus=viewedBackend()===backend ? activityFocus : null;
    if(activityRequest?.epoch===epoch) {
      if(force && !activityRequest.force || activityRequest.sequence!==state.activitySequence) activityRequest.repeat=true;
      if(activityRequest.focus!==focus) activityRequest.refocus=true;
      return activityRequest.promise;
    }
    const request={epoch,sequence:++state.activitySequence,repeat:false,force,focus};activityRequest=request;
    const current=()=>epoch===state.epoch && request.sequence===state.activitySequence &&
      focus===(viewedBackend()===backend ? activityFocus : null);
    request.promise=(async()=>{
      try {
        const result=await api(activityPath(backend,force,focus));
        if(current() && result.backend_id===backend) {
          for(const item of result.items || []) if(item.kind==='splice_out' && item.status==='confirmed' && !item.status_stale &&
            state.activity?.items.some(previous=>previous.txid===item.txid && previous.status!=='confirmed')) notifyWithdrawal(item,'confirmed');
          state.activity=result;state.watch=result.watch || null;renderActivity();renderExplorerSettings();renderPendingReceipts();
          void notifySplices(result.splice_events,epoch);
        }
      }catch(error){if(current() &&
        viewedBackend()===state.backend)
          $('walletActivityList').textContent=error.message;}
      finally {if(activityRequest===request) activityRequest=null;}
      if((request.repeat || request.refocus) && epoch===state.epoch) await activity(request.repeat);
    })();
    return request.promise;
  }
  function renderAddresses(target,addresses,network,onSelect=null) {
    target.replaceChildren();
    for(const saved of addresses) {
      const row=document.createElement('div');row.className='walletSavedAddress';
      const code=document.createElement('code');code.appendChild(explorerLink(saved.address,saved.address,network,'address'));row.appendChild(code);
      if(saved.origin==='manual') {const note=document.createElement('span');note.className='small';note.textContent=walletText('wallet.watch_manual');row.appendChild(note);}
      if(onSelect) {const show=document.createElement('button');show.type='button';show.className='secondary';show.textContent=walletText('wallet.watch_show');show.onclick=()=>onSelect(saved.address);row.appendChild(show);}
      else {const remove=document.createElement('button');remove.type='button';remove.className='secondary';remove.textContent=walletText('wallet.watch_forget');remove.onclick=()=>forgetAddress(saved.address);row.appendChild(remove);}
      const copy=document.createElement('button');copy.type='button';copy.className='secondary';copy.textContent=walletText('wallet.copy');
      const notice=document.createElement('span');notice.className='small';notice.setAttribute('role','status');
      copy.onclick=async()=>{
        copy.disabled=true;
        try {await copyValue(saved.address);copiedToast('wallet.address_copied');notice.textContent=walletText('wallet.copied');}
        catch(_) {notice.textContent=walletText('wallet.copy_failed');}
        finally {copy.disabled=false;}
      };
      row.append(copy,notice);
      target.appendChild(row);
    }
  }
  function renderWatch() {
    const panel=$('walletDepositWatch');panel.hidden=!state.backend || state.backend==='lnd-default';
    renderCertificateGuidance();
    if(panel.hidden) return;
    const watch=state.watch;
    $('walletWatchAdd').disabled=state.watchBusy;
    $('walletWatchSource').textContent=watch?.source?walletText('wallet.watch_source',{source:watch.source}):'';
    const status=[];
    if(state.explorer?.configured && !explorerEnabled()) status.push(walletText('wallet.explorer_disabled'));
    if(state.watchError) status.push(walletText(state.watchError));
    if(watch?.error) status.push(walletText(watch.error==='certificate'?'wallet.watch_certificate_error':'wallet.watch_unavailable'));
    if(watch?.partial) status.push(walletText('wallet.watch_partial'));
    if(watch?.live_connected) status.push(walletText('wallet.watch_live_connected'));
    else if(watch?.live_error && !watch?.error) status.push(walletText(watch.live_error==='certificate'?'wallet.watch_certificate_error':'wallet.watch_live_unavailable'));
    if(watch?.checked_at) status.push(walletText('wallet.watch_checked',{time:new Date(watch.checked_at*1000).toLocaleString(language())}));
    $('walletWatchStatus').textContent=status.join(' · ');
    renderAddresses($('walletWatchAddresses'),watch?.addresses || [],activeNetwork());
  }
  function adoptExplorer(preferences) {
    const previous=state.explorer;
    state.explorer=preferences;
    const changed=previous && (previous.source!==preferences.source || previous.enabled!==preferences.enabled || previous.ca_fingerprint!==preferences.ca_fingerprint);
    if(changed) {
      state.activitySequence++;
      if(state.backend!=='lnd-default' && previous.source!==preferences.source) {state.activity=null;state.watch=null;}
      $('walletDialog')?.explorerChanged?.();
    }
  }
  async function configureExplorer({enabled,source,initialize=false}) {
    if(!state.backend || state.explorerBusy) return;
    const backend=state.backend,epoch=state.epoch,network=activeNetwork();
    const notice=$('walletExplorerMessage');
    state.explorerBusy=true;state.explorerSequence++;state.activitySequence++;renderExplorerSettings();
    try {
      const result=await api('/explorer',{backend_id:backend,enabled,explorer_url:source,initialize});
      if(epoch!==state.epoch || network!==activeNetwork()) return;
      adoptExplorer(result.explorer);state.watch=result.watch;
      state.explorerOverrides.set(network,result.explorer.source);
      stored('bolt12pay.wallet.explorer_url.'+network,result.explorer.source);
      renderExplorerSettings();renderActivity();renderPendingReceipts();
      if(state.intent) {$('walletSendResult').replaceChildren();confirmation(state.intent);}
      if(!initialize) {notice.dataset.i18n='wallet.explorer_saved';notice.textContent=walletText(notice.dataset.i18n);}
    }catch(error) {
      if(epoch===state.epoch) {notice.dataset.i18n=error.key || 'wallet.unavailable';notice.textContent=error.message;}
    }finally {
      if(epoch===state.epoch) {state.explorerBusy=false;renderExplorerSettings();renderWatch();}
    }
    if(epoch===state.epoch && network===activeNetwork()) await activity(true);
  }
  async function saveExplorer(event) {
    event.preventDefault();if(!activeNetwork() || state.explorerBusy) return;
    const value=$('walletExplorerUrl').value.trim();
    let source;
    try {source=value?normalizedExplorer(value):null;}
    catch(_) {const notice=$('walletExplorerMessage');notice.dataset.i18n='wallet.explorer_invalid';notice.textContent=walletText(notice.dataset.i18n);return;}
    await configureExplorer({enabled:explorerEnabled(),source});
  }
  async function saveExplorerCertificate(remove=false) {
    if(!state.backend || state.explorerBusy || !state.explorer?.configured) return;
    const backend=state.backend,epoch=state.epoch,source=state.explorer.source,network=activeNetwork();
    const notice=$('walletExplorerCaMessage'),file=$('walletExplorerCaFile').files?.[0];
    state.explorerBusy=true;state.explorerSequence++;state.activitySequence++;renderExplorerSettings();
    try {
      if(!remove && (!file || file.size>32768)) throw new Error(walletText('wallet.ca_invalid'));
      const certificate=remove?null:await file.text();
      if(epoch!==state.epoch || source!==state.explorer?.source || network!==activeNetwork()) return;
      const result=await api('/explorer-certificate',{backend_id:backend,source,certificate});
      if(epoch!==state.epoch || source!==state.explorer?.source || network!==activeNetwork()) return;
      adoptExplorer(result.explorer);state.watch=result.watch;
      $('walletExplorerCaFile').value='';
      notice.dataset.i18n=remove?'wallet.ca_removed':'wallet.ca_saved';notice.textContent=walletText(notice.dataset.i18n);
      renderActivity();renderPendingReceipts();
    }catch(error) {if(epoch===state.epoch) {notice.textContent=error.message;delete notice.dataset.i18n;}}
    finally {if(epoch===state.epoch) {state.explorerBusy=false;renderExplorerSettings();}}
    if(epoch===state.epoch && source===state.explorer?.source && network===activeNetwork()) await activity(true);
  }
  async function importAddress(event) {
    event.preventDefault();if(!state.backend || state.watchBusy) return;
    const backend=state.backend,epoch=state.epoch,address=$('walletWatchAddress').value.trim();
    state.watchBusy=true;state.watchError=null;state.activitySequence++;renderWatch();
    try {
      const result=await api('/receive-addresses',{backend_id:backend,address});
      if(epoch!==state.epoch) return;
      state.watch=result.watch;$('walletWatchAddress').value='';renderWatch();void activity();
    }catch(error){if(epoch===state.epoch) {state.watchError=error.key || 'wallet.unavailable';renderWatch();}}
    finally {if(epoch===state.epoch) {state.watchBusy=false;$('walletWatchAdd').disabled=false;}}
  }
  async function forgetAddress(address) {
    if(state.watchBusy) return;
    const backend=state.backend,epoch=state.epoch;state.watchBusy=true;state.watchError=null;state.activitySequence++;renderWatch();
    try {
      const result=await api('/receive-addresses/remove',{backend_id:backend,address});
      if(epoch!==state.epoch) return;
      state.watch=result.watch;renderWatch();void activity();
    }catch(error){if(epoch===state.epoch) {state.watchError=error.key || 'wallet.unavailable';renderWatch();}}
    finally {if(epoch===state.epoch) {state.watchBusy=false;$('walletWatchAdd').disabled=false;}}
  }
  function isSpliceIn(item) {
    return item.kind === 'swapin_deposit' && !item.splice?.stale
      && ['pending', 'confirmed'].includes(item.splice?.stage);
  }

  function spliceTransferIcon(incoming) {
      const icon = document.createElement('span');
      icon.className = 'walletTransferIcon';
      icon.setAttribute('aria-hidden', 'true');
      const bolt = '<svg class="walletTransferLightning" viewBox="0 0 16 16" fill="currentColor"><path d="M9 0 2 9h5l-1 7 8-10H9z"/></svg>';
      const chain = '<span class="walletChainMark walletTransferOnchain"></span>';
      icon.innerHTML = incoming ? chain + '→' + bolt : bolt + '→' + chain;
    return icon;
  }

  let otherLightningActivity=null;
  let otherLightningRequest=null;

  function phoenixHistoryBackend() {
    return activityWalletIds().find(id=>id.startsWith('phoenixd-'));
  }

  function refreshOtherLightningTransfers(force=false) {
    if(window.Bolt12CombinedActivity) return Promise.resolve();
    const backend=phoenixHistoryBackend();
    if(!backend || backend===state.backend ||
       !$('txHistorySection')?.open ||
       $('txHistoryWallet')?.value==='lnd') return Promise.resolve();

    if(otherLightningRequest?.backend===backend &&
       otherLightningRequest.epoch===state.epoch)
      return otherLightningRequest.promise;

    const request={backend,epoch:state.epoch};
    otherLightningRequest=request;

    const valid=()=>otherLightningRequest===request &&
      request.epoch===state.epoch &&
      phoenixHistoryBackend()===backend;

    request.promise=(async()=>{
      try {
        const result=await api('/activity?backend_id='+
          encodeURIComponent(backend)+(force?'&refresh=true':''));
        if(valid() && result.backend_id===backend &&
           Array.isArray(result.items)) {
          otherLightningActivity=result;
          renderLightningTransfers();
        }
      } catch(_) {
        if(valid()) {
          otherLightningActivity=null;
          renderLightningTransfers();
        }
      } finally {
        if(otherLightningRequest===request)
          otherLightningRequest=null;
      }
    })();
    return request.promise;
  }

  function renderLightningTransferRow(item,result) {
    const incoming = isSpliceIn(item);
    const row = document.createElement('div');
    row.className = 'historyItem walletLightningTransfer';
    row.dataset.walletTransfer=item.txid;
    row.historyTimestamp =
      Number.isFinite(Number(item.timestamp))
        ? Number(item.timestamp)*1000 : 0;
    const icon = spliceTransferIcon(incoming);
    const content = document.createElement('div');
    content.className = 'walletTransferContent';
    const heading = document.createElement('strong');
    heading.textContent = (incoming ? '↓ ' : '↑ ') + amount(item.amount_sat);
    const label = document.createElement('span');
    const status = incoming
      ? walletText(item.splice.stage === 'confirmed' ? 'wallet.splice_confirmed' : 'wallet.splice_pending')
      : statusText(item.status);
    label.textContent = [walletText(incoming ? 'wallet.splice_in_transfer' : 'wallet.splice_out_transfer'),
      walletText('backend.name_phoenixd'), status].join(' · ');
    content.append(heading, label);
    if (item.timestamp) {
      const date = new Date(item.timestamp * 1000);
      const time = document.createElement('time');
      time.dateTime = date.toISOString();
      time.textContent = date.toLocaleString(language());
      content.append(time);
    }
    if (!incoming && (item.amount_basis === 'recipient' || item.fee_sat != null)) {
      const info = document.createElement('span');
      info.textContent = item.amount_basis === 'recipient'
        ? walletText('wallet.recipient_fee_unknown') : walletText('wallet.fee') + ': ' + amount(item.fee_sat);
      content.append(info);
    }
    content.append(explorerLink(item.txid,String(item.txid).slice(0,12)+'…'+String(item.txid).slice(-8),result.network));
    const more=document.createElement('button');more.type='button';more.className='secondary';more.textContent=walletText('wallet.activity');
    more.onclick = async () => {
      const backend=result.backend_id, epoch=state.epoch;
      if(!activityWalletIds().includes(backend) || !/^[a-f0-9]{64}$/.test(item.txid)) return;
      setActivityBackend(backend);
      activityFocus=item.txid;
      const section = $('onchainActivitySection');
      section.open = true;
      renderActivity();
      if(backend===state.backend) await activity();
      else await refreshViewedActivity();
      if(epoch!==state.epoch || !section.open || viewedBackend()!==backend || activityFocus!==item.txid) return;
      const details = Array.from($('walletActivityList').querySelectorAll('details[data-wallet-txid]'))
        .find(el => el.dataset.walletTxid === item.txid);
      if (details) details.open = true;
      (details || section).scrollIntoView({block: 'nearest'});
    };
    row.append(icon, content, more);
    return row;
  }

  function renderLightningTransfer(entry) {
    if(entry.type!=='transfer' || !entry.onchain ||
       String(entry.onchain.txid).toLowerCase()!==entry.onchain_txid)
      return null;

    return renderLightningTransferRow(entry.onchain,{
      backend_id:entry.backend_id,
      network:entry.network
    });
  }

  function renderLightningTransfers() {
    if(window.Bolt12CombinedActivity) return;
    const target=$('walletLightningTransfers');if(!target) return;
    target.replaceChildren();target.hidden=true;
    const rows=[];
    const publish=()=>{
      if(typeof window.mergeWalletLightningTransfers==='function') {
        window.mergeWalletLightningTransfers(rows);
      } else if(rows.length) {
        target.hidden=false;
        target.append(...rows);
      }
    };
    const backend=phoenixHistoryBackend();
    const filter=$('txHistoryWallet')?.value;
    const result=backend===state.backend
      ? state.activity : otherLightningActivity;
    if(!backend || !result || result.backend_id!==backend ||
       filter==='lnd') {publish();return;}
    const query=($('txHistorySearchInput')?.value || '').trim().toLowerCase();
    const items=result.items.filter(item=>(item.kind==='splice_out' || isSpliceIn(item)) && (!query ||
      [item.txid,item.amount_sat,item.recipient_amount_sat,...(item.outputs || []).map(output=>output.address)].join(' ').toLowerCase().includes(query)));
    if(!items.length) {publish();return;}
    for(const item of items) {
      rows.push(renderLightningTransferRow(item,result));
    }
    publish();
  }
  async function accelerate(item,result) {
    if($('walletDialog') || state.busy) return;
    const backend=result.backend_id,epoch=state.epoch;

    if(!backend || !activityWalletIds().includes(backend) ||
       viewedBackend()!==backend) return;

    const otherWallet=backend!==state.backend;
    const feeNetwork=()=>otherWallet?result.network:activeNetwork();

    const bumpExplorerEnabled=()=>otherWallet
      ? result.explorer?.enabled===true
      : explorerEnabled();

    const bumpExplorerOverride=network=>{
      if(!otherWallet) return explorerOverride(network);

      const preferences=result.explorer;
      if(!preferences || result.network!==network) return null;

      if(preferences.configured || preferences.legacy) {
        return preferences.source;
      }

      return state.explorerOverrides.get(network) ||
        stored('bolt12pay.wallet.explorer_url.'+network) ||
        preferences.source || null;
    };

    const refreshAccelerationActivity=()=>{
      if(otherWallet) {
        viewedActivityRequest=null;
        void refreshViewedActivity(true);
      }else {
        void activity(true);
      }
    };
    const node=dialog('wallet.bump_title',`
      <p id="walletBumpWallet" class="small"></p>
      <p id="walletBumpScope" class="small"></p>
      <form id="walletBumpForm"><div id="walletBumpFields">
        <div id="walletBumpOutputGroup"><label for="walletBumpOutput" data-i18n="wallet.bump_output"></label><select id="walletBumpOutput"></select></div>
        <label id="walletBumpFeeLabel" data-i18n="wallet.fee_priority"></label>
        <div id="walletBumpFeeOptions" class="walletFeeOptions" role="group" aria-labelledby="walletBumpFeeLabel"></div>
        <button id="walletBumpFeeRefresh" type="button" class="secondary" data-i18n="wallet.refresh_fees"></button>
        <p id="walletBumpFeeInfo" class="small" role="status"></p>
        <p id="walletBumpFeeRounding" class="small" data-i18n="wallet.fee_rounding" hidden></p>
        <p id="walletBumpFeeHint" class="small" data-i18n="wallet.bump_fee_hint" hidden></p>
        <label id="walletBumpRateLabel" for="walletBumpRate" data-i18n="wallet.bump_start_rate"></label><input id="walletBumpRate" type="number" min="1" max="10000" step="1" required inputmode="numeric">
        <p id="walletBumpRateMinimum" class="small"></p>
        <div id="walletBumpBudgetGroup"><label for="walletBumpBudget" data-i18n="wallet.bump_budget"></label><input id="walletBumpBudget" type="number" min="1" step="1" inputmode="numeric" required></div>
        <button id="walletBumpPreview" type="submit" data-i18n="wallet.preview" disabled></button>
      </div></form>
      <p id="walletBumpCost" class="small"></p>
      <dl id="walletBumpFacts"></dl>
      <label id="walletBumpAcceptGroup" class="walletFeeToggle" hidden><input type="checkbox" id="walletBumpAccept"><span data-i18n="wallet.bump_accept_fee"></span></label>
      <p id="walletBumpState" class="small" role="status"></p>
      <div class="row"><button id="walletBumpConfirm" type="button" data-i18n="wallet.bump_confirm" hidden></button>
      <button id="walletBumpStatus" type="button" class="secondary" data-i18n="wallet.check_status" hidden></button>
      <button id="walletBumpAgain" type="button" class="secondary" data-i18n="wallet.bump_again" hidden></button></div>`);
    const renderBumpWallet=()=>{
      $('walletBumpWallet').textContent=
        walletText('wallet.backend')+': '+
        (backend==='lnd-default'?'LND':'Phoenixd')+
        (result.network?' · '+result.network:'');
    };
    renderBumpWallet();

    let options=null,busy=false;
    const alive=()=>node.isConnected &&
      epoch===state.epoch &&
      viewedBackend()===backend &&
      $('walletDialog')===node;
    const scopeKey=scope=>scope==='channel'?'wallet.bump_scope_channel':scope==='transaction'?'wallet.bump_scope_transaction':'wallet.bump_scope_output';
    const costKey=scope=>scope==='channel'?'wallet.bump_unknown_fee':scope==='transaction'?'wallet.bump_replacement_hint':'wallet.bump_budget_hint';
    let feeQuote=null,feeChoice='fast',feeLoading=false,feeError=null,feeRequest=0;
    const priorities={fast:'wallet.fee_fast',medium:'wallet.fee_medium',slow:'wallet.fee_slow',economy:'wallet.fee_economy'};
    const minimumRate=()=>Math.max(options?.original_rate || 0,options?.outputs.find(output=>output.outpoint===$('walletBumpOutput').value)?.current_rate || 0)+1;
    const applyFee=()=>{
      const rate=feeQuote?.rates[feeChoice];
      if(rate && !node.walletAcceleration && !busy) $('walletBumpRate').value=String(Math.max(rate.fee_rate,minimumRate()));
    };
    const renderFees=()=>{
      if(!alive()) return;
      $('walletBumpFeeOptions').replaceChildren(...Object.entries(priorities).map(([value,key])=>{
        const button=document.createElement('button');button.type='button';button.className='secondary';
        const rate=feeQuote?.rates[value];
        button.textContent=walletText(key)+(rate?' · '+new Intl.NumberFormat(language(),{maximumFractionDigits:3}).format(Number(rate.rate))+' sat/vB':'');
        button.disabled=!rate || feeLoading || busy || Boolean(node.walletAcceleration);
        button.setAttribute('aria-pressed',String(feeChoice===value && Boolean(rate)));
        button.onclick=()=>{feeChoice=value;applyFee();renderFees();};return button;
      }));
      $('walletBumpFeeRefresh').disabled=feeLoading || !bumpExplorerEnabled() || busy;
      let info=feeLoading?walletText('wallet.fee_loading'):feeError?walletText(feeError):'';
      if(!feeLoading && !feeError && feeQuote) info=walletText('wallet.fee_quote_info',{
        source:new URL(feeQuote.source).host,time:new Date(feeQuote.fetched_at*1000).toLocaleTimeString(language())});
      $('walletBumpFeeInfo').textContent=info;
      $('walletBumpFeeRounding').hidden=!feeQuote || !Object.values(feeQuote.rates).some(rate=>Number(rate.rate)!==rate.fee_rate);
      $('walletBumpRate').min=String(minimumRate());
      $('walletBumpRateMinimum').textContent=options?.budget_supported?walletText('wallet.bump_minimum_rate',{rate:minimumRate()}):'';
    };
    const loadFees=async(refresh=false)=>{
      if(feeLoading || busy || state.busy || !options) return;
      const network=feeNetwork(),request=++feeRequest;
      if(!bumpExplorerEnabled()) {feeQuote=null;feeError='wallet.explorer_disabled';feeChoice='manual';renderFees();return;}
      feeLoading=true;feeError=null;renderFees();
      try {
        const override=bumpExplorerOverride(network);
        const result=await api(
          otherWallet?'/acceleration/fees':'/fees',
          {backend_id:backend,explorer_url:override?normalizedExplorer(override):null,refresh});
        if(!alive() || request!==feeRequest || network!==feeNetwork() || result.network!==network || result.backend_id!==backend) return;
        feeQuote=result;applyFee();
      }catch(error) {
        if(!alive() || request!==feeRequest) return;
        feeQuote=null;feeError=error.key || 'wallet.fee_suggestions_unavailable';feeChoice='manual';
      }finally {if(alive() && request===feeRequest) {feeLoading=false;renderFees();}}
    };
    $('walletBumpRate').oninput=()=>{feeChoice='manual';renderFees();};
    $('walletBumpOutput').onchange=()=>{applyFee();renderFees();};
    $('walletBumpFeeRefresh').onclick=()=>loadFees(true);
    node.renderFeeSuggestions=renderFees;
    node.refreshFeeSuggestions=()=>{if(node.open && !node.walletAcceleration && (!feeQuote || Date.now()/1000-feeQuote.fetched_at>=60)) void loadFees(true);};
    node.explorerChanged=()=>{feeRequest++;feeLoading=false;feeQuote=null;feeError=null;void loadFees(true);};
    const render=quote=>{
      node.walletAcceleration=quote;$('walletBumpFields').hidden=true;
      const facts=$('walletBumpFacts');facts.replaceChildren();
      const fact=(key,value)=>{const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=walletText(key);dd.textContent=value;facts.append(dt,dd);};
      fact('wallet.backend',backend==='lnd-default'?'LND':'Phoenixd');fact('wallet.network',quote.network);
      fact('wallet.txid',quote.parent_txid);fact('wallet.bump_method',quote.method.toUpperCase());
      fact(quote.scope==='transaction'?'wallet.fee_rate':'wallet.bump_start_rate',quote.fee_rate+' sat/vB');
      if(quote.original_fee_sat!==null && quote.original_fee_sat!==undefined) fact('wallet.bump_original_fee',quote.original_fee_sat+' sats');
      if(quote.budget_sat) fact('wallet.bump_budget',quote.budget_sat+' sats');
      if(quote.outpoint) fact('wallet.bump_output',quote.outpoint);
      if(quote.fee_sat!==undefined) fact('wallet.bump_new_fee',quote.fee_sat+' sats');
      if(quote.additional_fee_sat!==undefined) fact('wallet.bump_additional_fee',quote.additional_fee_sat+' sats');
      if(quote.recipient_amount_sat!==undefined) fact('wallet.recipient_amount',quote.recipient_amount_sat+' sats');
      if(quote.added_inputs?.length) fact('wallet.bump_added_inputs',quote.added_inputs.join(', '));
      if(quote.change_sat!==undefined) fact('wallet.bump_change',quote.change_sat+' sats');
      if(quote.child_txid) fact(quote.scope==='transaction'?'wallet.bump_replacement':'wallet.bump_child',quote.child_txid);
      $('walletBumpScope').textContent=walletText(scopeKey(quote.scope));
      $('walletBumpCost').textContent=walletText(costKey(quote.scope));
      $('walletBumpAcceptGroup').hidden=quote.scope!=='channel'||quote.status!=='prepared';
      $('walletBumpConfirm').hidden=quote.status!=='prepared';
      $('walletBumpStatus').hidden=!['sending','unknown','submitted'].includes(quote.status);
      $('walletBumpAgain').hidden=quote.status!=='submitted';
      const key={prepared:'wallet.bump_review',sending:'wallet.bump_uncertain',unknown:'wallet.bump_uncertain',submitted:'wallet.bump_submitted',confirmed:'wallet.bump_confirmed',failed:'wallet.bump_rejected',expired:'wallet.bump_expired',cancelled:'wallet.bump_cancelled'}[quote.status];
      $('walletBumpState').textContent=walletText(quote.error || key || 'wallet.bump_unavailable');
    };
    const check=async()=>{
      if(busy || !node.walletAcceleration) return;
      busy=true;$('walletBumpStatus').disabled=true;$('walletDialogMessage').textContent=walletText('wallet.checking_status');
      try {const quote=await api('/acceleration/'+encodeURIComponent(node.walletAcceleration.token)+'?backend_id='+encodeURIComponent(backend));if(alive()) {render(quote);$('walletDialogMessage').textContent='';refreshAccelerationActivity();}}
      catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {busy=false;if(alive()) $('walletBumpStatus').disabled=false;}
    };
    $('walletBumpStatus').onclick=check;
    $('walletBumpAgain').onclick=()=>{if(busy || state.busy) return;node.dismiss();void accelerate({...item,acceleration:null},result);};
    $('walletBumpConfirm').onclick=async()=>{
      const quote=node.walletAcceleration;if(!alive() || busy || state.busy || quote?.status!=='prepared') return;
      busy=true;state.busy=true;$('walletBumpConfirm').disabled=true;
      try {
        const confirmed=await api('/acceleration/confirm',{backend_id:backend,token:quote.token,accept_unknown_fee:$('walletBumpAccept').checked});
        if(alive()) {render(confirmed);$('walletDialogMessage').textContent='';refreshAccelerationActivity();void refresh(true);}
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {busy=false;if(epoch===state.epoch) state.busy=false;if(alive()) $('walletBumpConfirm').disabled=false;}
    };
    $('walletBumpForm').onsubmit=async event=>{
      event.preventDefault();if(!alive() || busy || state.busy || !options || node.walletAcceleration) return;
      const rate=$('walletBumpRate').value.trim(),budget=$('walletBumpBudget').value.trim();
      if(!/^\d+$/.test(rate) || options.budget_supported&&!/^\d+$/.test(budget)) {$('walletDialogMessage').textContent=walletText('wallet.invalid_target');return;}
      busy=true;$('walletBumpPreview').disabled=true;
      try {
        const quote=await api('/acceleration/prepare',{backend_id:backend,txid:item.txid,request_id:crypto.randomUUID(),fee_rate:Number(rate),
          budget_sat:options.budget_supported?Number(budget):null,outpoint:options.scope==='output'?$('walletBumpOutput').value:null});
        if(alive()) {
          render(quote);
          $('walletDialogMessage').textContent='';
        }else if(quote.status==='prepared' &&
                 quote.backend_id===backend &&
                 quote.parent_txid===item.txid) {
          // The dialog closed while preparation was in flight.
          // Release any reserved replacement inputs in its own wallet.
          await api('/acceleration/cancel',{
            backend_id:backend,
            token:quote.token
          });
        }
      }catch(error) {if(alive()) $('walletDialogMessage').textContent=error.message;}
      finally {busy=false;if(alive()) $('walletBumpPreview').disabled=false;}
    };
    node.renderAcceleration=()=>{
      renderBumpWallet();
      if(node.walletAcceleration) render(node.walletAcceleration);
    };
    $('walletDialogMessage').textContent=walletText('wallet.loading');
    if(item.acceleration && ['sending','unknown','submitted'].includes(item.acceleration.status)) {node.walletAcceleration=item.acceleration;render(item.acceleration);void check();return;}
    try {
      options=await api('/acceleration/options?backend_id='+encodeURIComponent(backend)+'&txid='+encodeURIComponent(item.txid));
      if(!alive()) return;

      if(options.backend_id!==backend ||
         options.network!==feeNetwork() ||
         options.parent_txid!==item.txid) {
        throw new Error(walletText('wallet.identity_changed'));
      }

      $('walletBumpScope').textContent=walletText(scopeKey(options.scope));
      $('walletBumpOutputGroup').hidden=options.scope!=='output';
      $('walletBumpBudgetGroup').hidden=!options.budget_supported;$('walletBumpBudget').required=options.budget_supported;
      $('walletBumpFeeHint').hidden=options.scope!=='output';
      if(options.scope==='transaction') {
        const label=$('walletBumpRateLabel');label.dataset.i18n='wallet.fee_rate';label.textContent=walletText('wallet.fee_rate');
      }
      $('walletBumpCost').textContent=walletText(costKey(options.scope));
      for(const output of options.outputs) {const option=document.createElement('option');option.value=output.outpoint;option.textContent=walletText('wallet.bump_output_choice',{amount:output.amount_sat,outpoint:output.outpoint.slice(0,12)+'…:'+output.outpoint.split(':')[1],method:output.method.toUpperCase()});$('walletBumpOutput').appendChild(option);}
      $('walletBumpOutput').value=options.outputs[0]?.outpoint || '';
      $('walletBumpPreview').disabled=false;$('walletDialogMessage').textContent='';
      await loadFees(true);
    }catch(error) {if(alive()) {$('walletBumpFields').hidden=true;$('walletDialogMessage').textContent=error.message;}}
  }
  function onchainFiatKey(item,result) {
    return [result.backend_id || state.backend,result.network,item.txid,item.timestamp,item.amount_sat,item.status,state.currency,state.provider].join('|');
  }
  function renderOnchainFiat(target,item,result) {
    target.replaceChildren();
    const heading=document.createElement('strong');heading.textContent=walletText('wallet.historical_comparison');target.appendChild(heading);
    const cached=onchainFiatCache.get(onchainFiatKey(item,result));
    const value=cached?.fiat;
    const current=fiat(item.amount_sat)!==null?Number(item.amount_sat)/100000000*Number(state.quote.rate):null;
    if(current!==null) line(target,walletText('wallet.current_value',{source:state.quote.source || ''}),fiatValue(current));
    else line(target,walletText('wallet.value_now'),walletText('wallet.rate_missing'));
    if(value?.value!==null && value?.value!==undefined) {
      line(target,walletText('wallet.at_transaction'),fiatValue(value.value,value.currency));
      if(value.rate) line(target,walletText('wallet.historical_rate'),`1 BTC = ${fiatValue(value.rate,value.currency)}`);
      historicalDetails(target,value,true);
      if(current!==null) {
        const historical=Number(item.amount_sat)/100000000*Number(value.rate),difference=current-historical;
        line(target,walletText('wallet.value_difference'),(difference>0?'+':'')+fiatValue(difference));
        if(historical) line(target,walletText('wallet.value_difference_percent'),new Intl.NumberFormat(language(),{style:'percent',maximumFractionDigits:2,signDisplay:'exceptZero'}).format(current/historical-1));
      }
    } else {
      line(target,walletText('wallet.at_transaction'),walletText(cached?'wallet.historical_missing':'wallet.loading'));
    }
    const basis=document.createElement('p');basis.className='small';basis.textContent=walletText(item.amount_basis==='recipient'?'wallet.history_recipient_basis':'wallet.history_net_basis');target.appendChild(basis);
  }
  async function loadOnchainFiat(target,item,result) {
    renderOnchainFiat(target,item,result);
    const key=onchainFiatKey(item,result),cached=onchainFiatCache.get(key);
    if(cached && (cached.fiat?.value!==null && cached.fiat?.value!==undefined || Date.now()-cached.loadedAt<60000)) return;
    const epoch=state.epoch,currency=state.currency,provider=state.provider;
    const backend=result.backend_id || state.backend;
    if(!backend) return;
    let request=onchainFiatRequests.get(key);
    if(!request) {
      const params=new URLSearchParams({backend_id:backend,txid:item.txid,currency,provider});
      request=api('/activity/fiat-history?'+params).then(data=>{
        if(epoch!==state.epoch || currency!==state.currency || provider!==state.provider || data.backend_id!==backend || data.network!==result.network) return;
        const quote=data.items.find(row=>row.txid===item.txid && row.amount_sat===item.amount_sat && row.timestamp===item.timestamp);
        onchainFiatCache.set(key,{fiat:quote?.fiat || null,loadedAt:Date.now()});
      }).catch(()=>{if(epoch===state.epoch) onchainFiatCache.set(key,{fiat:null,loadedAt:Date.now()});})
        .finally(()=>{if(onchainFiatRequests.get(key)===request) onchainFiatRequests.delete(key);});
      onchainFiatRequests.set(key,request);
      if(onchainFiatCache.size>400) onchainFiatCache.delete(onchainFiatCache.keys().next().value);
    }
    await request;
    if(epoch===state.epoch && currency===state.currency && provider===state.provider && target.isConnected) renderOnchainFiat(target,item,result);
  }
  function renderActivity(targetOverride=null,resultOverride=null) {
    if(!targetOverride) renderLightningTransfers();
    const target=targetOverride || $('walletActivityList');
    const expanded=new Set(Array.from(target.querySelectorAll('details[data-wallet-txid][open]')).map(el=>el.dataset.walletTxid));
    const expandedOutputs=new Set(Array.from(target.querySelectorAll('details[data-wallet-outputs][open]')).map(el=>el.dataset.walletOutputs));
    target.replaceChildren();
    const otherView=!targetOverride &&
      viewedBackend()!==state.backend;

    const result=resultOverride ||
      (otherView?viewedActivity:state.activity);

    if(!targetOverride) renderActivityControls();
    if(!targetOverride) {
    renderPendingDeposit();renderWatch();
    const watch=otherView?result?.watch:state.watch;
    $('walletActivityHint').textContent=result && !result.incoming_detail_available?walletText(watch?.source?'wallet.watch_history_hint':'wallet.swapin_history_hint'):'';
    if(result?.native_history_error) $('walletActivityHint').textContent+=' '+walletText('wallet.outgoing_history_unavailable');
    if(watch?.error) $('walletActivityHint').textContent+=' '+walletText(watch.error==='certificate'?'wallet.watch_certificate_error':'wallet.watch_unavailable');
    else if(watch?.partial) $('walletActivityHint').textContent+=' '+walletText('wallet.watch_partial');

    if(otherView && result?.view_cache_pending) {
      $('walletActivityHint').textContent+=' '+walletText('wallet.loading');
    }
    }
    if(otherView && !result) {
      target.textContent=walletText(
        viewedActivityError || 'wallet.loading'
      );
      return;
    }

    const activityLink=(value,label,network,kind='tx')=>
      explorerLink(value,label,network,kind,otherView?result:null);

    if(!result?.items.length) {
      const empty=document.createElement('div');empty.className='emptyState';empty.textContent=walletText('wallet.no_activity');target.appendChild(empty);return;
    }
    const number=value=>new Intl.NumberFormat(language()).format(value);
    for(const item of result.items) {
      const row=document.createElement('div');row.className='walletActivityItem';
      const details=document.createElement('details');details.className='walletOnchainTx';details.dataset.walletTxid=item.txid;details.open=Boolean(targetOverride) || expanded.has(item.txid);
      const summary=document.createElement('summary');
      const incoming=item.direction==='incoming';
      const transfer = item.kind==='splice_out' || isSpliceIn(item);
      const direction = transfer
        ? spliceTransferIcon(isSpliceIn(item))
        : document.createElement('span');
      if (!transfer) {
        direction.className='walletTxDirection '+(incoming?'txIncoming':'txOutgoing');
        direction.textContent=incoming?'↓':'↑';
        direction.setAttribute('aria-hidden','true');
      }
      const main=document.createElement('div');main.className='walletTxMain';
      const heading=document.createElement('div');heading.className='walletTxHeading';
      const value=document.createElement('span');value.className='walletTxAmount';value.textContent=amount(item.amount_sat);value.title=`${item.amount_sat} sats`;
      heading.appendChild(value);
      if(state.unit!=='fiat' && fiat(item.amount_sat)) {
        const converted=document.createElement('span');converted.className='walletTxFiat';converted.textContent=fiat(item.amount_sat);heading.appendChild(converted);
      }
      const badge=document.createElement('span');badge.className='walletTxStatus';badge.dataset.status=item.status;badge.textContent=statusText(item.status);heading.appendChild(badge);
      const meta=document.createElement('div');meta.className='walletTxMeta';
      const flow=document.createElement('span');flow.textContent=walletText(incoming?'wallet.incoming':'wallet.outgoing');meta.appendChild(flow);
      const backend=document.createElement('span');backend.textContent=(result.backend_id || state.backend)==='lnd-default'?'LND':'Phoenixd';
      if(result.network) backend.textContent+=' · '+result.network;
      meta.appendChild(backend);
      const date=item.timestamp?new Date(item.timestamp*1000):null;
      if(date && Number.isFinite(date.getTime())) {
        const time=document.createElement('time');time.dateTime=date.toISOString();time.textContent=date.toLocaleString(language());meta.appendChild(time);
      }
      main.append(heading,meta);
      const type=item.kind==='channel_close'?walletText('wallet.channel_close'):item.kind==='splice_out'?walletText('wallet.withdraw'):item.kind==='swapin_deposit'?walletText('wallet.watch_deposit'):item.kind==='fee_bump'?walletText('wallet.bump_child'):'';
      if(type) {const label=document.createElement('span');label.className='walletTxType';label.textContent=type;main.appendChild(label);}
      if(item.amount_basis==='recipient') {const label=document.createElement('span');label.className='small';label.textContent=walletText('wallet.recipient_fee_unknown');main.appendChild(label);}
      const splice=item.kind==='swapin_deposit'?item.splice:null;
      const spliceStage=splice?.stale?'unavailable':splice?.stage;
      const phaseKeys={confirmed:'wallet.splice_confirmed',pending:'wallet.splice_pending',partial:'wallet.splice_partial',
        unlinked:'wallet.splice_unlinked',unavailable:'wallet.splice_unavailable'};
      const phaseKey=spliceStage==='waiting'?(item.confirmations>=3?'wallet.splice_waiting_channel':'wallet.splice_waiting_confirmations'):phaseKeys[spliceStage];
      if(phaseKey) {
        const phase=document.createElement('span');phase.className='walletSplicePhase';phase.dataset.stage=spliceStage;
        phase.textContent=walletText(phaseKey);main.appendChild(phase);
      }
      const identifier=document.createElement('div');identifier.className='walletTxIdentifier';
      const shortId=document.createElement('code');shortId.appendChild(activityLink(item.txid,String(item.txid).slice(0,12)+'…'+String(item.txid).slice(-8),result.network));
      const expand=document.createElement('span');expand.textContent=walletText('wallet.details');identifier.append(shortId,expand);main.appendChild(identifier);
      summary.append(direction,main);details.appendChild(summary);
      const body=document.createElement('div');body.className='walletTxDetails';
      const facts=document.createElement('dl');
      const fact=(key,text)=>{const term=document.createElement('dt'),description=document.createElement('dd');term.textContent=walletText(key);description.textContent=text;facts.append(term,description);};
      fact('wallet.status',statusText(item.status));
      if(item.confirmations!==null && item.confirmations!==undefined && item.confirmations>=0) fact('wallet.confirmation_count',number(item.confirmations));
      if(item.fee_sat!==null && item.fee_sat!==undefined) fact('wallet.fee',`${number(item.fee_sat)} sats`);
      if(item.recipient_amount_sat!==null && item.recipient_amount_sat!==undefined) fact('wallet.recipient_amount',`${number(item.recipient_amount_sat)} sats`);
      if(item.sender_fee_sat!==null && item.sender_fee_sat!==undefined) fact('wallet.watch_sender_fee',`${number(item.sender_fee_sat)} sats`);
      if(result.network) fact('wallet.network',result.network);
      body.appendChild(facts);
      const comparison=document.createElement('div');comparison.className='walletHistoricalComparison';body.appendChild(comparison);
      details.addEventListener('toggle',()=>{if(details.open) void loadOnchainFiat(comparison,item,result);});
      if(details.open) void loadOnchainFiat(comparison,item,result);
      for(const [key,txid] of [['wallet.replaced_by',item.replaced_by],['wallet.replaces_transaction',item.replaces_txid]]) if(txid) {
        const label=document.createElement('p');label.className='small';label.textContent=walletText(key);
        const link=document.createElement('code');link.appendChild(activityLink(txid,txid,result.network));body.append(label,link);
      }
      if(item.status_stale) {const hint=document.createElement('p');hint.className='small walletWarning';hint.textContent=walletText('wallet.withdrawal_status_stale');body.appendChild(hint);}
      if(item.source==='explorer') {
        const hint=document.createElement('p');hint.className='small';hint.textContent=walletText(spliceStage==='confirmed'?'wallet.splice_verified_hint':spliceStage==='pending'?'wallet.splice_pending_hint':spliceStage==='unlinked'?'wallet.splice_unlinked_hint':'wallet.watch_deposit_hint');body.appendChild(hint);
        if(item.stale) {const warning=document.createElement('p');warning.className='small walletWarning';warning.textContent=walletText('wallet.watch_stale');body.appendChild(warning);}
      }
      if(splice?.transactions?.length) {
        const group=document.createElement('div');group.className='walletSpliceDetails';
        for(const transaction of splice.transactions) {
          const title=document.createElement('span');title.textContent=walletText('wallet.splice_txid');
          const identifier=document.createElement('code');identifier.appendChild(activityLink(transaction.txid,transaction.txid,result.network));
          group.append(title,identifier);
          if(Number.isInteger(transaction.confirmations) && transaction.confirmations>=0) line(group,walletText('wallet.splice_confirmation_count'),number(transaction.confirmations));
          if(transaction.network_fee_sat!==null && transaction.network_fee_sat!==undefined) line(group,walletText('wallet.splice_network_fee'),amount(transaction.network_fee_sat));
        }
        body.appendChild(group);
      }
      const outputs=(item.outputs || []).filter(output=>!incoming || output.is_ours===true || output.is_watched===true);
      if(!outputs.length) {const hint=document.createElement('p');hint.className='small';hint.textContent=walletText(incoming?'wallet.receiving_address_unavailable':'wallet.addresses_unavailable');body.appendChild(hint);}
      const primary=output=>incoming?output.is_ours===true || output.is_watched===true:output.is_ours===false || output.is_destination===true;
      const appendOutput=(target,output)=>{
        const entry=document.createElement('div');entry.className='walletTxOutput';
        const role=document.createElement('span');role.textContent=walletText(output.is_destination===true?'wallet.destination_address':output.is_ours===true?(incoming?'wallet.receiving_address':'wallet.own_address'):output.is_watched?'wallet.watch_address':output.is_ours===false?'wallet.destination_address':'wallet.output_address');
        const address=document.createElement('code');address.appendChild(activityLink(output.address,output.address,result.network,'address'));
        entry.append(role,address);
        if(output.amount_sat!==null && output.amount_sat!==undefined) {const value=document.createElement('span');value.textContent=amount(output.amount_sat);value.title=`${output.amount_sat} sats`;entry.appendChild(value);}
        target.appendChild(entry);
      };
      outputs.filter(primary).forEach(output=>appendOutput(body,output));
      const label=document.createElement('span');label.textContent=walletText('wallet.txid');
      const fullId=document.createElement('code');fullId.className='walletTxId';fullId.appendChild(activityLink(item.txid,item.txid,result.network));
      const actions=document.createElement('div');actions.className='walletTxCopyRow';
      const copy=document.createElement('button');copy.type='button';copy.className='secondary';copy.textContent=walletText('wallet.copy_txid');
      const notice=document.createElement('span');notice.className='walletTxCopyNotice';notice.setAttribute('role','status');
      copy.onclick=async()=>{
        copy.disabled=true;
        try {
          await copyValue(item.txid);notice.textContent=walletText('wallet.txid_copied');
        }catch(_){notice.textContent=walletText('wallet.copy_txid_failed');}
        finally {copy.disabled=false;}
      };
      actions.append(copy,notice);
      if(item.acceleration) {const phase=document.createElement('p');phase.className='small';phase.textContent=walletText(item.acceleration.status==='confirmed'?'wallet.bump_confirmed':item.acceleration.status==='unknown' || item.acceleration.status==='sending'?'wallet.bump_uncertain':'wallet.bump_submitted');body.appendChild(phase);}
      if(!targetOverride && !item.status_stale && ['pending','broadcast'].includes(item.status) && ['onchain','splice_out'].includes(item.kind)) {
        const boost=document.createElement('button');boost.type='button';boost.className='secondary';boost.textContent=walletText(item.acceleration && ['sending','unknown','submitted'].includes(item.acceleration.status)?'wallet.check_status':'wallet.bump_title');
        boost.onclick=()=>void accelerate(item,result);actions.appendChild(boost);
      }
      body.append(label,fullId,actions);
      const additional=outputs.filter(output=>!primary(output));
      if(additional.length) {
        const more=document.createElement('details');more.className='walletMoreOutputs';more.dataset.walletOutputs=item.txid;more.open=expandedOutputs.has(item.txid);
        const title=document.createElement('summary');title.textContent=walletText('wallet.other_outputs',{count:number(additional.length)});
        const content=document.createElement('div');content.className='walletMoreOutputsBody';
        const hint=document.createElement('p');hint.className='small';hint.textContent=walletText('wallet.other_outputs_hint');content.appendChild(hint);
        additional.forEach(output=>appendOutput(content,output));more.append(title,content);body.appendChild(more);
      }
      details.appendChild(body);row.appendChild(details);target.appendChild(row);
    }
  }
  function backendChanged(id) {
    const connection=window.LightningBackend?.connectionKey?.(id) ?? null;
    if(id===state.backend && connection===walletConnection) {
      const available=activityWalletIds();

      for(const cached of viewedActivityCache.keys()) {
        if(!available.includes(cached)) {
          viewedActivityCache.delete(cached);
        }
      }

      if(viewedActivityRequest &&
         !available.includes(viewedActivityRequest.backend)) {
        viewedActivityRequest=null;
      }

      if(!activityWalletIds().includes(viewedBackend())) {
        setActivityBackend(id);
        renderActivity();
      }
      renderActivityControls();
      return;
    }

    resetActivityExport();
    onchainFiatCache.clear();onchainFiatRequests.clear();targetRequest=null;
    viewedActivityCache.clear();
    otherLightningActivity=null;
    otherLightningRequest=null;
    activityBackend=id;
    activityFocus=null;
    viewedActivity=null;
    viewedActivityRequest=null;
    viewedActivityError=null;
    stopNotificationRefresh();
    walletConnection=connection;
    state.epoch++;state.backend=id;state.overview=null;state.quote=null;state.activity=null;state.busy=false;state.watch=null;state.watchBusy=false;state.watchError=null;state.explorer=null;state.explorerBusy=false;state.explorerAttempts.clear();
    manualRefreshToken++;$('walletRefresh').disabled=false;$('walletRefresh').dataset.i18n='wallet.refresh';$('walletRefresh').textContent=walletText('wallet.refresh');
    if(!$('walletDialog')?.dataset.notification) $('walletDialog')?.dismiss();
    state.intent=null;
    renderOverview();renderActivity();void refresh();
    if(activityVisible()) void activity();
    void refreshOtherLightningTransfers();
  }
  async function init() {
    if(!$('walletOverview')) return;
    $('payAmountInput')?.addEventListener('input',renderPayFiatPreview);
    const requested=new URLSearchParams(window.location?.search || '');
    if(requested.get('view')==='onchain' && /^[a-f0-9]{64}$/.test(requested.get('event') || '')) void openNotification(requested.get('event'));
    const unit=stored('bolt12pay.wallet.unit'),currency=stored('bolt12pay.wallet.currency'),provider=stored('bolt12pay.wallet.provider');
    if(['sats','btc','fiat'].includes(unit)) state.unit=unit;
    if(/^[a-z]{3}$/.test(currency || '')) state.currency=currency;
    if(['kraken','coinbase','coingecko','auto'].includes(provider)) state.provider=provider;
    state.balanceHidden=stored('bolt12pay.wallet.privacy.hidden')==='1' || document.documentElement.dataset.walletHidden==='1';
    state.collapsed=stored('bolt12pay.wallet.privacy.collapsed')==='1' || document.documentElement.dataset.walletCollapsed==='1';
    renderOverview();
    $('walletToggle').onclick=()=>{
      state.collapsed=!state.collapsed;stored('bolt12pay.wallet.privacy.collapsed',state.collapsed?'1':'0');renderOverview();if(!state.collapsed) void refresh(true);if(activityVisible() && !state.activity) void activity();
    };
    const lightningShortcut=$('walletLightningShortcut');
    if(lightningShortcut) {
      lightningShortcut.onclick=()=>{
        const form=$('payForm');
        const input=$('payOfferInput');
        if(!form || !input) return;
        const reducedMotion=window.matchMedia?.(
          '(prefers-reduced-motion: reduce)'
        )?.matches;
        input.focus({preventScroll:true});
        const viewportHeight =
          window.visualViewport?.height || window.innerHeight;
        const narrow = window.matchMedia?.(
          '(max-width: 700px)'
        )?.matches;
        const tall = form.getBoundingClientRect().height >
          viewportHeight - 24;

        form.scrollIntoView({
          block:(narrow || tall)?'start':'center',
          behavior:reducedMotion?'auto':'smooth'
        });
      };
    }
    $('walletOnchainToggle').onclick=()=>{
      const actions=$('walletOnchainActions');
      actions.hidden=!actions.hidden;
      $('walletOnchainToggle').setAttribute('aria-expanded',String(!actions.hidden));
    };
    $('walletPrivacyToggle').onclick=()=>{
      state.balanceHidden=!state.balanceHidden;stored('bolt12pay.wallet.privacy.hidden',state.balanceHidden?'1':'0');renderOverview();if(activityVisible() && !state.activity) void activity();
    };
    $('walletUnit').value=state.unit;
    $('walletProvider').value=state.provider;
    const option=document.createElement('option');option.value=state.currency;option.textContent=state.currency.toUpperCase();
    if(!Array.from($('walletCurrency').options).some(el=>el.value===state.currency)) $('walletCurrency').appendChild(option);
    $('walletCurrency').value=state.currency;
    $('walletUnit').onchange=()=>{state.unit=$('walletUnit').value;stored('bolt12pay.wallet.unit',state.unit);renderOverview();renderActivity();};
    $('walletCurrency').onchange=()=>{
      state.currency=$('walletCurrency').value;stored('bolt12pay.wallet.currency',state.currency);state.quote=null;state.history.clear();
      renderOverview();renderHistoryFiat();if(state.activity) renderActivity();void refresh();
      for(const params of state.historyParams) loadHistoryFiat(params,[{}],false);
    };
    $('walletProvider').onchange=()=>{
      state.provider=$('walletProvider').value;stored('bolt12pay.wallet.provider',state.provider);state.quote=null;state.history.clear();
      renderOverview();renderHistoryFiat();if(state.activity) renderActivity();void refresh();
      for(const params of state.historyParams) loadHistoryFiat(params,[{}],false);
    };
    $('receivePaymentBtn')?.addEventListener('click',()=>void receivePayment());
    $('walletExplorerForm').onsubmit=saveExplorer;
    $('walletExplorerEnabled').onchange=()=>configureExplorer({enabled:$('walletExplorerEnabled').checked,
      source:explorerOverride(activeNetwork()) || state.explorer?.source});
    $('walletExplorerCaFile').onchange=renderExplorerSettings;
    $('walletExplorerCaImport').onclick=()=>saveExplorerCertificate();
    $('walletExplorerCaRemove').onclick=()=>saveExplorerCertificate(true);
    $('walletExplorerCaNoticeAction').onclick=openExplorerCertificate;
    $('walletActivityCertificateAction').onclick=openExplorerCertificate;
    $('walletWatchImport').onsubmit=importAddress;
    $('walletDetails').addEventListener('toggle',()=>{renderPendingReceipts();if(activityVisible()) void activity();});
    $('walletRefresh').onclick=async()=>{
      const button=$('walletRefresh');if(button.disabled) return;
      const token=++manualRefreshToken;button.disabled=true;button.dataset.i18n='wallet.loading';button.textContent=walletText('wallet.loading');
      try {await Promise.allSettled([refresh(false,true),activityVisible() || state.backend!=='lnd-default'?activity(true):Promise.resolve(),refreshViewedActivity(true)]);}
      finally {if(token===manualRefreshToken) {button.disabled=false;button.dataset.i18n='wallet.refresh';button.textContent=walletText('wallet.refresh');}}
    };
    $('walletReceive').onclick=()=>{if(state.backend && !$('walletDialog')) void receive();};
    $('walletSend').onclick=()=>{if(state.backend && !$('walletDialog')) void send();};
    $('walletSign').onclick=()=>{if(state.backend==='lnd-default' && !state.busy && !$('walletDialog')) signMessage();};
    $('walletActivity').onclick=()=>{
      const section=$('onchainActivitySection');
      const changed=setActivityBackend(state.backend);
      if(changed) {
        renderActivity();
        if(section.open) void activity();
      }
      section.open=true;
      section.scrollIntoView({block:'start',behavior:'smooth'});
    };

    if($('walletActivityExportForm')) {
      $('walletActivityExportForm').onsubmit=exportActivity;
    }

    if($('walletActivityLnd')) {
      $('walletActivityLnd').onclick=()=>
        chooseActivityBackend('lnd-default');

      $('walletActivityPhoenix').onclick=()=>
        chooseActivityBackend(
          activityWalletIds().find(id=>id!=='lnd-default')
        );
    }

    $('onchainActivitySection').addEventListener('toggle',()=>{
      if($('onchainActivitySection').open) {
        if(activityFocus) return; // The splice link already requests the focused page.
        const backend=viewedBackend();
        if(backend===state.backend) void activity(backend!=='lnd-default');
        else void refreshViewedActivity(backend!=='lnd-default');
      }else {
        activityFocus=null;
        if(setActivityBackend(state.backend)) renderActivity();
      }
    });
    $('txHistorySection')?.addEventListener('toggle',()=>{
      if(window.Bolt12CombinedActivity || !$('txHistorySection').open) return;
      if(state.backend && state.backend!=='lnd-default') void activity(true);
      else void refreshOtherLightningTransfers(true);
    });
    new MutationObserver(renderHistoryFiat).observe($('txHistoryList'),{childList:true});
    window.refreshWalletLightningTransfers=renderLightningTransfers;
    $('txHistoryWallet')?.addEventListener('change',()=>{
      renderLightningTransfers();
      void refreshOtherLightningTransfers();
    });
    $('txHistorySearchInput')?.addEventListener('input',renderLightningTransfers);
    window.addEventListener('lightning:backend-changed',event=>backendChanged(event.detail.backend_id));
    window.addEventListener('lightning:reachability-changed',event=>{
      const sample=event.detail;
      if(sample.backend_id!==state.backend || sample.connection_key!==walletConnection) return;
      if(sample.reachable===false) {
        // Retire only old display reads, never payment/intent tracking.
        if(refreshRequest?.observation?.sequence < sample.sequence) refreshRequest=null;
        state.overview=null;message(new Error(walletText('wallet.unavailable')));renderOverview();
      }else if(!state.overview && !refreshRequest && !document.hidden) void refresh(true);
    });
    window.addEventListener('wallet:onchain-notification',event=>onchainNotification(event.detail));
    window.addEventListener('wallet:scanned',event=>{if($('walletTarget')) applyOnchainTarget(event.detail.value);});
    window.addEventListener('wallet:open-onchain',event=>{
      if(!state.backend) return;
      if($('walletDialog')) {
        if($('walletTarget') && !$('walletSendFields').hidden && !state.busy) applyOnchainTarget(event.detail.value);
        else $('walletDialogMessage').textContent=walletText('wallet.scan_pending');
      } else void openTarget(event.detail.value);
    });
    window.addEventListener('wallet:scanner-closed',()=>{const node=$('walletDialog');if(node?.dataset.scanning) {delete node.dataset.scanning;node.showModal();}});
    window.addEventListener('i18n:language-changed',()=>{
      renderOverview();renderActivity();renderHistoryFiat();
      const node=$('walletDialog');if(node) {
        $('walletDialogTitle').textContent=walletText(node.dataset.titleKey);node.renderFeeSuggestions?.();node.renderFeeMode?.();node.renderAddresses?.();node.renderAcceleration?.();node.renderPath?.();
        for(const [id,key] of [['walletReceiveQr','receive.enlarge_qr'],['walletReceiveAddress','wallet.copy']]) {const target=$(id);if(target) {target.setAttribute('aria-label',walletText(key));target.setAttribute('title',walletText(key));}}
        if(node.notificationResult) renderActivity($('walletNotificationDetails'),node.notificationResult);
      }
      if(state.intent) confirmation(state.intent);
    });
    if(window.LightningBackend?.id) backendChanged(window.LightningBackend.id);
    try {
      const data=await api('/currencies');
      $('walletCurrency').replaceChildren(...data.currencies.map(code=>{const el=document.createElement('option');el.value=code;el.textContent=code.toUpperCase();return el;}));
      if(!data.currencies.includes(state.currency)) {
        state.currency='eur';stored('bolt12pay.wallet.currency',state.currency);void refresh();
      }
      $('walletCurrency').value=state.currency;
    }catch(_){/* Retain EUR/USD when the rate provider is unavailable. */}
    setInterval(()=>{if(!document.hidden){void refresh();if(activityVisible()) void activity();void refreshViewedActivity();void refreshOtherLightningTransfers();$('walletDialog')?.refreshFeeSuggestions?.();}},30000);
    const followDeposits=()=>{if(!document.hidden && depositFlowActive()) {void refresh(true);void activity();}};
    setInterval(followDeposits,15000);
    document.addEventListener('visibilitychange',()=>{
      if(document.hidden) stopNotificationRefresh();
      else {void refresh(true);if(activityVisible() || depositFlowActive()) void activity();void refreshViewedActivity();}
    });
  }
  async function openNotification(eventId) {
    if(!/^[a-f0-9]{64}$/.test(eventId) || $('walletDialog')) return;
    const node=dialog('wallet.activity','<div id="walletNotificationDetails" class="historyList"></div>');
    node.dataset.notification='1';$('walletDialogMessage').textContent=walletText('wallet.loading');
    const alive=()=>node.isConnected && $('walletDialog')===node;

    const render=result=>{
      node.notificationResult=result;
      renderActivity($('walletNotificationDetails'),result);
    };

    try {
      // Show the authenticated, explicitly stale event snapshot
      // without waiting for a complete wallet history scan.
      const snapshot=await api('/notifications/'+eventId+'?snapshot=true');
      if(!alive()) return;

      render(snapshot);

      // Enrich the visible event asynchronously. The dialog remains
      // usable while native history and explorer checks complete.
      const result=await api('/notifications/'+eventId);
      if(!alive()) return;

      render(result);
      $('walletDialogMessage').textContent='';

    }catch(error) {
      if(!alive()) return;

      // Do not retain details after a failed authorization or
      // identity revalidation.
      node.notificationResult=null;
      $('walletNotificationDetails').replaceChildren();
      $('walletDialogMessage').textContent=error.message;
    }
  }
  window.Bolt12Wallet={fiatSelection:()=>({currency:state.currency,provider:state.provider}),loadHistoryFiat, amount, identity,openNotification,renderLightningTransfer,openTarget,renderPayFiatPreview};
  document.addEventListener('DOMContentLoaded',init);
})();
