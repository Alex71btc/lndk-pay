// Own standard BIP353 status is informational only; payment checks are independent.
(() => {
  let cached = null, pending = null, setupEdited = false;
  function apply(root, status) {
    for (const notice of root.querySelectorAll('.dnssecNotice')) {
      if (notice.hasAttribute('data-dnssec-setup')) {
        if (setupEdited) continue;
        const line = notice.querySelector('[data-dnssec-status]');
        const key = status === 'secure' ? 'dnssec.notice.verified' :
          ['not_configured','unknown'].includes(status) ? '' : 'dnssec.notice.unverified';
        line.hidden = !key;
        line.style.color = status === 'secure' ? '#86efac' : '';
        if (key) {
          line.setAttribute('data-i18n', key);
          window.applyTranslations?.(line);
        }
      } else {
        // Missing or inconclusive results retain a compact help link, never
        // claim an unsigned zone or hide a real validation failure.
        notice.hidden = status === 'secure';
      }
    }
  }
  async function getStatus() {
    if (cached && Date.now() < cached.until) return cached.status;
    if (!pending) pending = (async () => {
      let status = 'unavailable';
      try {
        const response = await fetch('/api/bip353/dnssec-status', {cache: 'no-store', credentials: 'same-origin'});
        if (response.status === 401 || response.status === 403) status = 'unknown';
        if (response.ok) {
          const data = await response.json();
          if (['secure','not_configured','missing','bogus','insecure_unclassified','unavailable'].includes(data.status)) status = data.status;
        }
      } catch (_) { /* Keep guide available on network or authentication errors. */ }
      cached = {status, until: Date.now() + (status === 'secure' ? 30000 : 5000)};
      return status;
    })().finally(() => { pending = null; });
    return pending;
  }
  async function refresh(root = document) {
    if (!root.querySelector('.dnssecNotice')) return;
    const status = await getStatus();
    apply(root, status);
  }
  function clearSetup() {
    setupEdited = true;
    const line = document.querySelector('[data-dnssec-setup] [data-dnssec-status]');
    if (line) { line.hidden = true; line.removeAttribute('data-i18n'); }
  }
  window.Bolt12DnssecNotice = {refresh, clearSetup};
  document.addEventListener('DOMContentLoaded', () => { void refresh(); });
})();
