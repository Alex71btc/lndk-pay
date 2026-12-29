(() => {
  'use strict';

  for (const root of document.querySelectorAll('[data-header-nav]')) {
    const panel = root.querySelector('.headerNavPanel');
    const toggle = panel?.id && Array.from(root.querySelectorAll('button[aria-controls]'))
      .find(button => button.getAttribute('aria-controls') === panel.id);
    const divider = root.querySelector('[data-header-nav-divider]');
    if (!toggle || !panel) continue;

    const pairs = Array.from(
      panel.querySelectorAll('[data-header-nav-source]')
    ).map(proxy => [
      document.getElementById(proxy.dataset.headerNavSource),
      proxy
    ]).filter(([source]) => source);

    function sync() {
      for (const [source, proxy] of pairs) {
        proxy.hidden = source.hidden;
        proxy.disabled = source.disabled;

        const from = source.matches('[data-i18n]')
          ? source : source.querySelector('[data-i18n]');
        const to = proxy.querySelector('[data-i18n]');

        if (from && to) {
          if (to.dataset.i18n !== from.dataset.i18n) {
            to.dataset.i18n = from.dataset.i18n;
          }
          if (to.textContent !== from.textContent) {
            to.textContent = from.textContent;
          }
        }
      }

      if (divider) {
        divider.hidden = pairs.every(([, proxy]) => proxy.hidden);
      }
    }

    function close(restoreFocus = false) {
      panel.hidden = true;
      toggle.setAttribute('aria-expanded', 'false');
      if (restoreFocus) toggle.focus();
    }

    toggle.addEventListener('click', () => {
      if (!panel.hidden) {
        close();
        return;
      }
      sync();
      panel.hidden = false;
      toggle.setAttribute('aria-expanded', 'true');
    });

    document.addEventListener('click', event => {
      if (!panel.hidden && !panel.contains(event.target)
          && !toggle.contains(event.target)) close();
    });

    document.addEventListener('keydown', event => {
      if (!panel.hidden && event.key === 'Escape') {
        event.preventDefault();
        close(true);
      }
    });

    panel.addEventListener('focusout', event => {
      if (event.relatedTarget
          && !panel.contains(event.relatedTarget)
          && event.relatedTarget !== toggle) close();
    });

    for (const [source, proxy] of pairs) {
      new MutationObserver(sync).observe(source, {
        attributes: true,
        childList: true,
        characterData: true,
        subtree: true
      });

      proxy.addEventListener('click', () => {
        if (source.hidden || source.disabled) return;
        close(true);
        source.click();
      });
    }

    sync();
  }
})();
