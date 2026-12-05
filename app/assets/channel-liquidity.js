/* Read-only presentation of the authenticated LND channel snapshot. */
(() => {
  'use strict';
  function buildOverview(channels, localAlias, active = true) {
    if (!Array.isArray(channels)) throw new Error('Invalid channel snapshot');
    const rows = channels.map(channel => {
      const outgoing = Number(channel.outgoing_sat);
      const incoming = Number(channel.incoming_sat);
      if (![outgoing, incoming].every(value => Number.isSafeInteger(value) && value >= 0)) {
        throw new Error('Invalid channel balance');
      }
      return {
        id: String(channel.channel_id),
        outgoing, incoming, capacity: channel.capacity_sat,
        alias: typeof channel.peer_alias === 'string' ? channel.peer_alias.trim() : '',
        pubkey: channel.remote_pubkey || '',
      };
    });
    const format = value => new Intl.NumberFormat(window.getLang()).format(value);
    function element(tag, className, text) {
      const node = document.createElement(tag);
      node.className = className;
      if (text !== undefined) node.textContent = text;
      return node;
    }
    function balances(outgoing, incoming, className) {
      const group = element('div', className);
      for (const [side, value, label] of [
        ['outgoing', outgoing, window.__t(active ? 'liquidity.outgoing' : 'liquidity.local_balance')],
        ['incoming', incoming, window.__t(active ? 'liquidity.incoming' : 'liquidity.remote_balance')],
      ]) {
        const metric = element('div', 'channelLiquidityMetric ' + side);
        metric.appendChild(element('span', 'channelLiquidityLabel', label));
        metric.appendChild(element('strong', 'channelLiquidityAmount', format(value) + ' sats'));
        group.appendChild(metric);
      }
      return group;
    }
    // Build detached so malformed data cannot leave a partial, misleading view.
    const overview = element('div', 'channelLiquidityOverview');
    overview.appendChild(element('p', 'channelLiquidityCount',
      window.__t(active ? 'liquidity.active_channels' : 'liquidity.inactive_channels', {count: format(rows.length)})));
    if (!rows.length) {
      overview.appendChild(element('p', 'channelLiquidityEmpty', window.__t('liquidity.empty')));
      return overview;
    }
    overview.appendChild(balances(
      rows.reduce((sum, row) => sum + row.outgoing, 0),
      rows.reduce((sum, row) => sum + row.incoming, 0),
      'channelLiquidityTotals',
    ));
    if (typeof localAlias === 'string' && localAlias.trim()) {
      const label = overview.querySelector('.channelLiquidityTotals .outgoing .channelLiquidityLabel');
      label.textContent = localAlias.trim() + ' · ' + label.textContent;
    }
    const largestBalance = rows.reduce((largest, row) => Math.max(largest, row.outgoing + row.incoming), 0);
    const list = element('div', 'channelLiquidityList');
    for (const row of rows) {
      const total = row.outgoing + row.incoming;
      const outgoingRatio = total ? row.outgoing / total * 100 : 0;
      const incomingRatio = total ? 100 - outgoingRatio : 0;
      const card = element('article', 'channelLiquidityCard');
      const channelLabel = window.__t('liquidity.channel_label', {channel: row.id});
      const heading = element('h3', 'channelLiquidityName', row.alias || row.pubkey || channelLabel);
      heading.title = channelLabel;
      if (row.alias && row.pubkey) heading.appendChild(element('small', 'channelLiquidityLabel', row.pubkey));
      if (!active) heading.appendChild(element('small', 'channelLiquidityLabel', window.__t('liquidity.inactive')));
      card.appendChild(heading);
      if (Number.isSafeInteger(row.capacity) && row.capacity > 0) {
        card.appendChild(element('p', 'channelLiquidityName',
          window.__t('liquidity.capacity', {amount: format(row.capacity)})));
      }
      card.appendChild(balances(row.outgoing, row.incoming, 'channelLiquidityBalances'));
      if (!active) {
        list.appendChild(card);
        continue;
      }
      const bar = element('div', 'channelLiquidityBar');
      bar.style.width = (largestBalance ? total / largestBalance * 100 : 0) + '%';
      bar.setAttribute('role', 'img');
      bar.setAttribute('aria-label', window.__t('liquidity.distribution', {
        outgoing: format(row.outgoing), incoming: format(row.incoming),
        outgoingPercent: format(Math.round(outgoingRatio)),
        incomingPercent: format(Math.round(incomingRatio)),
      }));
      for (const [side, ratio] of [['outgoing', outgoingRatio], ['incoming', incomingRatio]]) {
        const segment = element('span', 'channelLiquiditySegment ' + side);
        segment.style.width = ratio + '%';
        segment.setAttribute('aria-hidden', 'true');
        bar.appendChild(segment);
      }
      card.appendChild(bar);
      const percentages = element('div', 'channelLiquidityPercentages');
      percentages.setAttribute('aria-hidden', 'true');
      percentages.appendChild(element('span', '', format(Math.round(outgoingRatio)) + '%'));
      percentages.appendChild(element('span', '', format(Math.round(incomingRatio)) + '%'));
      card.appendChild(percentages);
      list.appendChild(card);
    }
    overview.appendChild(list);
    return overview;
  }
  function render(container, channels, localAlias, inactiveChannels = []) {
    if (!Array.isArray(inactiveChannels)) throw new Error('Invalid inactive channel snapshot');
    const views = [buildOverview(channels, localAlias)];
    if (inactiveChannels.length) {
      const count = document.createElement('span');
      count.textContent = ' · ' + window.__t('liquidity.inactive_channels', {
        count: new Intl.NumberFormat(window.getLang()).format(inactiveChannels.length),
      });
      views[0].children[0].appendChild(count);
      views.push(buildOverview(inactiveChannels, localAlias, false));
    }
    container.replaceChildren(...views);
  }
  function init(section, content) {
    if (!section || !content || section.liquidityController) return;
    section.liquidityController = true;
    let enabled = false;
    let revision = null;
    let epoch = 0;
    let timer = null;
    let request = null;
    let snapshot = null;
    const visible = () => enabled && section.open && !document.hidden;
    function stop() {
      clearTimeout(timer);
      timer = null;
      epoch++;
      request?.controller.abort();
      request = null;
    }
    function showSnapshot() {
      render(content, snapshot.channels, snapshot.local_alias, snapshot.inactive_channels);
    }
    async function refresh() {
      if (!visible() || request) return;
      clearTimeout(timer);
      const job = {epoch, controller: new AbortController(), retry: true,
        observation:window.LightningBackend?.observe?.('lnd-default')};
      request = job;
      if (!snapshot) content.textContent = window.__t('liquidity.loading');
      try {
        const response = await fetch('/api/liquidity', {
          credentials: 'same-origin', cache: 'no-store', signal: job.controller.signal,
        });
        if ([401, 403].includes(response.status)) throw new Error('session_expired');
        const data = await response.json();
        if (job.epoch !== epoch || !visible()) return;
        if (response.status === 409 && data.detail?.code === 'lnd_disabled') {
          // Another tab may have paused LND before the state watcher saw it.
          enabled = false;
          section.hidden = true;
          snapshot = null;
          content.replaceChildren();
          stop();
          void window.LightningBackend?.refreshState?.();
          return;
        }
        if (!response.ok) {
          if(response.status===503 && data.detail?.code==='lnd_unavailable')
            window.LightningBackend?.report?.(job.observation,false);
          throw new Error('unavailable');
        }
        if(job.observation && !window.LightningBackend.isCurrentObservation(job.observation)) return;
        const accepted=window.LightningBackend?.report?.(job.observation,true);
        if(accepted===false && window.LightningBackend?.reachable?.('lnd-default')===false) return;
        snapshot = data;
        showSnapshot();
      } catch (error) {
        if (job.epoch !== epoch || !visible()) return;
        snapshot = null;
        content.textContent = window.__t(error.message === 'session_expired'
          ? 'liquidity.session_expired' : 'liquidity.unavailable');
        if (error.message === 'session_expired') job.retry = false;
      } finally {
        if (request === job) {
          request = null;
          if (job.retry && visible()) timer = setTimeout(refresh, 30000);
        }
      }
    }
    function updateBackend() {
      const nextEnabled = window.LightningBackend?.lndEnabled === true;
      const nextRevision = window.LightningBackend?.lndRevision ?? null;
      section.hidden = !nextEnabled;
      if (enabled === nextEnabled && revision === nextRevision) return;
      stop();
      enabled = nextEnabled;
      revision = nextRevision;
      snapshot = null;
      content.replaceChildren();
      if (visible()) void refresh();
    }
    section.addEventListener('toggle', () => {
      if (visible()) void refresh();
      else stop();
    });
    window.addEventListener('lightning:backend-changed', updateBackend);
    window.addEventListener('i18n:language-changed', () => {
      if (!visible()) return;
      if (snapshot) showSnapshot();
      else if (!request) void refresh();
    });
    document.addEventListener('visibilitychange', () => {
      if (visible()) void refresh();
      else stop();
    });
    updateBackend();
  }
  window.Bolt12ChannelLiquidity = {render, init};
})();
