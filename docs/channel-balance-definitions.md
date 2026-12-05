# LND balances and backend recovery

## Balance definitions

The Wallet Manager displays the native LND `local_balance.sat` from
`GET /v1/balance/channels`. The deprecated `balance` field is only a fallback.
This is the settled local balance across all open channels, including inactive
channels. Pending-open and unsettled amounts stay in their separate fields.

Channel Liquidity requests `GET /v1/channels` once per existing refresh. Its
active section sums `local_balance` and `remote_balance` only where `active` is
true. Its inactive section shows the remaining channels, their peer names,
local and remote balances, and an explicit inactive label. Inactive funds never
increase the active outgoing/incoming totals or a payment failure diagnosis.

With a stable snapshot of the same channels:

```
wallet local balance = active local balances + inactive local balances + rounding remainder
```

LND keeps balances in millisatoshis. `ChannelBalance` adds those amounts before
flooring to sats; `ListChannels` floors each channel separately. Consequently,
the aggregate can be up to `number_of_channels - 1` sats above the sum of those
individual integer balances. No compensating amount is added by BOLT12 Pay.

Channel reserves constrain what can be spent. Commitment fees and HTLC state
also affect availability; neither reserves nor fees are added to or subtracted
again from the native balances in this comparison. Pending opens/closes and
force closes describe other lifecycle states and must not be blindly added to
the active liquidity sum. Changes while sequential snapshots are read also
need to be distinguished from rounding.

Umbrel's Lightning Wallet has two update paths: its native channel-balance
request uses LND's deprecated aggregate `balance`; its channel-list update sums
local balances of all `OPEN` channels, whether online or offline. Pending
channel amounts are separate. These paths can therefore differ by a few sats
because of aggregate versus per-channel rounding, in addition to changes over
time. Both differ from a sum restricted to active channels.

Sources inspected:

- [LND v0.21.8-beta: ChannelBalance, ListChannels and createRPCOpenChannel](https://github.com/lightningnetwork/lnd/blob/v0.21.8-beta/rpcserver.go)
- [Umbrel's native channel-balance RPC](https://github.com/getumbrel/umbrel-lightning/blob/b837a0d463fa80c1b96ab4e3f1bb143eaf111c8e/apps/backend/services/lnd.js)
- [Umbrel's balance and channel-list updates](https://github.com/getumbrel/umbrel-lightning/blob/b837a0d463fa80c1b96ab4e3f1bb143eaf111c8e/apps/frontend/src/store/modules/lightning.js)

## Recovery and freshness

Backend lifecycle state and reachability are independent. Config-only polling
does not prove a node is reachable or unreachable. Wallet overview and channel
snapshot reads now report their verified native results to the common backend
status, without another node request. The reports carry a connection binding
and an ordering token. Older completed reports and probes cannot replace newer
evidence, and reports from a removed/reconfigured connection are discarded.

A confirmed outage clears the displayed wallet overview and retires only older
display requests. It does not change the selected wallet, payment tracking,
durable intents, reservations or transaction history. Recovery reads restore
both the amount and the reachability label. Existing guards against stale
balance/price responses remain in place.

The existing lifecycle timer retries only a known-offline enabled backend that
has had no new native result for at least 60 seconds. The retry probes only
that backend. Ongoing wallet/liquidity reads normally supply this evidence, so
they suppress the fallback. No new permanent timer or shorter polling interval
was added. Hidden tabs and deactivated backends remain idle.

## Manager header scope

Both manager descriptions keep their existing translation keys and text. Their
More-tools link shares the description row, aligns to the right, and may wrap
when space is limited. The lower Wallet Manager link remains available.

The common title rules follow the existing Wallet Manager: inherited system
font, 2.1rem desktop / 1.7rem at up to 560px, weight 700, line height 1.1 and
normal letter spacing. Both descriptions use 1rem / 1.5, weight 400. Header
links reuse compact buttons with weight 550. Existing logo dimensions, image
effects, palette, landing page and card arrangement are unchanged.
