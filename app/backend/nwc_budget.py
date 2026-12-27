"""Durable NWC spending reservations. SQLite, never JSON, owns new usage.

Every reservation commits with FULL synchronous durability before submission.
Unresolved debits carry across periods; terminal resolution is monotonic. The
caller supplies verified backend evidence and never retries a payment here.
"""
from contextlib import closing, contextmanager
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import re
import time

MAX_SAT = 21_000_000 * 100_000_000
PERIODS = {'none', 'day', 'week', 'month'}
EDITABLE_PERIOD = 'editable-v1:'


class BudgetError(ValueError):
    pass


class BudgetExceeded(BudgetError):
    pass


class BudgetDuplicate(BudgetError):
    pass


class BudgetEditConflict(BudgetError):
    pass


class BudgetEditInvalid(BudgetError):
    pass


def period_key(period, now=None):
    moment = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)
    if period == 'day':
        return moment.strftime('%Y-%m-%d')
    if period == 'week':
        iso = moment.isocalendar()
        return f'{iso.year}-W{iso.week:02d}'
    if period == 'month':
        return moment.strftime('%Y-%m')
    if period == 'none':
        return ''
    raise BudgetError('Invalid NWC budget period')


def _period_window(key):
    """First and last UTC day covered by a recorded period key."""
    if len(key) == 10:
        day = date.fromisoformat(key)
        return day, day
    if len(key) == 8 and '-W' in key:
        year, week = key.split('-W')
        first = date.fromisocalendar(int(year), int(week), 1)
        return first, first + timedelta(days=6)
    if len(key) == 7:
        first = date.fromisoformat(key + '-01')
        next_month = (first.replace(day=28) + timedelta(days=4)).replace(day=1)
        return first, next_month - timedelta(days=1)
    raise BudgetError('Invalid recorded NWC budget period')


def init_db(conn):
    tables = {'nwc_budget_accounts', 'nwc_budget_usage', 'nwc_budget_reservations', 'nwc_budget_meta'}
    existing = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")} & tables
    if existing and existing != tables:
        raise BudgetError('Incomplete NWC budget database; restore the complete app backup')
    conn.execute('''CREATE TABLE IF NOT EXISTS nwc_budget_accounts (
        connection_id TEXT PRIMARY KEY, backend_id TEXT NOT NULL,
        period TEXT NOT NULL, created_at INTEGER NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS nwc_budget_usage (
        connection_id TEXT NOT NULL, backend_id TEXT NOT NULL,
        period_key TEXT NOT NULL, spent_sat INTEGER NOT NULL CHECK(spent_sat>=0),
        PRIMARY KEY(connection_id,period_key))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS nwc_budget_reservations (
        event_id TEXT PRIMARY KEY, connection_id TEXT, backend_id TEXT NOT NULL,
        payment_hash TEXT NOT NULL, amount_sat INTEGER NOT NULL CHECK(amount_sat>0),
        node_id TEXT NOT NULL, network TEXT NOT NULL, period_key TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('reserved','settled','released')),
        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
        failure_baseline TEXT NOT NULL, in_flight INTEGER NOT NULL CHECK(in_flight IN (0,1)))''')
    conn.execute('''CREATE UNIQUE INDEX IF NOT EXISTS nwc_budget_one_payment
        ON nwc_budget_reservations(backend_id,payment_hash)
        WHERE state IN ('reserved','settled')''')
    conn.execute('''CREATE TABLE IF NOT EXISTS nwc_budget_meta (
        name TEXT PRIMARY KEY, value TEXT NOT NULL)''')


def _integer(value):
    if type(value) is not int or not 0 <= value <= MAX_SAT:
        raise BudgetError('Invalid NWC budget amount')
    return value


def periodic_limit_sat(limits):
    """Return no limit only for an explicitly unlimited connection."""
    period = limits.get('budget_period')
    if period == 'none':
        return None
    if period not in PERIODS:
        return 0
    return _integer(limits.get('budget_amount_sat') or 0)


def validate_payment_budget(allow_pay, limits):
    if allow_pay and periodic_limit_sat(limits) == 0:
        raise BudgetEditInvalid('A recurring budget requires a positive amount when payments are allowed')


def validate_connection_edit(item, *, permissions, limits):
    previous = item.get('limits') or {}
    if not limits['max_payment_sat'] and previous.get('max_payment_sat'):
        raise BudgetEditInvalid('A positive per-payment limit is required')
    validate_payment_budget(permissions.get('pay_invoice'), limits)


class BudgetStore:
    def __init__(self, db, connections=None):
        self.db = db
        if connections is None:
            from backend.nwc import load_connection_metadata
            connections = load_connection_metadata
        self.connections = connections

    @contextmanager
    def transaction(self):
        with closing(self.db()) as conn:
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('BEGIN IMMEDIATE')
            try:
                # Schema is created by app initialization. A missing or damaged
                # table during operation must fail closed, not reset usage.
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def _ensure(self, conn, now):
        items = self.connections()
        for item in items:
            ident = item['id']
            backend = item.get('backend_id', 'lnd-default')
            limits = item.get('limits') or {}
            period = limits.get('budget_period') or 'none'
            if not isinstance(ident, str) or not ident or period not in PERIODS:
                raise BudgetError('Invalid NWC budget identity')
            account = conn.execute('SELECT * FROM nwc_budget_accounts WHERE connection_id=?', (ident,)).fetchone()
            if account:
                stored_period = account['period']
                if account['backend_id'] != backend or stored_period.removeprefix(EDITABLE_PERIOD) not in PERIODS:
                    raise BudgetError('NWC budget binding changed')
                if stored_period.startswith(EDITABLE_PERIOD):
                    if stored_period != EDITABLE_PERIOD + period:
                        conn.execute('UPDATE nwc_budget_accounts SET period=? WHERE connection_id=?',
                                     (EDITABLE_PERIOD + period, ident))
                elif stored_period != period:
                    raise BudgetError('NWC budget binding changed')
                continue
            conn.execute('INSERT INTO nwc_budget_accounts VALUES (?,?,?,?)', (ident, backend, period, now))
            usage = item.get('usage') or {}
            spent = _integer(usage.get('spent_sat') or 0)
            key = usage.get('period_key') or ''
            if not isinstance(key, str) or len(key) > 32:
                raise BudgetError('Invalid legacy NWC budget period')
            if spent and not key:
                raise BudgetError('Legacy NWC usage has no period')
            if key:
                conn.execute('INSERT INTO nwc_budget_usage VALUES (?,?,?,?)', (ident, backend, key, spent))
        if not conn.execute("SELECT 1 FROM nwc_budget_meta WHERE name='legacy-v1'").fetchone():
            # Old versions did not record a connection ID for uncertain NWC
            # payments. A unique name can identify it; otherwise hold the debit
            # against connections of this backend, never an unrelated wallet.
            rows = conn.execute('''SELECT * FROM tx_history WHERE direction='outgoing'
                AND status IN ('pending','unknown') AND (method='nwc' OR origin='nwc')''').fetchall()
            from backend import app as owner, lightning_backends
            settings = lightning_backends.state(owner.load_config())
            for row in rows:
                if not re.fullmatch('[a-f0-9]{64}', row['payment_hash']):
                    raise BudgetError('Legacy NWC payment cannot be safely identified')
                amount = _integer(row['amount_sat'])
                if not amount:
                    raise BudgetError('Legacy NWC payment amount is unknown')
                candidates = [item for item in items if item.get('backend_id', 'lnd-default') == row['backend_id']
                              and item.get('name') == row['counterparty']]
                ident = candidates[0]['id'] if len(candidates) == 1 else None
                try:
                    raw = json.loads(row['raw_json'] or '{}')
                except (ValueError, TypeError):
                    raw = {}
                if not isinstance(raw, dict):
                    raw = {}
                if row['backend_id'] == 'lnd-default':
                    node = raw.get('lnd_node_id') or settings['lnd'].get('node_id') or ''
                    network = raw.get('lnd_network') or settings['lnd'].get('network') or ''
                else:
                    phoenix = settings.get('phoenixd') or {}
                    node = (phoenix.get('node_id') if phoenix.get('id') == row['backend_id'] else None)
                    node = node or next((node for node, backend in settings.get('detached_phoenixd', {}).items()
                                         if backend == row['backend_id']), '')
                    network = ''
                event = 'legacy-' + hashlib.sha256(f"{row['backend_id']}:{row['payment_hash']}".encode()).hexdigest()
                conn.execute('''INSERT INTO nwc_budget_reservations VALUES
                    (?,?,?,?,?,?,?,?, 'reserved',?,?,'unverifiable',0)''',
                    (event, ident, row['backend_id'], row['payment_hash'], amount, node, network, '', now, now))
            conn.execute("INSERT INTO nwc_budget_meta VALUES ('legacy-v1','1')")
        return items

    def ensure(self):
        with self.transaction() as conn:
            self._ensure(conn, int(time.time()))

    def _date_unlimited_usage(self, conn, account, now):
        ident, backend = account['connection_id'], account['backend_id']
        legacy = conn.execute("SELECT spent_sat FROM nwc_budget_usage WHERE connection_id=? AND period_key=''",
                              (ident,)).fetchone()
        if not legacy or not legacy['spent_sat']:
            return
        dated = conn.execute(
            "SELECT date(updated_at,'unixepoch') AS day,SUM(amount_sat) AS spent "
            "FROM nwc_budget_reservations WHERE state='settled' "
            "AND (connection_id=? OR (connection_id IS NULL AND backend_id=? AND updated_at>=?)) "
            "GROUP BY day", (ident, backend, account['created_at']),
        ).fetchall()
        if any(not row['day'] for row in dated) or sum(row['spent'] for row in dated) != legacy['spent_sat']:
            # Where legacy attribution is ambiguous, carry the recorded total
            # from today rather than risk discarding part of the wallet debit.
            dated = [{'day': period_key('day', now), 'spent': legacy['spent_sat']}]
        conn.executemany('INSERT INTO nwc_budget_usage VALUES (?,?,?,?)',
                         ((ident, backend, row['day'] + ':', row['spent']) for row in dated))

    def edit_connection(self, connection_id, *, name, permissions, limits, revision, now=None,
                        assignment=None, relay_cutoff=None):
        from backend.nwc import edit_nwc_connection

        now = int(time.time()) if now is None else now
        with self.transaction() as conn:
            items = self._ensure(conn, now)
            item = next((item for item in items if item['id'] == connection_id), None)
            if item is None:
                raise KeyError(connection_id)
            if item.get('settings_revision', 0) != revision:
                raise BudgetEditConflict('NWC settings changed')
            previous = item.get('limits') or {}
            old_period = previous.get('budget_period') or 'none'
            validate_connection_edit(item, permissions=permissions, limits=limits)
            carry = item.get('budget_carry_windows') or {}
            if old_period != limits['budget_period']:
                today = period_key('day', now)
                carry = {key: through for key, through in carry.items()
                         if _period_window(key)[1].isoformat() >= today}
                if old_period != 'none':
                    carry[period_key(old_period, now)] = today
                account = conn.execute('SELECT * FROM nwc_budget_accounts WHERE connection_id=?',
                                       (connection_id,)).fetchone()
                if account['period'] == 'none':
                    self._date_unlimited_usage(conn, account, now)
                # Commit the ledger mode before replacing the JSON policy.
                # Either policy is safe after a crash between these writes.
                # Older binaries fail closed on the new account marker.
                conn.execute('UPDATE nwc_budget_accounts SET period=? WHERE connection_id=?',
                             (EDITABLE_PERIOD + old_period, connection_id))

        # Legacy import is durable before a possible rename. Serialize the file
        # replacement with reservations, settlements and budget reads.
        with self.transaction() as conn:
            self._ensure(conn, now)
            # For a combined edit, the relay fence is sampled at the actual
            # raw-store replacement, after the preparatory ledger transaction.
            relay_edit = {} if assignment is None else {
                'assignment': assignment, 'relay_cutoff': relay_cutoff,
            }
            updated = edit_nwc_connection(connection_id, name=name, permissions=permissions, limits=limits,
                                          revision=revision, carry=carry, **relay_edit)
            conn.execute('UPDATE nwc_budget_accounts SET period=? WHERE connection_id=? AND period LIKE ?',
                         (EDITABLE_PERIOD + limits['budget_period'], connection_id, EDITABLE_PERIOD + '%'))
        return updated

    def recover_at_startup(self):
        # Called before any worker starts in the supported single-instance app.
        # A process interrupted between reservation and response cannot retry.
        with self.transaction() as conn:
            self._ensure(conn, int(time.time()))
            conn.execute("UPDATE nwc_budget_reservations SET in_flight=0 WHERE state='reserved'")

    def uncertain(self, event_id):
        with self.transaction() as conn:
            conn.execute("UPDATE nwc_budget_reservations SET in_flight=0 WHERE event_id=? AND state='reserved'", (event_id,))

    def _edited_spend(self, conn, item, key, now):
        today = date.fromisoformat(period_key('day', now))
        windows = [_period_window(key) if key else (today, today)]
        for carried, through in (item.get('budget_carry_windows') or {}).items():
            first, last = _period_window(carried)
            if last >= today:
                windows.append((first, min(last, date.fromisoformat(through))))
        current_keys = {period_key(period, now) for period in PERIODS - {'none'}}
        # Even the longest window and its overlapping ISO weeks are within
        # these two calendar years. The empty legacy key has dated copies.
        rows = conn.execute('''SELECT period_key,spent_sat FROM nwc_budget_usage
            WHERE connection_id=? AND period_key>=?''',
            (item['id'], f'{today.year - 1:04d}'))
        spent = 0
        for row in rows:
            recorded = row['period_key']
            day, separator, charged_window = recorded.partition(':')
            if separator:
                # A debit is counted once when its original window is still
                # active OR it belongs to the currently selected window.
                settled = date.fromisoformat(day)
                if (charged_window and charged_window in current_keys) or any(
                    first <= settled <= last for first, last in windows
                ):
                    spent += row['spent_sat']
            elif recorded in current_keys:
                spent += row['spent_sat']
            else:
                # Older aggregate rows have no per-payment day. Retain the
                # whole total if that window overlaps the selected window.
                first, last = _period_window(recorded)
                if any(first <= end and start <= last for start, end in windows):
                    spent += row['spent_sat']
        return spent

    def _summary(self, conn, item, now):
        ident, backend = item['id'], item.get('backend_id', 'lnd-default')
        limits = item.get('limits') or {}
        key = period_key(limits.get('budget_period') or 'none', now)
        account = conn.execute('SELECT period FROM nwc_budget_accounts WHERE connection_id=?', (ident,)).fetchone()
        if account and account['period'].startswith(EDITABLE_PERIOD):
            spent = self._edited_spend(conn, item, key, now)
        else:
            row = conn.execute('SELECT spent_sat FROM nwc_budget_usage WHERE connection_id=? AND period_key=?',
                               (ident, key)).fetchone()
            spent = row['spent_sat'] if row else 0
        reserved = conn.execute('''SELECT COALESCE(SUM(amount_sat),0) FROM nwc_budget_reservations
            WHERE state='reserved' AND (connection_id=? OR (connection_id IS NULL AND backend_id=?))''',
            (ident, backend)).fetchone()[0]
        used = spent + reserved
        return {'period_key': key, 'spent_sat': used, 'reserved_sat': reserved}

    def summary(self, item, *, now=None):
        now = int(time.time()) if now is None else now
        with self.transaction() as conn:
            items = self._ensure(conn, now)
            current = next((saved for saved in items if saved['id'] == item['id']), item)
            return self._summary(conn, current, now)

    def read_summary(self, item, *, now=None):
        """Management snapshot; never initialize accounts or import a ledger on GET.

        Startup and the existing write paths still own all durable bookkeeping.
        New pairs can have no account yet; display the same initial totals the
        existing summary would produce, without materializing an account.
        """
        now = int(time.time()) if now is None else now
        ident, backend = item['id'], item.get('backend_id', 'lnd-default')
        period = (item.get('limits') or {}).get('budget_period') or 'none'
        if not isinstance(ident, str) or not ident or period not in PERIODS:
            raise BudgetError('Invalid NWC budget identity')
        with closing(self.db()) as conn:
            conn.execute('PRAGMA query_only=ON')
            conn.execute('BEGIN')
            if not conn.execute("SELECT 1 FROM nwc_budget_meta WHERE name='legacy-v1'").fetchone():
                raise BudgetError('NWC budget initialization not confirmed')
            account = conn.execute('SELECT * FROM nwc_budget_accounts WHERE connection_id=?', (ident,)).fetchone()
            if account:
                stored = account['period']
                if (account['backend_id'] != backend or stored.removeprefix(EDITABLE_PERIOD) not in PERIODS
                        or (not stored.startswith(EDITABLE_PERIOD) and stored != period)):
                    raise BudgetError('NWC budget binding changed')
                return self._summary(conn, item, now)
            if conn.execute('SELECT 1 FROM nwc_budget_usage WHERE connection_id=?', (ident,)).fetchone():
                raise BudgetError('NWC budget account missing')
            usage = item.get('usage') or {}
            spent = _integer(usage.get('spent_sat') or 0)
            key = usage.get('period_key') or ''
            if not isinstance(key, str) or len(key) > 32 or (spent and not key):
                raise BudgetError('Invalid legacy NWC budget period')
            result = self._summary(conn, item, now)
            if key and key == result['period_key']:
                result['spent_sat'] += spent
            return result

    def reserve(self, matched, event_id, payment_hash, amount_sat, node_id, network, failure_baseline='unverifiable', *, now=None):
        now = int(time.time()) if now is None else now
        if (not re.fullmatch('[a-f0-9]{64}', event_id) or not re.fullmatch('[a-f0-9]{64}', payment_hash)
                or not re.fullmatch('0[23][a-f0-9]{64}', node_id) or not isinstance(network, str) or not network):
            raise BudgetError('NWC payment identity could not be verified')
        amount_sat = _integer(amount_sat)
        if not amount_sat:
            raise BudgetError('Invalid NWC payment amount')
        with self.transaction() as conn:
            items = self._ensure(conn, now)
            item = next((item for item in items if item['id'] == matched.get('id')), None)
            if (not item or not item.get('enabled', True) or not (item.get('permissions') or {}).get('pay_invoice')
                    or any(item.get(field) != matched.get(field) for field in
                           ('backend_id', 'client_pubkey', 'wallet_service_pubkey'))):
                raise BudgetError('NWC connection changed or payment permission revoked')
            backend = item.get('backend_id', 'lnd-default')
            limits = item.get('limits') or {}
            maximum = _integer(limits.get('max_payment_sat') or 0)
            if maximum and amount_sat > maximum:
                raise BudgetExceeded('Invoice exceeds connection payment limit')
            previous = conn.execute('''SELECT 1 FROM nwc_budget_reservations WHERE event_id=? OR
                (backend_id=? AND payment_hash=? AND state IN ('reserved','settled'))''',
                (event_id, backend, payment_hash)).fetchone()
            history = conn.execute('''SELECT 1 FROM tx_history WHERE backend_id=? AND direction='outgoing'
                AND payment_hash=? AND status IN ('pending','unknown','settled')''', (backend, payment_hash)).fetchone()
            if previous or history:
                raise BudgetDuplicate('Payment already submitted; no automatic retry')
            usage = self._summary(conn, item, now)
            limit = periodic_limit_sat(limits)
            if limit is not None and usage['spent_sat'] + amount_sat > limit:
                raise BudgetExceeded('Budget exceeded, including unresolved payments from earlier periods')
            conn.execute('''INSERT INTO nwc_budget_reservations VALUES (?,?,?,?,?,?,?,?, 'reserved',?,?,?,1)''',
                (event_id, item['id'], backend, payment_hash, amount_sat, node_id, network,
                 usage['period_key'], now, now, failure_baseline))
        return event_id

    def resolve(self, event_id, state, *, now=None):
        """Called only with definitive rejection or verified terminal evidence."""
        if state not in {'settled', 'released'}:
            raise BudgetError('Invalid NWC payment resolution')
        now = int(time.time()) if now is None else now
        with self.transaction() as conn:
            row = conn.execute('SELECT * FROM nwc_budget_reservations WHERE event_id=?', (event_id,)).fetchone()
            if not row:
                raise BudgetError('NWC reservation missing')
            if row['state'] != 'reserved':
                if row['state'] != state:
                    raise BudgetError('Conflicting NWC payment resolution')
                return
            if state == 'settled':
                accounts = conn.execute('''SELECT * FROM nwc_budget_accounts WHERE connection_id=? OR
                    (? IS NULL AND backend_id=?)''', (row['connection_id'], row['connection_id'], row['backend_id'])).fetchall()
                # Editable accounts read the published JSON policy. This also
                # covers a crash after the file replace but before the SQL commit.
                periods = {}
                if any(account['period'].startswith(EDITABLE_PERIOD) for account in accounts):
                    periods = {item['id']: (item.get('limits') or {}).get('budget_period') or 'none'
                               for item in self.connections()}
                for account in accounts:
                    # A late success replaces its carried reservation with one
                    # debit in the resolution period. No reset or double charge.
                    period = account['period']
                    if period.startswith(EDITABLE_PERIOD):
                        current = periods.get(account['connection_id'], period.removeprefix(EDITABLE_PERIOD))
                        key = f"{period_key('day', now)}:{period_key(current, now)}"
                    else:
                        key = period_key(period, now)
                    conn.execute('''INSERT INTO nwc_budget_usage VALUES (?,?,?,?)
                        ON CONFLICT(connection_id,period_key) DO UPDATE SET spent_sat=spent_sat+excluded.spent_sat''',
                        (account['connection_id'], row['backend_id'], key, row['amount_sat']))
            conn.execute('UPDATE nwc_budget_reservations SET state=?,updated_at=? WHERE event_id=? AND state=\'reserved\'',
                         (state, now, event_id))

    def pending(self, backend_id=None, *, ready_only=False):
        with self.transaction() as conn:
            self._ensure(conn, int(time.time()))
            return [dict(row) for row in conn.execute('''SELECT * FROM nwc_budget_reservations
                WHERE state='reserved' AND (? IS NULL OR backend_id=?) AND (?=0 OR in_flight=0)
                ORDER BY created_at,event_id''', (backend_id, backend_id, int(ready_only)))]
