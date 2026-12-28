"""Backend-scoped database cleanup primitives.

Not an HTTP endpoint. The caller must have stopped the application workers,
verified wallet ownership and quiesced every operation before calling this.
Cloudflare publications are withdrawn by the async startup coordinator before
local ownership evidence is erased. Other external stores remain separate.
"""
import re
import sqlite3
import time
from contextlib import closing

LND_ID = 'lnd-default'

# Direct ownership and derived wallet-id ownership in the current schema.
DIRECT_TABLES = (
    'tx_history', 'amp_payment_attempts', 'amp_incoming_scan', 'wallet_intents', 'wallet_accelerations', 'wallet_activity_times',
    'wallet_receive_addresses', 'wallet_explorer_settings',
    'wallet_notification_events', 'wallet_notification_wallets',
    'companion_phoenixd_push_start', 'backend_objects',
    'nwc_budget_accounts', 'nwc_budget_usage', 'nwc_budget_reservations',
    'wallet_fiat_references',
)
WALLET_PARENTS = (
    'wallet_receive_addresses', 'wallet_explorer_settings',
    'wallet_notification_events', 'wallet_notification_wallets',
)
WALLET_CHILDREN = (
    'wallet_explorer_deposits', 'wallet_explorer_cursors', 'wallet_splice_events',
    'wallet_notification_transactions',
)
SHARED_TABLES = frozenset({
    'contacts', 'contact_entries', 'companion_devices', 'companion_pairing_tokens',
    'companion_browser_actions', 'wallet_explorer_preferences',
    'wallet_explorer_certificates', 'wallet_rates', 'wallet_rate_meta',
    'wallet_provider_rates', 'nwc_request_claims', 'nwc_budget_meta',
    'wallet_historical_quotes', 'incoming_history_privacy',
})
KNOWN_TABLES = frozenset(DIRECT_TABLES + WALLET_CHILDREN) | SHARED_TABLES | {
    'offer_history', 'history_bip353', 'companion_push_events', 'companion_push_deliveries',
}


class CleanupBlocked(RuntimeError):
    """Cannot safely establish the scope or quiescence of a cleanup."""


def _validate_scope(conn, backend_id):
    if backend_id != LND_ID and not re.fullmatch(r'phoenixd-[0-9a-f]{32}', backend_id):
        raise ValueError('Invalid backend ID')
    names = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )}
    required = KNOWN_TABLES - SHARED_TABLES
    if not required <= names or names - KNOWN_TABLES:
        raise CleanupBlocked('Database schema is not recognized for cleanup')
    columns = {row[1] for row in conn.execute(
        'PRAGMA table_info(wallet_fiat_references)')}
    if 'backend_id' not in columns:
        raise CleanupBlocked('Historical fiat ownership is unavailable')
    for (owner,) in conn.execute(
            'SELECT DISTINCT backend_id FROM wallet_fiat_references'):
        if not isinstance(owner, str) or (
                owner != LND_ID and not re.fullmatch(r'phoenixd-[0-9a-f]{32}', owner)):
            raise CleanupBlocked('Unattributed historical fiat reference')
    # A wallet ID must never belong to two backends, even in different tables.
    ownership = ' UNION ALL '.join(
        f'SELECT wallet_id, backend_id FROM {table}' for table in WALLET_PARENTS
    )
    if conn.execute(f'''SELECT 1 FROM ({ownership}) GROUP BY wallet_id
                      HAVING COUNT(DISTINCT backend_id)>1 LIMIT 1''').fetchone():
        raise CleanupBlocked('Conflicting wallet ownership')
    # Orphans cannot be safely attributed to either wallet. Do not silently
    # claim that all records for the target were removed.
    known_ids = ' UNION '.join(f'SELECT wallet_id FROM {table}' for table in WALLET_PARENTS)
    for table in WALLET_CHILDREN:
        if conn.execute(f'SELECT 1 FROM {table} WHERE wallet_id NOT IN ({known_ids}) LIMIT 1').fetchone():
            raise CleanupBlocked('Unattributed wallet data')
    if conn.execute('''SELECT 1 FROM history_bip353 h LEFT JOIN offer_history o
                       ON h.history_id=o.id WHERE o.id IS NULL LIMIT 1''').fetchone():
        raise CleanupBlocked('Unattributed published offer')


def _assert_idle(conn, backend_id, now):
    if conn.execute("SELECT 1 FROM nwc_budget_reservations WHERE backend_id=? AND state='reserved' LIMIT 1",
                    (backend_id,)).fetchone():
        raise CleanupBlocked('Unresolved NWC budget reservation')
    if conn.execute("""SELECT 1 FROM tx_history WHERE backend_id=? AND direction='outgoing'
                      AND status IN ('pending','unknown') LIMIT 1""", (backend_id,)).fetchone():
        raise CleanupBlocked('Unresolved outgoing Lightning payment')
    if conn.execute("""SELECT 1 FROM amp_payment_attempts WHERE backend_id=?
        AND state IN ('prepared','submitted','in_flight') LIMIT 1""", (backend_id,)).fetchone():
        raise CleanupBlocked('Unresolved outgoing AMP payment')
    for table in ('wallet_intents', 'wallet_accelerations'):
        if conn.execute(f"""SELECT 1 FROM {table} WHERE backend_id=? AND
            (status IN ('sending','unknown') OR (status='prepared' AND expires_at>?)) LIMIT 1""",
            (backend_id, now)).fetchone():
            raise CleanupBlocked('Unresolved on-chain operation')


def _scoped_predicates(backend_id):
    wallet_ids = ' UNION '.join(
        f'SELECT wallet_id FROM {table} WHERE backend_id=?' for table in WALLET_PARENTS
    )
    offers = '''SELECT h.id FROM offer_history h LEFT JOIN backend_objects o
                ON o.object_type='offer' AND o.identifier=h.offer
                WHERE COALESCE(o.backend_id,?)=?'''
    # LND Lightning events use an unprefixed payment hash; all other events
    # (including LND on-chain) have an exact backend prefix.
    prefix = backend_id + ':'
    events = 'substr(payment_hash,1,?)=?'
    args = (len(prefix), prefix)
    if backend_id == LND_ID:
        events += " OR instr(payment_hash, ':')=0"
    return [
        ('companion_push_deliveries', f'event_id IN (SELECT id FROM companion_push_events WHERE {events})', args),
        ('companion_push_events', events, args),
        ('history_bip353', f'history_id IN ({offers})', (LND_ID, backend_id)),
        ('offer_history', f'id IN ({offers})', (LND_ID, backend_id)),
        *((table, f'wallet_id IN ({wallet_ids})', (backend_id,) * len(WALLET_PARENTS)) for table in WALLET_CHILDREN),
        *((table, 'backend_id=?', (backend_id,)) for table in DIRECT_TABLES),
    ]


def inspect_database(conn, backend_id):
    """Read-only counts. No secret values, node IDs or addresses are returned."""
    _validate_scope(conn, backend_id)
    return {table: conn.execute(f'SELECT COUNT(*) FROM {table} WHERE {predicate}', args).fetchone()[0]
            for table, predicate, args in _scoped_predicates(backend_id)}


def purge_database(conn, backend_id, *, now=None):
    """Delete scoped rows atomically on an EXCLUSIVE, offline database.

    Does not remove filesystem snapshots, shared configuration, remote data
    or guarantee physical erasure on SSDs. No partial deletion on SQL failure.
    """
    if conn.in_transaction:
        raise CleanupBlocked('An idle database connection is required')
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA secure_delete=ON')
    conn.execute('BEGIN EXCLUSIVE')
    try:
        _validate_scope(conn, backend_id)
        _assert_idle(conn, backend_id, int(time.time()) if now is None else now)
        counts = inspect_database(conn, backend_id)
        for table, predicate, args in _scoped_predicates(backend_id):
            conn.execute(f'DELETE FROM {table} WHERE {predicate}', args)
        if any(inspect_database(conn, backend_id).values()):
            raise CleanupBlocked('Scoped rows remain after cleanup')
        if backend_id == LND_ID:
            conn.execute("""INSERT INTO incoming_history_privacy VALUES (?,?)
                ON CONFLICT(backend_id) DO UPDATE SET deleted_through=
                    MAX(deleted_through, excluded.deleted_through)""",
                (backend_id, int(time.time()) if now is None else now))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return counts


# The live API only schedules a job. The destructive phase runs on the next
# startup, before ANY wallet, NWC, zap, notification or explorer worker starts.
# A durable journal makes a partially completed operation retryable; it never
# silently enables a removed wallet or returns to normal service mid-purge.
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import tempfile

from backend.local_secret_key import _fsync_directory, load_key
from backend.config import config_write_transaction

UNASSIGNED = 'unassigned'
JOB_VERSION = 1


def _read_json(path, default):
    path = Path(path)
    if path.is_symlink():
        raise CleanupBlocked('Cleanup cannot follow symlinks')
    if not path.exists():
        return copy.deepcopy(default)
    with path.open(encoding='utf-8') as handle:
        return json.load(handle)


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.parent.is_symlink():
        raise CleanupBlocked('Cleanup cannot follow symlinks')
    fd, tmp = tempfile.mkstemp(prefix='.privacy-write-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _fsync_directory(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def retained_backends(cfg):
    settings = cfg.get('lightning_backend') or {}
    lnd = settings.get('lnd') or {}
    result = []
    if (lnd.get('removed') and not lnd.get('enabled') and not lnd.get('access_requested')
            and (lnd.get('node_id') or lnd.get('removed_at'))):
        result.append(LND_ID)
    current = (settings.get('phoenixd') or {}).get('id')
    result.extend(sorted({value for value in (settings.get('detached_phoenixd') or {}).values()
                          if isinstance(value,str) and re.fullmatch(r'phoenixd-[0-9a-f]{32}',value)
                          and value != current}))
    return [backend for backend in result if backend != settings.get('active')]


def _detached_fingerprint(cfg, backend_id):
    if backend_id not in retained_backends(cfg):
        raise CleanupBlocked('Remove the backend before deleting retained data')
    settings = cfg['lightning_backend']
    value = settings['lnd'] if backend_id == LND_ID else sorted(
        node for node, ident in settings.get('detached_phoenixd', {}).items() if ident == backend_id)
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _assert_detached(cfg, backend_id):
    settings = cfg.get('lightning_backend') or {}
    if settings.get('active') == backend_id or (settings.get('phoenixd') or {}).get('id') == backend_id:
        raise CleanupBlocked('Backend must remain removed')
    if backend_id == LND_ID:
        lnd = settings.get('lnd') or {}
        if not lnd.get('removed') or lnd.get('enabled') or lnd.get('access_requested'):
            raise CleanupBlocked('LND must remain removed')


def _owner(item):
    if not isinstance(item, dict):
        raise CleanupBlocked('Invalid retained metadata')
    owner = item.get('backend_id', LND_ID)
    if not isinstance(owner, str) or (owner != LND_ID and not re.fullmatch(r'phoenixd-[0-9a-f]{32}', owner)):
        raise CleanupBlocked('Unattributed retained metadata')
    return owner


def _alias_name(value):
    return str(value or '').strip().lower().split('@', 1)[0]


def alias_digest(name, key):
    return hmac.new(key, b'bolt12-pay:retired-alias:v1\0' + _alias_name(name).encode(), hashlib.sha256).hexdigest()


def purged_alias(cfg, name, key_path):
    digests = cfg.get('purged_payment_alias_digests') or []
    if not digests:
        return False
    # If the safety key was lost, refuse fallback routing rather than send
    # a deleted alias's payments to an unrelated wallet.
    try:
        key = load_key(key_path, existing_store=True)
        return alias_digest(name, key) in digests
    except (OSError, RuntimeError, ValueError):
        return True


def _metadata_plan(cfg, nwc, backend_id, history_aliases, key=None):
    _assert_detached(cfg, backend_id)
    if not isinstance(nwc, list):
        raise CleanupBlocked('Invalid NWC connection store')
    result = copy.deepcopy(cfg)
    settings = result['lightning_backend']
    aliases = result.get('aliases') or {}
    zaps = result.get('pending_zaps') or {}
    if not isinstance(aliases, dict) or not isinstance(zaps, dict):
        raise CleanupBlocked('Invalid retained metadata')
    names = {_alias_name(name) for name, item in aliases.items() if _owner(item) == backend_id}
    names.update(_alias_name(name) for name in history_aliases)
    names.update(str(item.get('dns_name') or '').split('.user._bitcoin-payment.',1)[0]
                 for item in result.get('bip353_publications', []) if _owner(item) == backend_id)
    result['aliases'] = {name: item for name, item in aliases.items() if _owner(item) != backend_id}
    result['pending_zaps'] = {name: item for name, item in zaps.items() if _owner(item) != backend_id}
    result['bip353_publications'] = [item for item in result.get('bip353_publications', [])
                                    if _owner(item) != backend_id]
    if result.get('public_standard_offer') is not None and _owner(result['public_standard_offer']) == backend_id:
        result['public_standard_offer'] = None
    if result.get('public_receiving_backend_id') == backend_id:
        old_address = result.get('public_bolt12_address') or ''
        names.update(_alias_name(result.get(name)) for name in ('public_bolt12_address','public_lnurl_address'))
        # The receiving domain and URL are shared transport configuration;
        # preserve them so aliases of the other backend remain accessible.
        if not result.get('bip353_base_domain') and '@' in old_address:
            result['bip353_base_domain'] = old_address.split('@',1)[1]
        result['public_bolt12_address'] = ''
        result['public_lnurl_address'] = ''
        result['public_receiving_backend_id'] = UNASSIGNED
    if backend_id == LND_ID:
        old = settings.get('lnd') or {}
        # Preserve the fact that the local key is required, not the old node ID.
        settings['lnd'] = {'enabled':False,'removed':True,'access_requested':False,
                           'local_key_required':bool(old.get('local_key_required')),
                           'revision':old.get('revision')}
    else:
        settings['detached_phoenixd'] = {node: ident for node, ident in (settings.get('detached_phoenixd') or {}).items()
                                       if ident != backend_id}
        settings['hidden_phoenixd_aliases'] = [ident for ident in settings.get('hidden_phoenixd_aliases', [])
                                              if ident != backend_id]
    names.discard('')
    # Do not retain plain alias names for shared LNURL fallback protection.
    # The tombstones are minimal keyed digests; intentional explicit alias
    # creation takes precedence. No old wallet identity or payment is retained.
    if names and key is not None:
        result['purged_payment_alias_digests'] = sorted(set(result.get('purged_payment_alias_digests', [])) |
                                                        {alias_digest(name,key) for name in names})
        result['retired_payment_aliases'] = [name for name in result.get('retired_payment_aliases', [])
                                              if _alias_name(name) not in names]
    return result, [item for item in nwc if _owner(item) != backend_id], names


def dns_cleanup_records(conn, cfg, backend_id):
    """Exact names and offers, never ownership inferred from a DNS name alone.

    Legacy generated offers belong to LND unless explicitly registered. A
    legacy default offer absent from all local stores cannot be safely claimed.
    Empty offer sets deliberately retain such records for manual review.
    """
    owners = {}
    def own(offer, owner):
        if offer:
            owners.setdefault(offer, set()).add(owner)

    for offer, owner in conn.execute("SELECT identifier, backend_id FROM backend_objects WHERE object_type='offer'"):
        own(offer, owner)
    history = conn.execute('''SELECT h.offer, COALESCE(o.backend_id,?) FROM offer_history h
        LEFT JOIN backend_objects o ON o.object_type='offer' AND o.identifier=h.offer''', (LND_ID,)).fetchall()
    for offer, owner in history:
        own(offer, owner)
    aliases = cfg.get('aliases') or {}
    publications = cfg.get('bip353_publications') or []
    for item in [*aliases.values(), *publications]:
        own(item.get('last_offer') or item.get('offer'), _owner(item))
    offers = {offer for offer, values in owners.items() if values == {backend_id}}
    records = {}
    def add(name, expected):
        name = str(name or '').strip().lower().rstrip('.')
        if re.fullmatch(r'[a-z0-9._-]{1,64}\.user\._bitcoin-payment\.[a-z0-9.-]+', name):
            records.setdefault(name, set()).update(set(expected) & offers)

    cf = cfg.get('cloudflare') or {}
    zone = str(cf.get('zone_name') or '').strip().lower().rstrip('.')
    public = str(cfg.get('public_bolt12_address') or '').strip().lower()
    domain = (cfg.get('bip353_base_domain') or (public.split('@',1)[1] if '@' in public else '')
              or cfg.get('lnurl_base_domain') or zone)
    unverified = set()
    for name, item in aliases.items():
        if _owner(item) == backend_id:
            expected = {item.get('last_offer')} - {None, ''}
            if item.get('dns_zone_id'):
                # New publications have exact zone evidence. Never infer an
                # alternative name or reuse a recorded name in another zone.
                if (item['dns_zone_id'] != cf.get('zone_id')
                        or str(item.get('dns_content') or '').strip().strip('"')
                           != 'bitcoin:?lno=' + str(item.get('last_offer') or '')):
                    unverified.add(item.get('dns_name'))
                    continue
                add(item.get('dns_name'), expected)
            else:
                add(item.get('dns_name'), expected)
                for suffix in {domain, zone} - {None, ''}:
                    add(f'{name}.user._bitcoin-payment.{suffix}', expected)
    # Older standalone/offline databases may not yet have been migrated.
    columns = {row[1] for row in conn.execute('PRAGMA table_info(history_bip353)')}
    evidence = ('b.dns_zone_id, b.published_offer' if {'dns_zone_id','published_offer'} <= columns
                else 'NULL, NULL')
    for name, offer, owner, saved_zone, saved_offer in conn.execute(f'''SELECT b.dns_name, h.offer,
        COALESCE(o.backend_id,?), {evidence}
        FROM history_bip353 b JOIN offer_history h ON h.id=b.history_id
        LEFT JOIN backend_objects o ON o.object_type='offer' AND o.identifier=h.offer''', (LND_ID,)):
        if owner == backend_id:
            if ((saved_zone or saved_offer)
                    and (saved_zone != cf.get('zone_id') or saved_offer != offer)):
                unverified.add(name)
            else:
                add(name, {offer})
    for item in publications:
        if _owner(item) == backend_id:
            # A changed zone must never make an old record deletable in a new zone.
            if item.get('zone_id') != cf.get('zone_id'):
                unverified.add(item.get('dns_name'))
            else:
                add(item.get('dns_name'), {item.get('offer')})
    if cfg.get('public_receiving_backend_id', LND_ID) == backend_id and '@' in public:
        user, suffix = public.split('@',1)
        add(f'{user}.user._bitcoin-payment.{suffix}', offers)
    for name in unverified:
        add(name, set())
        normalized = str(name or '').strip().lower().rstrip('.')
        if normalized in records:
            records[normalized].clear()
    return records


class CleanupStore:
    """One persistent job, executed only by startup with no running workers."""
    def __init__(self, data_dir, config_path, db_path, nwc_path, *, managed_lndk=False):
        self.root = Path(data_dir)
        self.config = Path(config_path)
        self.db = Path(db_path)
        self.nwc = Path(nwc_path)
        self.job = self.root / 'config' / 'privacy-cleanup.json'
        self.alias_key = self.root / 'config' / 'privacy-alias.key'
        self.managed_lndk = managed_lndk

    def read_job(self):
        value = _read_json(self.job, {})
        if not isinstance(value,dict) or (value and value.get('version') != JOB_VERSION):
            raise CleanupBlocked('Invalid privacy cleanup journal')
        if value and value.get('state') not in {'pending','applying','complete','blocked'}:
            raise CleanupBlocked('Invalid privacy cleanup state')
        return value

    def status(self):
        job = self.read_job()
        return job.get('state','idle')

    def pending(self):
        return self.status() in {'pending','applying'}

    def _guard_paths(self, backend_id):
        if os.getenv("WEB_CONCURRENCY", "1") != "1":
            raise CleanupBlocked("Privacy cleanup requires a single app worker")
        if self.root.is_symlink() or self.root.resolve() != self.db.parent.resolve():
            raise CleanupBlocked('Unexpected application data directory')
        for path in (self.config,self.db,self.nwc,self.job,self.alias_key):
            if path.is_symlink() or path.parent.is_symlink() or not path.resolve().is_relative_to(self.root.resolve()):
                raise CleanupBlocked('Unexpected application storage path')
        backups = self.root / 'backups'
        if backups.is_symlink() or (backups.exists() and (not backups.is_dir() or any(backups.iterdir()))):
            raise CleanupBlocked('Local app backups must be moved outside the app before cleanup')
        for folder in {self.config.parent,self.nwc.parent}:
            if folder.exists() and any(p.name.startswith(('.config-','.nwc-','.nostr-store-')) for p in folder.iterdir()):
                raise CleanupBlocked('An interrupted configuration write must be resolved before cleanup')
        if backend_id == LND_ID and self.managed_lndk:
            folder = self.root / 'lndk'
            configured = Path(os.getenv('LNDK_DATA_DIR','/data/lndk'))
            if configured.resolve() != folder.resolve():
                raise CleanupBlocked('Managed LNDK data path is not the default app directory')
            if folder.is_symlink() or folder.is_mount():
                raise CleanupBlocked('Managed LNDK data path is externally mounted')
            mountinfo = Path('/proc/self/mountinfo')
            if mountinfo.exists():
                for line in mountinfo.read_text().splitlines():
                    mount = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1),8)), line.split()[4])
                    if Path(mount).is_relative_to(folder.resolve()):
                        raise CleanupBlocked('Managed LNDK data path contains a mount')
            if folder.exists():
                for root, dirs, _ in os.walk(folder, followlinks=False):
                    if any((Path(root)/d).is_mount() for d in dirs):
                        raise CleanupBlocked('Managed LNDK data contains a mount')

    def _read_state(self):
        cfg = _read_json(self.config, None)
        if not isinstance(cfg,dict):
            raise CleanupBlocked('App configuration unavailable')
        nwc = _read_json(self.nwc, [])
        return cfg,nwc

    def _preflight(self, backend_id, *, fingerprint=None):
        self._guard_paths(backend_id)
        cfg,nwc = self._read_state()
        _assert_detached(cfg, backend_id)
        if fingerprint is not None and _detached_fingerprint(cfg,backend_id) != fingerprint:
            raise CleanupBlocked('Backend changed after confirmation')
        if not self.db.is_file():
            raise CleanupBlocked('Application database unavailable')
        with closing(sqlite3.connect(self.db)) as conn:
            counts = inspect_database(conn,backend_id)
            _assert_idle(conn,backend_id,int(time.time()))
            _,where,args = next(entry for entry in _scoped_predicates(backend_id) if entry[0]=='history_bip353')
            names = [row[0] for row in conn.execute(f'SELECT alias FROM history_bip353 WHERE {where}',args)]
        _metadata_plan(cfg,nwc,backend_id,names)
        return cfg,nwc,names,counts

    def schedule(self, backend_id):
        if self.pending():
            raise CleanupBlocked('A privacy cleanup is already pending')
        cfg,_ = self._read_state()
        fingerprint = _detached_fingerprint(cfg,backend_id)
        cfg,_,_,counts = self._preflight(backend_id,fingerprint=fingerprint)
        if cfg.get('dns_mode') == 'cloudflare':
            with closing(sqlite3.connect(self.db)) as conn:
                records = dns_cleanup_records(conn,cfg,backend_id)
            cf = cfg.get('cloudflare') or {}
            if records and not all(str(cf.get(key) or '').strip() for key in ('zone_id','zone_name','api_token')):
                raise CleanupBlocked('Cloudflare configuration is required before cleanup')
        _write_json(self.job, {'version':JOB_VERSION,'state':'pending','backend_id':backend_id,
                               'fingerprint':fingerprint})
        return counts

    def cancel(self):
        if self.status() != 'pending':
            raise CleanupBlocked('No cancellable privacy cleanup')
        self.job.unlink()
        _fsync_directory(self.job.parent)

    def begin_at_startup(self):
        job = self.read_job()
        if job.get('state') not in {'pending','applying'}:
            return False
        backend_id = job.get('backend_id')
        if job['state'] == 'pending':
            try:
                self._preflight(backend_id,fingerprint=job['fingerprint'])
            except (CleanupBlocked,OSError,ValueError,KeyError,sqlite3.Error):
                # Nothing was deleted. Do not store the old identity or error
                # details in a status record visible to other consumers.
                _write_json(self.job,{'version':JOB_VERSION,'state':'blocked'})
                return False
            _write_json(self.job,{**job,'state':'applying'})
        return True

    def dns_plan(self):
        job = self.read_job()
        cfg,_,_,_ = self._preflight(job['backend_id'])
        with closing(sqlite3.connect(self.db)) as conn:
            return cfg, dns_cleanup_records(conn,cfg,job['backend_id'])

    def finish_dns(self, manual_count):
        job = self.read_job()
        if job.get('state') != 'applying':
            raise CleanupBlocked('Cleanup is not applying')
        _write_json(self.job,{**job,'dns_complete':True,'manual_dns_count':manual_count})

    def apply_at_startup(self):
        # Serialize the configuration snapshot and local metadata replacement
        # against all cooperating config writers, including password resets.
        # Do not keep this lock during remote DNS work or the database VACUUM.
        with config_write_transaction(self.config):
            if not self.begin_at_startup():
                return
            job = self.read_job()
            backend_id = job['backend_id']
            # From this point any failure keeps startup closed until a successful
            # retry. Every write is idempotent and the journal persists across crashes.
            cfg,nwc,names,_ = self._preflight(backend_id)
            if cfg.get('dns_mode') == 'cloudflare' and not job.get('dns_complete'):
                raise CleanupBlocked('Cloudflare cleanup must finish before local data deletion')
            # Abandoned temporary files from this journal may contain metadata.
            for folder in {self.config.parent,self.nwc.parent,self.job.parent}:
                for temporary in folder.glob('.privacy-write-*'):
                    temporary.unlink()
                if folder.exists():
                    _fsync_directory(folder)
            _,_,all_names = _metadata_plan(cfg,nwc,backend_id,names)
            key = load_key(self.alias_key,existing_store=bool(cfg.get('purged_payment_alias_digests'))) if all_names else None
            cleaned,remaining,_ = _metadata_plan(cfg,nwc,backend_id,names,key)
            _write_json(self.config,cleaned)
            if self.nwc.exists():
                _write_json(self.nwc,remaining)
        with closing(sqlite3.connect(self.db)) as conn:
            purge_database(conn,backend_id)
            if conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:
                raise CleanupBlocked('Database is not exclusively available')
            conn.execute('VACUUM')
            if conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:
                raise CleanupBlocked('Database is not exclusively available')
        if backend_id == LND_ID and self.managed_lndk:
            folder = self.root / 'lndk'
            if folder.exists():
                shutil.rmtree(folder)
                _fsync_directory(self.root)
        _write_json(self.job,{'version':JOB_VERSION,'state':'complete',
                              'manual_dns_count':job.get('manual_dns_count',0)})
