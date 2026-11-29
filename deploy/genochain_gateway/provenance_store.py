"""GenoChain gateway — SQLite connection helpers, provenance schema migration, and pin commit generation (DAO).

Split from the original single-file `deploy/ipfs_access_gateway.py` (Wave 10 RC4 Phase 3a, AST-identical),
then Phase 3b routed every provenance SQL statement through `provenance_store.ProvenanceStore`,
verified by scripts/audit/verify_gateway_split_ast.py --allow-delta (verbatim SQL parity).
"""
import os
import sqlite3
import threading
from contextlib import contextmanager


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> bool:
    """Backward-compatible SQLite ALTER TABLE migration helper for upgraded persistent state DBs."""
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
        return True
    return False


def _migrate_upload_provenance_sha_verified(conn: sqlite3.Connection) -> None:
    """
    Ensure upload_provenance.sha_verified exists (1 = cryptographically gateway-hashed bytes,
    0 = unverified on-chain backfill). When migrating legacy DBs, ONLY mark rows whose
    (multihash, sha256) already exist in tracked_pins or pending_uploads as sha_verified = 1.
    """
    added = _ensure_column(conn, "upload_provenance", "sha_verified", "INTEGER NOT NULL DEFAULT 0")
    if added:
        conn.execute(
            """
            UPDATE upload_provenance
            SET sha_verified = 1
            WHERE sha256 != ''
              AND (
                EXISTS (
                    SELECT 1 FROM tracked_pins tp
                    WHERE tp.multihash = upload_provenance.multihash
                      AND tp.sha256 = upload_provenance.sha256
                )
                OR EXISTS (
                    SELECT 1 FROM pending_uploads pu
                    WHERE pu.multihash = upload_provenance.multihash
                      AND pu.sha256 = upload_provenance.sha256
                )
              )
            """
        )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_upload_provenance_sha_verified "
        "ON upload_provenance(sha256, sha_verified, created_at)"
    )


def _read_pin_commit_generation(conn: sqlite3.Connection) -> int:
    """Read monotonic pin_commit_generation counter from shared SQLite gdpr_meta (SW-V7-S2-M02)."""
    row = conn.execute("SELECT v FROM gdpr_meta WHERE k = 'pin_commit_generation'").fetchone()
    if row and row[0] is not None and str(row[0]).lstrip("-").isdigit():
        return int(row[0])
    return 0


def _bump_pin_commit_generation(conn: sqlite3.Connection) -> int:
    """Atomically increment monotonic pin_commit_generation inside an active BEGIN IMMEDIATE transaction."""
    new_gen = _read_pin_commit_generation(conn) + 1
    conn.execute(
        "INSERT INTO gdpr_meta(k, v) VALUES('pin_commit_generation', ?) "
        "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        (str(new_gen),),
    )
    return new_gen


def _open_sqlite_db(db_path: str) -> sqlite3.Connection:
    """Open a thread-safe SQLite connection in WAL autocommit mode so explicit BEGIN IMMEDIATE honors busy_timeout."""
    target = str(db_path or ":memory:").strip() or ":memory:"
    if target != ":memory:":
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=10.0, isolation_level=None)
    if target != ":memory:":
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def _sqlite_write_tx(conn: sqlite3.Connection):
    """Execute SQLite mutations inside BEGIN IMMEDIATE so multi-connection WAL writes honor busy_timeout."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


class _MultihashPinLockPool:
    """
    IPFS-06: Per-multihash reentrant lock pool shared between UploadRateLimiter (resume_check_and_hold /
    mint-state updates) and GdprErasureReconciler (reconcile_orphan_uploads). Always acquires locks in
    strict lexicographical sorted(mhs) order to guarantee zero deadlocks across multi-CID bundles.
    """

    def __init__(self):
        self._guard = threading.Lock()
        self._locks: dict[str, tuple[threading.RLock, int]] = {}

    @contextmanager
    def acquire_multihashes(self, multihashes):
        keys = sorted({str(mh).strip() for mh in (multihashes or []) if str(mh or "").strip()})
        if not keys:
            yield
            return
        acquired: list[tuple[str, threading.RLock]] = []
        with self._guard:
            for k in keys:
                entry = self._locks.get(k)
                if entry is None:
                    rlk = threading.RLock()
                    self._locks[k] = (rlk, 1)
                else:
                    rlk, cnt = entry
                    self._locks[k] = (rlk, cnt + 1)
                acquired.append((k, rlk))
        entered: list[threading.RLock] = []
        try:
            for _k, rlk in acquired:
                rlk.acquire()
                entered.append(rlk)
            yield
        finally:
            for rlk in reversed(entered):
                try:
                    rlk.release()
                except Exception:
                    pass
            with self._guard:
                for k, _rlk in acquired:
                    entry = self._locks.get(k)
                    if entry is not None:
                        rlk, cnt = entry
                        if cnt <= 1:
                            self._locks.pop(k, None)
                        else:
                            self._locks[k] = (rlk, cnt - 1)


class ProvenanceStore:
    """Single DAO for all provenance SQL (`upload_provenance`, `pending_provenance_purges`, `gdpr_meta`).

    Wave 10 RC4 Phase 3b: every provenance statement of the gateway lives here so a sibling sweep of the
    `sha_verified` precedence / authoritative-reader filter has exactly ONE place to look
    (enforced by scripts/audit/check_architecture_budget.py).

    Design constraints (zero behavior change):
      * Stateless: every method takes the caller's own `sqlite3.Connection` (UploadRateLimiter and
        GdprErasureReconciler keep their SEPARATE connections) and runs inside the caller's
        `_sqlite_write_tx` (`BEGIN IMMEDIATE`) when the caller holds one, preserving cross-process
        `pin_commit_generation` semantics.
      * Each method returns the raw `sqlite3.Cursor`, so callers keep their exact fetch semantics.
      * Level precedence is defined once: DIRECT (1) > CHILD (2) > UNVERIFIED (0); authoritative readers
        only trust rows with level > UNVERIFIED.
    """

    UNVERIFIED = 0  # unverified on-chain metadata backfill
    DIRECT = 1      # full-bytes SHA-256 verified gateway upload
    CHILD = 2       # SIWE-authenticated DAG-PB child leaf of a verified upload

    # Single source of truth for the level precedence 1 > 2 > 0 (used by every upsert).
    _LEVEL_PRECEDENCE_SQL = (
        "sha_verified = CASE "
        "WHEN upload_provenance.sha_verified = 1 OR excluded.sha_verified = 1 THEN 1 "
        "WHEN upload_provenance.sha_verified = 2 OR excluded.sha_verified = 2 THEN 2 "
        "ELSE 0 END"
    )
    _PROMOTE_UNVERIFIED_WHEN = "WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0"
    _UPLOADER_SQL = (
        f"uploader = CASE {_PROMOTE_UNVERIFIED_WHEN} THEN excluded.uploader ELSE upload_provenance.uploader END"
    )
    _CREATED_AT_MAX_SQL = (
        f"created_at = CASE {_PROMOTE_UNVERIFIED_WHEN} THEN excluded.created_at "
        "ELSE MAX(upload_provenance.created_at, excluded.created_at) END"
    )
    _CREATED_AT_SAME_OWNER_SQL = (
        f"created_at = CASE {_PROMOTE_UNVERIFIED_WHEN} THEN excluded.created_at "
        "WHEN upload_provenance.uploader = excluded.uploader THEN MAX(upload_provenance.created_at, excluded.created_at) "
        "ELSE upload_provenance.created_at END"
    )
    _SHA_FULL_SQL = (
        f"sha256 = CASE {_PROMOTE_UNVERIFIED_WHEN} THEN excluded.sha256 "
        "WHEN excluded.sha_verified = 1 AND excluded.sha256 != '' THEN excluded.sha256 "
        "WHEN upload_provenance.sha256 = '' AND excluded.sha256 != '' THEN excluded.sha256 "
        "ELSE upload_provenance.sha256 END"
    )
    _SHA_PROMOTE_ONLY_SQL = (
        f"sha256 = CASE {_PROMOTE_UNVERIFIED_WHEN} THEN excluded.sha256 ELSE upload_provenance.sha256 END"
    )
    _INSERT_HEAD = "INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified) "
    UPSERT_UPLOAD_SQL = (
        _INSERT_HEAD + "VALUES(?, ?, ?, ?, ?) ON CONFLICT(multihash) DO UPDATE SET "
        + ", ".join((_UPLOADER_SQL, _CREATED_AT_MAX_SQL, _SHA_FULL_SQL, _LEVEL_PRECEDENCE_SQL))
    )
    UPSERT_EXPLICIT_SQL = (
        _INSERT_HEAD + "VALUES(?, ?, ?, ?, ?) ON CONFLICT(multihash) DO UPDATE SET "
        + ", ".join((_UPLOADER_SQL, _CREATED_AT_SAME_OWNER_SQL, _SHA_FULL_SQL, _LEVEL_PRECEDENCE_SQL))
    )
    UPSERT_CHILD_LEAF_SQL = (
        _INSERT_HEAD + "VALUES(?, ?, ?, '', 2) ON CONFLICT(multihash) DO UPDATE SET "
        + ", ".join((_UPLOADER_SQL, _CREATED_AT_SAME_OWNER_SQL, _SHA_PROMOTE_ONLY_SQL, _LEVEL_PRECEDENCE_SQL))
    )
    BACKFILL_UNVERIFIED_SQL = (
        _INSERT_HEAD + "VALUES(?, ?, ?, ?, ?) ON CONFLICT(multihash) DO UPDATE SET "
        "sha256 = CASE WHEN upload_provenance.sha_verified = 0 AND upload_provenance.sha256 = '' "
        "AND excluded.sha256 != '' THEN excluded.sha256 ELSE upload_provenance.sha256 END"
    )

    # ------------------------------------------------------------------ schema
    @staticmethod
    def create_meta_table(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS gdpr_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def ensure_provenance_tables(conn: sqlite3.Connection) -> None:
        """Create/migrate upload_provenance + pending_provenance_purges (requires tracked_pins/pending_uploads)."""
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS upload_provenance (
                multihash TEXT PRIMARY KEY,
                uploader TEXT NOT NULL,
                created_at REAL NOT NULL,
                sha256 TEXT NOT NULL DEFAULT '',
                sha_verified INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        _ensure_column(conn, "upload_provenance", "sha256", "TEXT NOT NULL DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_upload_provenance_sha256 ON upload_provenance(sha256)")
        _migrate_upload_provenance_sha_verified(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_provenance_purges (
                multihash TEXT PRIMARY KEY,
                queued_at REAL NOT NULL,
                leaf_only INTEGER NOT NULL DEFAULT 0,
                owner_filter TEXT NOT NULL DEFAULT ''
            )
            """
        )
        _ensure_column(conn, "pending_provenance_purges", "leaf_only", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "pending_provenance_purges", "owner_filter", "TEXT NOT NULL DEFAULT ''")

    # ------------------------------------------------------------------ gdpr_meta
    @staticmethod
    def select_meta_all(conn: sqlite3.Connection) -> sqlite3.Cursor:
        return conn.execute("SELECT k, v FROM gdpr_meta")

    @staticmethod
    def select_meta_value(conn: sqlite3.Connection, key: str) -> sqlite3.Cursor:
        return conn.execute("SELECT v FROM gdpr_meta WHERE k = ?", (key,))

    @staticmethod
    def select_gc_state(conn: sqlite3.Connection) -> sqlite3.Cursor:
        return conn.execute("SELECT k, v FROM gdpr_meta WHERE k IN ('gc_pending', 'gc_generation')")

    @staticmethod
    def upsert_meta_many(conn: sqlite3.Connection, pairs) -> sqlite3.Cursor:
        return conn.executemany(
            "INSERT INTO gdpr_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            pairs,
        )

    read_pin_generation = staticmethod(_read_pin_commit_generation)
    bump_pin_generation = staticmethod(_bump_pin_commit_generation)

    # ------------------------------------------------------------------ authoritative readers (level > 0)
    @staticmethod
    def select_authoritative_uploader(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0", (mh,))

    @staticmethod
    def exists_authoritative(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT 1 FROM upload_provenance WHERE multihash = ? AND sha_verified > 0 LIMIT 1", (mh,))

    @staticmethod
    def select_authoritative_uploaders_in(conn: sqlite3.Connection, mhs) -> sqlite3.Cursor:
        mhs = list(mhs)
        placeholders = ",".join("?" for _ in mhs)
        return conn.execute(
            f"SELECT multihash, uploader FROM upload_provenance WHERE sha_verified > 0 AND multihash IN ({placeholders})",
            mhs,
        )

    @staticmethod
    def select_direct_uploaders_by_sha(conn: sqlite3.Connection, sha: str) -> sqlite3.Cursor:
        return conn.execute(
            "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 ORDER BY created_at ASC, rowid ASC",
            (sha,),
        )

    @staticmethod
    def select_first_direct_uploader_by_sha(conn: sqlite3.Connection, sha: str) -> sqlite3.Cursor:
        return conn.execute(
            "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
            "ORDER BY created_at ASC, rowid ASC LIMIT 1",
            (sha,),
        )

    @staticmethod
    def select_direct_multihashes_by_sha(conn: sqlite3.Connection, sha: str) -> sqlite3.Cursor:
        return conn.execute("SELECT multihash FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1", (sha,))

    # ------------------------------------------------------------------ raw readers (any level)
    @staticmethod
    def select_uploader_any(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT uploader FROM upload_provenance WHERE multihash = ?", (mh,))

    @staticmethod
    def select_uploader_level(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT uploader, sha_verified FROM upload_provenance WHERE multihash = ?", (mh,))

    @staticmethod
    def select_details(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (mh,))

    @staticmethod
    def select_created_at(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT created_at FROM upload_provenance WHERE multihash = ?", (mh,))

    # ------------------------------------------------------------------ writers
    @classmethod
    def upsert_upload(cls, conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, uploader, created_at, sha256, level) upsert used by commit/record_pending_upload."""
        return conn.execute(cls.UPSERT_UPLOAD_SQL, params)

    @classmethod
    def upsert_explicit(cls, conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, uploader, created_at, sha256, level) upsert used by record_upload_provenance."""
        return conn.execute(cls.UPSERT_EXPLICIT_SQL, params)

    @classmethod
    def upsert_child_leaf(cls, conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, uploader, created_at) CHILD-level DAG leaf upsert."""
        return conn.execute(cls.UPSERT_CHILD_LEAF_SQL, params)

    @classmethod
    def backfill_unverified_many(cls, conn: sqlite3.Connection, rows) -> sqlite3.Cursor:
        return conn.executemany(cls.BACKFILL_UNVERIFIED_SQL, rows)

    @staticmethod
    def transfer_child_leaf(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(new_uploader, created_at, multihash): unconditional CHILD-level ownership transfer."""
        return conn.execute(
            "UPDATE upload_provenance SET uploader = ?, created_at = ?, sha256 = '', sha_verified = 2 WHERE multihash = ?",
            params,
        )

    @staticmethod
    def transfer_child_leaf_from(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(new_uploader, created_at, multihash, prior_uploader): transfer only if still CHILD-owned by prior."""
        return conn.execute(
            "UPDATE upload_provenance SET uploader = ?, created_at = ?, sha256 = '', sha_verified = 2 "
            "WHERE multihash = ? AND sha_verified = 2 AND uploader = ?",
            params,
        )

    @staticmethod
    def delete_by_multihashes(conn: sqlite3.Connection, rows) -> sqlite3.Cursor:
        return conn.executemany("DELETE FROM upload_provenance WHERE multihash = ?", rows)

    @staticmethod
    def delete_by_shas(conn: sqlite3.Connection, rows) -> sqlite3.Cursor:
        return conn.executemany("DELETE FROM upload_provenance WHERE sha256 = ?", rows)

    @staticmethod
    def delete_non_direct_owned_before(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, uploader, created_before): delete UNVERIFIED/CHILD rows of uploader created <= ts."""
        return conn.execute(
            "DELETE FROM upload_provenance WHERE multihash = ? AND sha_verified IN (0, 2) AND uploader = ? AND created_at <= ?",
            params,
        )

    @staticmethod
    def delete_created_before(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, created_before)."""
        return conn.execute("DELETE FROM upload_provenance WHERE multihash = ? AND created_at <= ?", params)

    # ------------------------------------------------------------------ pending_provenance_purges
    @staticmethod
    def delete_purge(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("DELETE FROM pending_provenance_purges WHERE multihash = ?", (mh,))

    @staticmethod
    def delete_leaf_purge(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("DELETE FROM pending_provenance_purges WHERE multihash = ? AND leaf_only = 1", (mh,))

    @staticmethod
    def delete_purge_queued_before(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, queued_before)."""
        return conn.execute("DELETE FROM pending_provenance_purges WHERE multihash = ? AND queued_at <= ?", params)

    @staticmethod
    def select_purge_filter(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute("SELECT leaf_only, owner_filter FROM pending_provenance_purges WHERE multihash = ?", (mh,))

    @staticmethod
    def select_purge(conn: sqlite3.Connection, mh: str) -> sqlite3.Cursor:
        return conn.execute(
            "SELECT queued_at, leaf_only, owner_filter FROM pending_provenance_purges WHERE multihash = ?", (mh,)
        )

    @staticmethod
    def update_purge(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(queued_at, leaf_only, owner_filter, multihash)."""
        return conn.execute(
            "UPDATE pending_provenance_purges SET queued_at = ?, leaf_only = ?, owner_filter = ? WHERE multihash = ?",
            params,
        )

    @staticmethod
    def insert_purge(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(multihash, queued_at, leaf_only, owner_filter)."""
        return conn.execute(
            "INSERT INTO pending_provenance_purges(multihash, queued_at, leaf_only, owner_filter) VALUES(?, ?, ?, ?)",
            params,
        )

    @staticmethod
    def select_all_purges(conn: sqlite3.Connection) -> sqlite3.Cursor:
        return conn.execute("SELECT multihash, queued_at, leaf_only, owner_filter FROM pending_provenance_purges")

    # ------------------------------------------------------------------ pending_upload_sessions (IPFS-06)
    @staticmethod
    def ensure_upload_sessions_table(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_upload_sessions (
                mint_session_id TEXT NOT NULL,
                cid TEXT NOT NULL,
                multihash TEXT NOT NULL,
                uploader TEXT NOT NULL,
                mint_stage TEXT NOT NULL DEFAULT 'uploaded',
                commit_hash TEXT NOT NULL DEFAULT '',
                commit_tx_hash TEXT NOT NULL DEFAULT '',
                register_tx_hash TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                hold_until INTEGER NOT NULL,
                PRIMARY KEY (mint_session_id, cid)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pending_upload_sessions_mh_hold "
            "ON pending_upload_sessions(multihash, hold_until)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pending_upload_sessions_uploader "
            "ON pending_upload_sessions(uploader, mint_session_id)"
        )

    @staticmethod
    def select_upload_session_created_at(conn: sqlite3.Connection, mint_session_id: str, cid: str) -> sqlite3.Cursor:
        return conn.execute(
            "SELECT created_at, uploader FROM pending_upload_sessions WHERE mint_session_id = ? AND cid = ?",
            (mint_session_id, cid),
        )

    @staticmethod
    def upsert_upload_session(conn: sqlite3.Connection, params) -> sqlite3.Cursor:
        """(mint_session_id, cid, multihash, uploader, mint_stage, commit_hash, commit_tx_hash, register_tx_hash, created_at, updated_at, hold_until)."""
        return conn.execute(
            """
            INSERT INTO pending_upload_sessions(
                mint_session_id, cid, multihash, uploader, mint_stage,
                commit_hash, commit_tx_hash, register_tx_hash, created_at, updated_at, hold_until
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mint_session_id, cid) DO UPDATE SET
                multihash = excluded.multihash,
                mint_stage = excluded.mint_stage,
                commit_hash = CASE WHEN excluded.commit_hash != '' THEN excluded.commit_hash ELSE pending_upload_sessions.commit_hash END,
                commit_tx_hash = CASE WHEN excluded.commit_tx_hash != '' THEN excluded.commit_tx_hash ELSE pending_upload_sessions.commit_tx_hash END,
                register_tx_hash = CASE WHEN excluded.register_tx_hash != '' THEN excluded.register_tx_hash ELSE pending_upload_sessions.register_tx_hash END,
                updated_at = excluded.updated_at,
                hold_until = excluded.hold_until
            """,
            params,
        )

    @staticmethod
    def delete_upload_session_rows(conn: sqlite3.Connection, mint_session_id: str, uploader: str, cids=None) -> sqlite3.Cursor:
        if cids:
            cid_list = [str(c).strip() for c in cids if str(c or "").strip()]
            if cid_list:
                ph = ",".join("?" for _ in cid_list)
                return conn.execute(
                    f"DELETE FROM pending_upload_sessions WHERE mint_session_id = ? AND uploader = ? AND cid IN ({ph})",
                    [mint_session_id, uploader, *cid_list],
                )
        return conn.execute(
            "DELETE FROM pending_upload_sessions WHERE mint_session_id = ? AND uploader = ?",
            (mint_session_id, uploader),
        )

    @staticmethod
    def has_active_upload_session(conn: sqlite3.Connection, multihash: str, now_ts: int) -> bool:
        if not multihash:
            return False
        row = conn.execute(
            "SELECT 1 FROM pending_upload_sessions WHERE multihash = ? AND hold_until > ? LIMIT 1",
            (multihash, int(now_ts)),
        ).fetchone()
        return row is not None

    @staticmethod
    def prune_expired_upload_sessions(conn: sqlite3.Connection, now_ts: int) -> sqlite3.Cursor:
        return conn.execute(
            "DELETE FROM pending_upload_sessions WHERE hold_until <= ?",
            (int(now_ts),),
        )

    @staticmethod
    def select_upload_sessions_for_multihash(conn: sqlite3.Connection, multihash: str) -> sqlite3.Cursor:
        return conn.execute(
            "SELECT mint_session_id, cid, uploader, mint_stage, created_at, hold_until "
            "FROM pending_upload_sessions WHERE multihash = ? ORDER BY created_at ASC",
            (multihash,),
        )

    @staticmethod
    def count_active_upload_sessions_for_uploader(conn: sqlite3.Connection, uploader: str, now_ts: int) -> int:
        row = conn.execute(
            "SELECT COUNT(DISTINCT mint_session_id) FROM pending_upload_sessions WHERE uploader = ? AND hold_until > ?",
            (uploader, int(now_ts)),
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    @staticmethod
    def count_active_upload_sessions_total(conn: sqlite3.Connection, now_ts: int) -> int:
        row = conn.execute(
            "SELECT COUNT(*) FROM pending_upload_sessions WHERE hold_until > ?",
            (int(now_ts),),
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    @staticmethod
    def has_active_session_id_for_uploader(conn: sqlite3.Connection, mint_session_id: str, uploader: str, now_ts: int) -> bool:
        row = conn.execute(
            "SELECT 1 FROM pending_upload_sessions WHERE mint_session_id = ? AND uploader = ? AND hold_until > ? LIMIT 1",
            (mint_session_id, uploader, int(now_ts)),
        ).fetchone()
        return row is not None

    @staticmethod
    def count_existing_active_upload_session_rows(
        conn: sqlite3.Connection, mint_session_id: str, uploader: str, cids, now_ts: int
    ) -> int:
        cid_list = sorted({str(c).strip() for c in (cids or []) if str(c or "").strip()})
        if not cid_list:
            return 0
        total = 0
        for off in range(0, len(cid_list), 500):
            batch = cid_list[off : off + 500]
            ph = ",".join("?" for _ in batch)
            row = conn.execute(
                f"SELECT COUNT(*) FROM pending_upload_sessions "
                f"WHERE mint_session_id = ? AND uploader = ? AND hold_until > ? AND cid IN ({ph})",
                [mint_session_id, uploader, int(now_ts), *batch],
            ).fetchone()
            total += int(row[0]) if row and row[0] is not None else 0
        return total
