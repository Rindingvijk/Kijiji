//! Tier-1 Durable Encrypted Local SQLite Persistence (`crates/app-runtime/src/security/sqlite_persistence.rs`).
//!
//! Implements `ARCH-M2S1-001` §3 (`SEC-M21-04`, `SEC-M21-05`, `QA-M21-01`):
//! - Per-row `XChaCha20-Poly1305` AEAD keyed by RFC 5869 HKDF-SHA256 domain-separated subkeys
//!   derived from the transient 32-byte Master Storage Key (`ZeroizeOnDrop`).
//! - Canonical length-prefixed versioned AAD binding `(envelope_version=1, namespace, key)`.
//! - Strict 4-namespace exact allowlist (`vault_personal`, `vault_shop`, `app_state`,
//!   `merchant_payout_pins`) with hard vault isolation (`LocalPersistencePort` NEVER touches
//!   vault namespaces and NEVER deletes/wipes vaults or `merchant_payout_pins`).
//! - Injected `Arc<dyn ClockPort>` + `Arc<dyn EntropyPort>` (zero `SystemTime::now()` / `unixepoch()`).
//! - Dedicated single-threaded Tokio worker (`max_connections(1)`), per-connection SQLite PRAGMAs
//!   (`journal_mode=WAL`, `synchronous=FULL`, `secure_delete=ON`, `temp_store=MEMORY`, `foreign_keys=ON`),
//!   disabled statement logging, POSIX `0600` permissions on Unix, and deterministic clean pool close on `Drop`.
//! - Fail-closed path hygiene guard (`validate_client_db_path`) that NEVER echoes paths or MSK material
//!   in `DomainError.safe_detail`.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use core_custody::{derive_storage_subkeys, StorageSubkeys};
use core_ports::{ClockPort, EntropyPort, LocalPersistencePort};
use core_types::{DomainError, ErrorCode};
use sqlx::{
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
    },
    ConnectOptions, Row,
};
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use zeroize::Zeroizing;

/// Exact allowlisted namespace for Personal `SeparatedKeyVault` sealed record.
pub const NS_VAULT_PERSONAL: &str = "vault_personal";
/// Exact allowlisted namespace for Shop `SeparatedKeyVault` sealed record.
pub const NS_VAULT_SHOP: &str = "vault_shop";
/// Exact allowlisted namespace for durable non-custody community/profile application state.
pub const NS_APP_STATE: &str = "app_state";
/// Exact allowlisted namespace for durable customer-side merchant payout anti-swap pins.
pub const NS_MERCHANT_PAYOUT_PINS: &str = "merchant_payout_pins";

/// Canonical single-row key under `vault_personal` and `vault_shop`.
pub const VAULT_SLOT_KEY: &str = "primary_v1";

const CLIENT_SQLITE_INIT_SQL: &str =
    include_str!("../../../../migrations/client_sqlite/0001_init.sql");

const ENVELOPE_VERSION: i64 = 1;
const ENVELOPE_VERSION_U8: u8 = 1;
const AAD_DOMAIN_PREFIX: &[u8] = b"kijiji:kv:v1";
const NONCE_LEN: usize = 24;
const MIN_CIPHERTEXT_LEN: usize = 16;
const MAX_NAMESPACE_LEN: usize = 64;
const MAX_KEY_LEN: usize = 128;
const MAX_DB_FILENAME_LEN: usize = 128;
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const FORBIDDEN_ROOT_PREFIXES: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/sdcard",
    "/storage/emulated",
    "/data/local/tmp",
];

fn storage_err(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(
        ErrorCode::KeystoreUnavailable,
        "app-runtime::sqlite_persistence",
        trace_id,
    )
    .with_detail(detail)
}

fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let acc = bytes.iter().fold(0u8, |a, &b| a | b);
    std::hint::black_box(acc) == 0
}

fn is_printable_ascii_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn validate_namespace_any(namespace: &str, trace_id: &str) -> Result<(), DomainError> {
    if !is_printable_ascii_token(namespace, MAX_NAMESPACE_LEN) {
        return Err(storage_err(
            trace_id,
            "storage namespace must be printable ASCII within 1..=64 bytes",
        ));
    }
    match namespace {
        NS_VAULT_PERSONAL | NS_VAULT_SHOP | NS_APP_STATE | NS_MERCHANT_PAYOUT_PINS => Ok(()),
        _ => Err(storage_err(trace_id, "storage namespace is not allowlisted")),
    }
}

fn validate_vault_namespace(namespace: &str, trace_id: &str) -> Result<(), DomainError> {
    validate_namespace_any(namespace, trace_id)?;
    match namespace {
        NS_VAULT_PERSONAL | NS_VAULT_SHOP => Ok(()),
        _ => Err(storage_err(
            trace_id,
            "vault seal/unseal strictly requires vault_personal or vault_shop",
        )),
    }
}

fn validate_port_rw_namespace(namespace: &str, trace_id: &str) -> Result<(), DomainError> {
    validate_namespace_any(namespace, trace_id)?;
    match namespace {
        NS_APP_STATE | NS_MERCHANT_PAYOUT_PINS => Ok(()),
        _ => Err(storage_err(
            trace_id,
            "LocalPersistencePort refuses custody vault namespaces",
        )),
    }
}

fn validate_port_delete_namespace(namespace: &str, trace_id: &str) -> Result<(), DomainError> {
    validate_namespace_any(namespace, trace_id)?;
    match namespace {
        NS_APP_STATE => Ok(()),
        _ => Err(storage_err(
            trace_id,
            "delete/wipe_namespace is forbidden on vault and merchant_payout_pins namespaces",
        )),
    }
}

fn validate_key(key: &str, trace_id: &str) -> Result<(), DomainError> {
    if !is_printable_ascii_token(key, MAX_KEY_LEN) {
        return Err(storage_err(
            trace_id,
            "storage key must be printable ASCII within 1..=128 bytes",
        ));
    }
    Ok(())
}

fn build_row_aad(namespace: &str, key: &str) -> Vec<u8> {
    let ns_bytes = namespace.as_bytes();
    let key_bytes = key.as_bytes();
    let mut aad = Vec::with_capacity(
        AAD_DOMAIN_PREFIX.len() + 1 + 4 + ns_bytes.len() + 4 + key_bytes.len(),
    );
    aad.extend_from_slice(AAD_DOMAIN_PREFIX);
    aad.push(ENVELOPE_VERSION_U8);
    aad.extend_from_slice(&(ns_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(ns_bytes);
    aad.extend_from_slice(&(key_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(key_bytes);
    aad
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1F || b == 0x7F)
}

fn has_parent_dir_traversal(raw: &str) -> bool {
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return true;
    }
    raw.split(['/', '\\']).any(|seg| seg == "..")
}

fn has_forbidden_root_prefix(raw: &str) -> bool {
    let slash_norm = raw.replace('\\', "/");
    let stripped = slash_norm
        .strip_prefix("//?/")
        .or_else(|| slash_norm.strip_prefix("//./"))
        .unwrap_or(&slash_norm);
    let lower = stripped.to_ascii_lowercase();
    FORBIDDEN_ROOT_PREFIXES.iter().any(|&prefix| {
        lower == prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn normalize_canonical_dir_for_eq(p: &Path) -> String {
    let raw = p.to_string_lossy();
    #[cfg(windows)]
    {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() && raw.starts_with('/') {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

fn strip_windows_verbatim_for_sqlite(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = p.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") && stripped.len() < 240 {
                    return PathBuf::from(stripped);
                }
            }
        }
    }
    p
}

fn append_path_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn db_and_sidecar_paths(db_path: &Path) -> [PathBuf; 4] {
    [
        db_path.to_path_buf(),
        append_path_suffix(db_path, "-wal"),
        append_path_suffix(db_path, "-shm"),
        append_path_suffix(db_path, "-journal"),
    ]
}

/// Fail-closed client SQLite path hygiene validator (`ARCH-M2S1-001` §3.2, `SEC-M21-05`, `NEG-M21-05`).
///
/// Guarantees:
/// - `storage_root_dir` exists, is a directory, is NOT a symlink, and is NOT under forbidden
///   shared/temporary prefixes (`/tmp`, `/var/tmp`, `/sdcard`, `/storage/emulated`, `/data/local/tmp`).
/// - `db_path` has a flat `.db` filename directly inside canonicalized `storage_root_dir` (zero `..`,
///   zero nested subdirs, zero `:memory:`, zero `file:`, zero control/NUL chars, Windows NTFS case-normalized).
/// - Neither parent dir nor `.db` / `-wal` / `-shm` / `-journal` (if present) is a symlink.
/// - NEVER echoes `storage_root_dir` or `db_path` in any `DomainError.safe_detail`.
pub fn validate_client_db_path(
    storage_root_dir: &str,
    db_path: &str,
    trace_id: &str,
) -> Result<PathBuf, DomainError> {
    if storage_root_dir.is_empty()
        || db_path.is_empty()
        || contains_control_chars(storage_root_dir)
        || contains_control_chars(db_path)
    {
        return Err(storage_err(
            trace_id,
            "client storage paths must be non-empty without control characters",
        ));
    }

    let db_lower = db_path.trim().to_ascii_lowercase();
    if db_lower.contains(":memory:")
        || db_lower.starts_with("file:")
        || db_lower.contains("file:")
        || db_path.contains('?')
        || db_path.contains('#')
    {
        return Err(storage_err(
            trace_id,
            "SQLite URI or in-memory database paths are forbidden",
        ));
    }

    if has_parent_dir_traversal(storage_root_dir) || has_parent_dir_traversal(db_path) {
        return Err(storage_err(
            trace_id,
            "parent directory traversal is forbidden in client storage paths",
        ));
    }

    if has_forbidden_root_prefix(storage_root_dir) || has_forbidden_root_prefix(db_path) {
        return Err(storage_err(
            trace_id,
            "client database path falls under a forbidden shared or temporary directory",
        ));
    }

    if db_path.ends_with('/') || db_path.ends_with('\\') {
        return Err(storage_err(
            trace_id,
            "db_path must point to a .db file, not a directory",
        ));
    }

    let root_path = Path::new(storage_root_dir);
    let root_meta = std::fs::symlink_metadata(root_path)
        .map_err(|_| storage_err(trace_id, "storage_root_dir does not exist or is inaccessible"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(storage_err(
            trace_id,
            "storage_root_dir must be an existing non-symlink directory",
        ));
    }

    let canonical_root = std::fs::canonicalize(root_path)
        .map_err(|_| storage_err(trace_id, "failed to canonicalize storage_root_dir"))?;
    if has_forbidden_root_prefix(&canonical_root.to_string_lossy()) {
        return Err(storage_err(
            trace_id,
            "canonical storage_root_dir falls under a forbidden directory",
        ));
    }

    let db_path_obj = Path::new(db_path);
    let file_name = db_path_obj
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| storage_err(trace_id, "db_path must have a valid UTF-8 filename"))?;
    if file_name.len() <= 3
        || file_name.len() > MAX_DB_FILENAME_LEN
        || file_name.starts_with('.')
        || !file_name.ends_with(".db")
        || !file_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(storage_err(
            trace_id,
            "db_path filename must be a flat ASCII .db filename",
        ));
    }

    let parent = db_path_obj
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            storage_err(
                trace_id,
                "db_path must include a parent directory inside storage_root_dir",
            )
        })?;
    let parent_meta = std::fs::symlink_metadata(parent)
        .map_err(|_| storage_err(trace_id, "db_path parent directory does not exist"))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(storage_err(
            trace_id,
            "db_path parent must be a real non-symlink directory",
        ));
    }

    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|_| storage_err(trace_id, "failed to canonicalize db_path parent"))?;
    if normalize_canonical_dir_for_eq(&canonical_parent)
        != normalize_canonical_dir_for_eq(&canonical_root)
    {
        return Err(storage_err(
            trace_id,
            "db_path must be a flat .db file directly inside storage_root_dir",
        ));
    }

    let canonical_db = strip_windows_verbatim_for_sqlite(canonical_root.join(file_name));
    for candidate in db_and_sidecar_paths(&canonical_db) {
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(storage_err(
                        trace_id,
                        "database file or WAL/SHM sidecar must not be a symlink or non-file",
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(storage_err(
                    trace_id,
                    "failed inspecting database or WAL/SHM sidecar metadata",
                ));
            }
        }
    }

    Ok(canonical_db)
}

#[cfg(unix)]
fn enforce_posix_0600_files(db_path: &Path, trace_id: &str) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;

    for candidate in [
        db_path.to_path_buf(),
        append_path_suffix(db_path, "-wal"),
        append_path_suffix(db_path, "-shm"),
    ] {
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(storage_err(
                        trace_id,
                        "database file or WAL/SHM sidecar became a symlink",
                    ));
                }
                let perms = std::fs::Permissions::from_mode(0o600);
                std::fs::set_permissions(&candidate, perms).map_err(|_| {
                    storage_err(
                        trace_id,
                        "failed applying POSIX 0600 permissions to client database",
                    )
                })?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(storage_err(
                    trace_id,
                    "failed inspecting database permissions",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_posix_0600_files(_db_path: &Path, _trace_id: &str) -> Result<(), DomainError> {
    Ok(())
}

fn strip_leading_sql_comments(mut raw_stmt: &str) -> &str {
    loop {
        let trimmed = raw_stmt.trim_start();
        if let Some(after_comment) = trimmed.strip_prefix("--") {
            match after_comment.find('\n') {
                Some(nl_idx) => {
                    raw_stmt = &after_comment[nl_idx + 1..];
                }
                None => return "",
            }
        } else {
            return trimmed.trim_end();
        }
    }
}

async fn open_and_migrate_pool(db_path: &Path, trace_id: &str) -> Result<SqlitePool, DomainError> {
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .pragma("secure_delete", "ON")
        .pragma("temp_store", "MEMORY")
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .disable_statement_logging();

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .map_err(|_| storage_err(trace_id, "failed connecting client encrypted SQLite pool"))?;

    for raw_stmt in CLIENT_SQLITE_INIT_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            storage_err(
                trace_id,
                "failed applying client_sqlite 0001_init schema migration",
            )
        })?;
    }

    enforce_posix_0600_files(db_path, trace_id)?;
    Ok(pool)
}

struct EncryptedRow {
    envelope_version: i64,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

enum DbOp {
    Upsert {
        namespace: String,
        key: String,
        envelope_version: i64,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        updated_at_unix: i64,
        trace_id: String,
        reply: mpsc::SyncSender<Result<(), DomainError>>,
    },
    Fetch {
        namespace: String,
        key: String,
        trace_id: String,
        reply: mpsc::SyncSender<Result<Option<EncryptedRow>, DomainError>>,
    },
    ExistsInNamespace {
        namespace: String,
        trace_id: String,
        reply: mpsc::SyncSender<Result<bool, DomainError>>,
    },
    ListKeys {
        namespace: String,
        trace_id: String,
        reply: mpsc::SyncSender<Result<Vec<String>, DomainError>>,
    },
    DeleteKey {
        namespace: String,
        key: String,
        trace_id: String,
        reply: mpsc::SyncSender<Result<(), DomainError>>,
    },
    WipeNamespace {
        namespace: String,
        trace_id: String,
        reply: mpsc::SyncSender<Result<(), DomainError>>,
    },
    WalCheckpointFull {
        trace_id: String,
        reply: mpsc::SyncSender<Result<(), DomainError>>,
    },
    Shutdown,
}

fn run_sqlite_worker(
    db_path: PathBuf,
    init_trace_id: String,
    init_tx: mpsc::SyncSender<Result<(), DomainError>>,
    rx: mpsc::Receiver<DbOp>,
) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            let _ = init_tx.send(Err(storage_err(
                &init_trace_id,
                "failed initializing dedicated SQLite Tokio runtime",
            )));
            return;
        }
    };

    let pool = match rt.block_on(open_and_migrate_pool(&db_path, &init_trace_id)) {
        Ok(pool) => {
            let _ = init_tx.send(Ok(()));
            pool
        }
        Err(err) => {
            let _ = init_tx.send(Err(err));
            return;
        }
    };

    while let Ok(op) = rx.recv() {
        match op {
            DbOp::Upsert {
                namespace,
                key,
                envelope_version,
                nonce,
                ciphertext,
                updated_at_unix,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    sqlx::query(
                        "INSERT INTO encrypted_kv \
                         (namespace, key, envelope_version, nonce, ciphertext, updated_at_unix) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                         ON CONFLICT(namespace, key) DO UPDATE SET \
                         envelope_version = excluded.envelope_version, \
                         nonce = excluded.nonce, \
                         ciphertext = excluded.ciphertext, \
                         updated_at_unix = excluded.updated_at_unix",
                    )
                    .bind(&namespace)
                    .bind(&key)
                    .bind(envelope_version)
                    .bind(&nonce)
                    .bind(&ciphertext)
                    .bind(updated_at_unix)
                    .execute(&pool)
                    .await
                    .map_err(|_| storage_err(&trace_id, "failed persisting encrypted_kv row"))?;
                    enforce_posix_0600_files(&db_path, &trace_id)
                });
                let _ = reply.send(res);
            }
            DbOp::Fetch {
                namespace,
                key,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    let row_opt = sqlx::query(
                        "SELECT envelope_version, nonce, ciphertext \
                         FROM encrypted_kv WHERE namespace = ?1 AND key = ?2",
                    )
                    .bind(&namespace)
                    .bind(&key)
                    .fetch_optional(&pool)
                    .await
                    .map_err(|_| storage_err(&trace_id, "failed querying encrypted_kv row"))?;

                    match row_opt {
                        None => Ok(None),
                        Some(row) => {
                            let envelope_version: i64 = row
                                .try_get("envelope_version")
                                .map_err(|_| storage_err(&trace_id, "corrupt envelope_version column"))?;
                            let nonce: Vec<u8> = row
                                .try_get("nonce")
                                .map_err(|_| storage_err(&trace_id, "corrupt nonce column"))?;
                            let ciphertext: Vec<u8> = row
                                .try_get("ciphertext")
                                .map_err(|_| storage_err(&trace_id, "corrupt ciphertext column"))?;
                            Ok(Some(EncryptedRow {
                                envelope_version,
                                nonce,
                                ciphertext,
                            }))
                        }
                    }
                });
                let _ = reply.send(res);
            }
            DbOp::ExistsInNamespace {
                namespace,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    let hit = sqlx::query_scalar::<_, i32>(
                        "SELECT 1 FROM encrypted_kv WHERE namespace = ?1 LIMIT 1",
                    )
                    .bind(&namespace)
                    .fetch_optional(&pool)
                    .await
                    .map_err(|_| storage_err(&trace_id, "failed checking namespace existence"))?;
                    Ok(hit.is_some())
                });
                let _ = reply.send(res);
            }
            DbOp::ListKeys {
                namespace,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    sqlx::query_scalar::<_, String>(
                        "SELECT key FROM encrypted_kv WHERE namespace = ?1 ORDER BY key ASC",
                    )
                    .bind(&namespace)
                    .fetch_all(&pool)
                    .await
                    .map_err(|_| storage_err(&trace_id, "failed listing encrypted_kv keys"))
                });
                let _ = reply.send(res);
            }
            DbOp::DeleteKey {
                namespace,
                key,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    sqlx::query("DELETE FROM encrypted_kv WHERE namespace = ?1 AND key = ?2")
                        .bind(&namespace)
                        .bind(&key)
                        .execute(&pool)
                        .await
                        .map_err(|_| storage_err(&trace_id, "failed deleting encrypted_kv row"))?;
                    Ok(())
                });
                let _ = reply.send(res);
            }
            DbOp::WipeNamespace {
                namespace,
                trace_id,
                reply,
            } => {
                let res = rt.block_on(async {
                    sqlx::query("DELETE FROM encrypted_kv WHERE namespace = ?1")
                        .bind(&namespace)
                        .execute(&pool)
                        .await
                        .map_err(|_| storage_err(&trace_id, "failed wiping encrypted_kv namespace"))?;
                    Ok(())
                });
                let _ = reply.send(res);
            }
            DbOp::WalCheckpointFull { trace_id, reply } => {
                let res = rt.block_on(async {
                    sqlx::query("PRAGMA wal_checkpoint(FULL)")
                        .fetch_all(&pool)
                        .await
                        .map_err(|_| {
                            storage_err(&trace_id, "failed running SQLite WAL full checkpoint")
                        })?;
                    enforce_posix_0600_files(&db_path, &trace_id)
                });
                let _ = reply.send(res);
            }
            DbOp::Shutdown => break,
        }
    }

    rt.block_on(pool.close());
    drop(pool);
    drop(rt);
}

/// Durable per-row `XChaCha20-Poly1305` encrypted SQLite store with strictly separated
/// HKDF-SHA256 subkeys (`ZeroizeOnDrop`) and deterministic `ClockPort`/`EntropyPort` DI.
pub struct SqlitePersistenceStore {
    subkeys: StorageSubkeys,
    clock: Arc<dyn ClockPort>,
    entropy: Arc<dyn EntropyPort>,
    tx: Mutex<Option<mpsc::Sender<DbOp>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SqlitePersistenceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlitePersistenceStore")
            .field("subkeys", &self.subkeys)
            .finish()
    }
}

impl Drop for SqlitePersistenceStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tx.lock() {
            if let Some(sender) = guard.take() {
                let _ = sender.send(DbOp::Shutdown);
                drop(sender);
            }
        }
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl SqlitePersistenceStore {
    /// Opens (or creates) the encrypted client SQLite database after validating paths,
    /// deriving HKDF-SHA256 subkeys (and dropping/zeroizing the raw `msk`), configuring
    /// per-connection PRAGMAs, and applying embedded `migrations/client_sqlite/0001_init.sql`.
    pub fn open(
        storage_root_dir: &str,
        db_path: &str,
        msk: Zeroizing<[u8; 32]>,
        clock: Arc<dyn ClockPort>,
        entropy: Arc<dyn EntropyPort>,
        trace_id: &str,
    ) -> Result<Self, DomainError> {
        if is_all_zero_32(&msk) {
            return Err(storage_err(
                trace_id,
                "Master Storage Key must not be all zeros",
            ));
        }

        let validated_db_path = validate_client_db_path(storage_root_dir, db_path, trace_id)?;
        let subkeys = derive_storage_subkeys(&msk);
        drop(msk);

        let (tx, rx) = mpsc::channel::<DbOp>();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), DomainError>>(1);
        let worker_trace = trace_id.to_string();

        let worker = std::thread::Builder::new()
            .name("pca-sqlite-io".to_string())
            .spawn(move || run_sqlite_worker(validated_db_path, worker_trace, init_tx, rx))
            .map_err(|_| storage_err(trace_id, "failed spawning SQLite storage worker thread"))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                subkeys,
                clock,
                entropy,
                tx: Mutex::new(Some(tx)),
                worker: Mutex::new(Some(worker)),
            }),
            Ok(Err(err)) => {
                drop(tx);
                let _ = worker.join();
                Err(err)
            }
            Err(_) => {
                drop(tx);
                let _ = worker.join();
                Err(storage_err(
                    trace_id,
                    "SQLite storage worker terminated during initialization",
                ))
            }
        }
    }

    fn send_op(&self, op: DbOp, trace_id: &str) -> Result<(), DomainError> {
        let guard = self
            .tx
            .lock()
            .map_err(|_| storage_err(trace_id, "SQLite storage channel lock poisoned"))?;
        let sender = guard
            .as_ref()
            .ok_or_else(|| storage_err(trace_id, "SQLite storage worker is shut down"))?;
        sender
            .send(op)
            .map_err(|_| storage_err(trace_id, "SQLite storage worker channel disconnected"))
    }

    fn subkey_for_namespace(&self, namespace: &str, trace_id: &str) -> Result<&[u8; 32], DomainError> {
        match namespace {
            NS_VAULT_PERSONAL => Ok(&self.subkeys.personal_vault_key),
            NS_VAULT_SHOP => Ok(&self.subkeys.shop_vault_key),
            NS_APP_STATE => Ok(&self.subkeys.app_state_key),
            NS_MERCHANT_PAYOUT_PINS => Ok(&self.subkeys.merchant_payout_pins_key),
            _ => Err(storage_err(trace_id, "storage namespace is not allowlisted")),
        }
    }

    fn seal_row_inner(
        &self,
        namespace: &str,
        key: &str,
        plaintext: &[u8],
        trace_id: &str,
    ) -> Result<(), DomainError> {
        validate_namespace_any(namespace, trace_id)?;
        validate_key(key, trace_id)?;
        let subkey = self.subkey_for_namespace(namespace, trace_id)?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.entropy.fill_bytes(&mut nonce_bytes);
        let aad = build_row_aad(namespace, key);

        let cipher = XChaCha20Poly1305::new(subkey.into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| storage_err(trace_id, "XChaCha20-Poly1305 encryption failed"))?;
        if ciphertext.len() < MIN_CIPHERTEXT_LEN {
            return Err(storage_err(
                trace_id,
                "encrypted_kv ciphertext shorter than 16-byte authentication tag",
            ));
        }

        let updated_at_unix = self.clock.now_unix();
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::Upsert {
                namespace: namespace.to_string(),
                key: key.to_string(),
                envelope_version: ENVELOPE_VERSION,
                nonce: nonce_bytes.to_vec(),
                ciphertext,
                updated_at_unix,
                trace_id: trace_id.to_string(),
                reply: reply_tx,
            },
            trace_id,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(trace_id, "SQLite worker failed to reply to upsert"))?
    }

    fn unseal_row_inner(
        &self,
        namespace: &str,
        key: &str,
        trace_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, DomainError> {
        validate_namespace_any(namespace, trace_id)?;
        validate_key(key, trace_id)?;
        let subkey = self.subkey_for_namespace(namespace, trace_id)?;

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::Fetch {
                namespace: namespace.to_string(),
                key: key.to_string(),
                trace_id: trace_id.to_string(),
                reply: reply_tx,
            },
            trace_id,
        )?;
        let row_opt = reply_rx
            .recv()
            .map_err(|_| storage_err(trace_id, "SQLite worker failed to reply to fetch"))??;

        let Some(row) = row_opt else {
            return Ok(None);
        };
        if row.envelope_version != ENVELOPE_VERSION
            || row.nonce.len() != NONCE_LEN
            || row.ciphertext.len() < MIN_CIPHERTEXT_LEN
        {
            return Err(storage_err(
                trace_id,
                "invalid encrypted_kv envelope version, nonce length, or ciphertext length",
            ));
        }

        let aad = build_row_aad(namespace, key);
        let cipher = XChaCha20Poly1305::new(subkey.into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&row.nonce),
                Payload {
                    msg: &row.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                storage_err(
                    trace_id,
                    "AEAD authentication failed decrypting encrypted_kv row",
                )
            })?;
        Ok(Some(Zeroizing::new(plaintext)))
    }

    /// Seals a zeroizing vault record strictly into `"vault_personal"` or `"vault_shop"` (`SEC-M21-04`).
    pub fn seal_vault(
        &self,
        namespace: &str,
        plaintext: &Zeroizing<Vec<u8>>,
        trace_id: &str,
    ) -> Result<(), DomainError> {
        validate_vault_namespace(namespace, trace_id)?;
        self.seal_row_inner(namespace, VAULT_SLOT_KEY, plaintext.as_slice(), trace_id)
    }

    /// Unseals a zeroizing vault record strictly from `"vault_personal"` or `"vault_shop"` (`SEC-M21-04`).
    pub fn unseal_vault(
        &self,
        namespace: &str,
        trace_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, DomainError> {
        validate_vault_namespace(namespace, trace_id)?;
        self.unseal_row_inner(namespace, VAULT_SLOT_KEY, trace_id)
    }

    /// Returns `true` if any encrypted vault record already exists on disk for `namespace`
    /// (`"vault_personal"` or `"vault_shop"`), enforcing the `SEC-M21-02` overwrite guard.
    pub fn has_vault(&self, namespace: &str, trace_id: &str) -> Result<bool, DomainError> {
        validate_vault_namespace(namespace, trace_id)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::ExistsInNamespace {
                namespace: namespace.to_string(),
                trace_id: trace_id.to_string(),
                reply: reply_tx,
            },
            trace_id,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(trace_id, "SQLite worker failed to reply to has_vault"))?
    }

    /// Executes `PRAGMA wal_checkpoint(FULL)` to flush WAL frames into the main `.db` file
    /// (`NEG-M21-02` pre- and post-checkpoint raw byte scanning).
    pub fn wal_checkpoint_full(&self, trace_id: &str) -> Result<(), DomainError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::WalCheckpointFull {
                trace_id: trace_id.to_string(),
                reply: reply_tx,
            },
            trace_id,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(trace_id, "SQLite worker failed to reply to checkpoint"))?
    }

    /// Privileged factory-reset wipe clearing ALL 4 encrypted namespaces (`vault_personal`,
    /// `vault_shop`, `app_state`, `merchant_payout_pins`) strictly on double-confirmed
    /// `RuntimeCommand::ResetDeviceToOnboarding` (`ADR-0006` §11.2 #2).
    /// `LocalPersistencePort::wipe_namespace` remains unconditionally restricted to `NS_APP_STATE`.
    pub fn wipe_all_namespaces_for_device_reset(&self, trace_id: &str) -> Result<(), DomainError> {
        for ns in [
            NS_APP_STATE,
            NS_VAULT_PERSONAL,
            NS_VAULT_SHOP,
            NS_MERCHANT_PAYOUT_PINS,
        ] {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.send_op(
                DbOp::WipeNamespace {
                    namespace: ns.to_string(),
                    trace_id: trace_id.to_string(),
                    reply: reply_tx,
                },
                trace_id,
            )?;
            reply_rx.recv().map_err(|_| {
                storage_err(
                    trace_id,
                    "SQLite worker failed to reply to device-reset namespace wipe",
                )
            })??;
        }
        self.wal_checkpoint_full(trace_id)
    }
}

impl LocalPersistencePort for SqlitePersistenceStore {
    fn put(&self, namespace: &str, key: &str, value: Vec<u8>) -> Result<(), DomainError> {
        const TRACE: &str = "sqlite-port-put";
        validate_port_rw_namespace(namespace, TRACE)?;
        self.seal_row_inner(namespace, key, &value, TRACE)
    }

    fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        const TRACE: &str = "sqlite-port-get";
        validate_port_rw_namespace(namespace, TRACE)?;
        Ok(self
            .unseal_row_inner(namespace, key, TRACE)?
            .map(|z| z.to_vec()))
    }

    fn delete(&self, namespace: &str, key: &str) -> Result<(), DomainError> {
        const TRACE: &str = "sqlite-port-del";
        validate_port_delete_namespace(namespace, TRACE)?;
        validate_key(key, TRACE)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::DeleteKey {
                namespace: namespace.to_string(),
                key: key.to_string(),
                trace_id: TRACE.to_string(),
                reply: reply_tx,
            },
            TRACE,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(TRACE, "SQLite worker failed to reply to delete"))?
    }

    fn list_keys(&self, namespace: &str) -> Result<Vec<String>, DomainError> {
        const TRACE: &str = "sqlite-port-list";
        validate_port_rw_namespace(namespace, TRACE)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::ListKeys {
                namespace: namespace.to_string(),
                trace_id: TRACE.to_string(),
                reply: reply_tx,
            },
            TRACE,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(TRACE, "SQLite worker failed to reply to list_keys"))?
    }

    fn wipe_namespace(&self, namespace: &str) -> Result<(), DomainError> {
        const TRACE: &str = "sqlite-port-wipe";
        validate_port_delete_namespace(namespace, TRACE)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_op(
            DbOp::WipeNamespace {
                namespace: namespace.to_string(),
                trace_id: TRACE.to_string(),
                reply: reply_tx,
            },
            TRACE,
        )?;
        reply_rx
            .recv()
            .map_err(|_| storage_err(TRACE, "SQLite worker failed to reply to wipe_namespace"))?
    }
}
