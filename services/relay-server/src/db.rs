//! Tier-1 Dual-Storage Pool (`SQLite WAL` + Live `PostgreSQL 16+`), Fail-Closed `PCA_DATABASE_URL`
//! TLS Boot Gate & 5-State SQL Lexical Placeholder Rewriter (`ADR-0004` §4.1, `ARCH-P5S2-001`,
//! `SEC-P5S2-SPEC-01`, `SEC-P5S2-SPEC-03`).
//!
//! Non-negotiable invariants:
//! - Explicit `RelayDbPool` (`Sqlite(SqlitePool) | Postgres(PgPool)`) — zero `sqlx::Any`.
//! - All query execution methods require `sql: &'static str` (compile-time SQLi defense).
//! - Strictly non-panicking `RelayRow::try_get_*` decoders (`i32` for `INT4` / `SELECT 1`).
//! - Statement logging hard-disabled on BOTH SQLite and PostgreSQL (`Pillar R3.3`).
//! - Zero raw DSN, password, or `sqlx::Error` echo in any `DomainError`.

use core_types::{CommunityRole, DomainError, ErrorCode};
use sqlx::{
    postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow, PgSslMode},
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
        SqliteSynchronous,
    },
    ConnectOptions, Postgres, Row, Sqlite, Transaction,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

const SQLITE_INITIAL_SCHEMA_SQL: &str =
    include_str!("../../../migrations/relay_sqlite/0001_initial_schema.sql");
const SQLITE_SLICE5_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_sqlite/0002_handles_profiles_and_zaps.sql");
const SQLITE_SLICE22B_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_sqlite/0003_admission_invites.sql");
const SQLITE_ADR07_STOREFRONTS_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_sqlite/0004_merchant_storefronts.sql");
const SQLITE_ADR07_A1_MAP_CONFIG_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_sqlite/0005_admin_map_config_and_osm_fields.sql");
const SQLITE_SPRINT_F_MIGRATION_SQL: &str = include_str!(
    "../../../migrations/relay_sqlite/0006_merchant_claims_shop_invites_and_sign_queue.sql"
);
const SQLITE_SPRINT_H_MIGRATION_SQL: &str = include_str!(
    "../../../migrations/relay_sqlite/0007_admin_profile_townsquare_and_chats.sql"
);

const PG_INITIAL_SCHEMA_SQL: &str =
    include_str!("../../../migrations/relay_postgres/0001_initial_schema.sql");
const PG_SLICE5_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_postgres/0002_handles_profiles_and_zaps.sql");
const PG_SLICE22B_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_postgres/0003_admission_invites.sql");
const PG_ADR07_STOREFRONTS_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_postgres/0004_merchant_storefronts.sql");
const PG_ADR07_A1_MAP_CONFIG_MIGRATION_SQL: &str =
    include_str!("../../../migrations/relay_postgres/0005_admin_map_config_and_osm_fields.sql");
const PG_SPRINT_F_MIGRATION_SQL: &str = include_str!(
    "../../../migrations/relay_postgres/0006_merchant_claims_shop_invites_and_sign_queue.sql"
);
const PG_SPRINT_H_MIGRATION_SQL: &str = include_str!(
    "../../../migrations/relay_postgres/0007_admin_profile_townsquare_and_chats.sql"
);

const POSTGRES_MAX_CONNECTIONS: u32 = 16;
const POSTGRES_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated storage backend engine kind (`ARCH-P5S2-001` §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackendKind {
    Sqlite,
    Postgres,
}

impl DatabaseBackendKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// Validated `PCA_DATABASE_URL` policy classification (`SEC-P5S2-SPEC-01`).
/// Deliberately omits the raw URL and credentials so `Debug` can never leak secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedDatabaseUrl {
    pub backend: DatabaseBackendKind,
    pub is_loopback: bool,
}

impl ValidatedDatabaseUrl {
    #[must_use]
    pub const fn backend_name(&self) -> &'static str {
        self.backend.as_str()
    }
}

/// Explicit dual-engine pool (`ADR-0004` §4.1, zero `sqlx::Any`).
#[derive(Clone, Debug)]
pub enum RelayDbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl From<SqlitePool> for RelayDbPool {
    fn from(pool: SqlitePool) -> Self {
        Self::Sqlite(pool)
    }
}

impl From<PgPool> for RelayDbPool {
    fn from(pool: PgPool) -> Self {
        Self::Postgres(pool)
    }
}

/// Borrowed pool reference enabling zero-clone backwards-compatible callers
/// (`&SqlitePool`, `&PgPool`, or `&RelayDbPool`).
#[derive(Clone, Copy, Debug)]
pub enum RelayDbPoolRef<'a> {
    Sqlite(&'a SqlitePool),
    Postgres(&'a PgPool),
}

impl<'a> From<&'a SqlitePool> for RelayDbPoolRef<'a> {
    fn from(pool: &'a SqlitePool) -> Self {
        Self::Sqlite(pool)
    }
}

impl<'a> From<&'a PgPool> for RelayDbPoolRef<'a> {
    fn from(pool: &'a PgPool) -> Self {
        Self::Postgres(pool)
    }
}

impl<'a> From<&'a RelayDbPool> for RelayDbPoolRef<'a> {
    fn from(pool: &'a RelayDbPool) -> Self {
        match pool {
            RelayDbPool::Sqlite(p) => Self::Sqlite(p),
            RelayDbPool::Postgres(p) => Self::Postgres(p),
        }
    }
}

/// Explicit dual-engine transaction (`ARCH-P5S2-001` §2.1).
pub enum RelayDbTx<'a> {
    Sqlite(Transaction<'a, Sqlite>),
    Postgres(Transaction<'a, Postgres>),
}

/// Explicit dual-engine row wrapper enforcing strictly non-panicking `try_get_*` decoding.
pub enum RelayRow {
    Sqlite(SqliteRow),
    Postgres(PgRow),
}

/// Strongly-typed SQL bind parameter preventing accidental `i64` binds into Postgres `INT4` columns.
#[derive(Clone, Copy, Debug)]
pub enum BindParam<'a> {
    Text(&'a str),
    OptText(Option<&'a str>),
    I64(i64),
    OptI64(Option<i64>),
    I32(i32),
    OptI32(Option<i32>),
    Bytes(&'a [u8]),
}

fn bind_sqlite<'q>(
    mut q: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    params: &[BindParam<'q>],
) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    for &p in params {
        q = match p {
            BindParam::Text(v) => q.bind(v),
            BindParam::OptText(v) => q.bind(v),
            BindParam::I64(v) => q.bind(v),
            BindParam::OptI64(v) => q.bind(v),
            BindParam::I32(v) => q.bind(v),
            BindParam::OptI32(v) => q.bind(v),
            BindParam::Bytes(v) => q.bind(v),
        };
    }
    q
}

fn bind_postgres<'q>(
    mut q: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
    params: &[BindParam<'q>],
) -> sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments> {
    for &p in params {
        q = match p {
            BindParam::Text(v) => q.bind(v),
            BindParam::OptText(v) => q.bind(v),
            BindParam::I64(v) => q.bind(v),
            BindParam::OptI64(v) => q.bind(v),
            BindParam::I32(v) => q.bind(v),
            BindParam::OptI32(v) => q.bind(v),
            BindParam::Bytes(v) => q.bind(v),
        };
    }
    q
}

fn bind_sqlite_scalar<'q, O>(
    mut q: sqlx::query::QueryScalar<'q, Sqlite, O, sqlx::sqlite::SqliteArguments<'q>>,
    params: &[BindParam<'q>],
) -> sqlx::query::QueryScalar<'q, Sqlite, O, sqlx::sqlite::SqliteArguments<'q>> {
    for &p in params {
        q = match p {
            BindParam::Text(v) => q.bind(v),
            BindParam::OptText(v) => q.bind(v),
            BindParam::I64(v) => q.bind(v),
            BindParam::OptI64(v) => q.bind(v),
            BindParam::I32(v) => q.bind(v),
            BindParam::OptI32(v) => q.bind(v),
            BindParam::Bytes(v) => q.bind(v),
        };
    }
    q
}

fn bind_postgres_scalar<'q, O>(
    mut q: sqlx::query::QueryScalar<'q, Postgres, O, sqlx::postgres::PgArguments>,
    params: &[BindParam<'q>],
) -> sqlx::query::QueryScalar<'q, Postgres, O, sqlx::postgres::PgArguments> {
    for &p in params {
        q = match p {
            BindParam::Text(v) => q.bind(v),
            BindParam::OptText(v) => q.bind(v),
            BindParam::I64(v) => q.bind(v),
            BindParam::OptI64(v) => q.bind(v),
            BindParam::I32(v) => q.bind(v),
            BindParam::OptI32(v) => q.bind(v),
            BindParam::Bytes(v) => q.bind(v),
        };
    }
    q
}

impl RelayDbPool {
    #[must_use]
    pub const fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    #[must_use]
    pub const fn backend_label(&self) -> &'static str {
        self.backend_name()
    }

    #[must_use]
    pub fn as_sqlite(&self) -> Option<&SqlitePool> {
        match self {
            Self::Sqlite(p) => Some(p),
            Self::Postgres(_) => None,
        }
    }

    #[must_use]
    pub fn as_postgres(&self) -> Option<&PgPool> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(p) => Some(p),
        }
    }

    #[must_use]
    pub fn as_pool_ref(&self) -> RelayDbPoolRef<'_> {
        RelayDbPoolRef::from(self)
    }

    pub async fn close(&self) {
        match self {
            Self::Sqlite(p) => p.close().await,
            Self::Postgres(p) => p.close().await,
        }
    }

    pub async fn begin(&self) -> Result<RelayDbTx<'_>, sqlx::Error> {
        self.as_pool_ref().begin().await
    }

    /// Opens a serialized write transaction safe across concurrent multi-process writers
    /// (`ARCH-M2S2B-001` §1.1, `SEC-M22B-SPEC-01`):
    /// - SQLite: `BEGIN IMMEDIATE` so `SQLITE_BUSY_TIMEOUT` (`5 s`) arbitrates lock contention
    ///   without read-to-write `SQLITE_BUSY` deadlocks between live `relay-server` & CLI `--issue-invite`.
    /// - PostgreSQL: `BEGIN` + `LOCK TABLE moderation_audit_log IN SHARE ROW EXCLUSIVE MODE`
    ///   serializing hash-chained `moderation_audit_log` appends across concurrent connections.
    pub async fn begin_write_tx(&self) -> Result<RelayDbTx<'_>, sqlx::Error> {
        self.as_pool_ref().begin_write_tx().await
    }

    pub async fn execute(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<u64, sqlx::Error> {
        self.as_pool_ref().execute(sql, params).await
    }

    pub async fn fetch_all(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Vec<RelayRow>, sqlx::Error> {
        self.as_pool_ref().fetch_all(sql, params).await
    }

    pub async fn fetch_optional(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<RelayRow>, sqlx::Error> {
        self.as_pool_ref().fetch_optional(sql, params).await
    }

    pub async fn fetch_scalar_i64(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i64, sqlx::Error> {
        self.as_pool_ref().fetch_scalar_i64(sql, params).await
    }

    pub async fn fetch_scalar_i32(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i32, sqlx::Error> {
        self.as_pool_ref().fetch_scalar_i32(sql, params).await
    }

    pub async fn fetch_optional_scalar_i32(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<i32>, sqlx::Error> {
        self.as_pool_ref()
            .fetch_optional_scalar_i32(sql, params)
            .await
    }

    pub async fn fetch_optional_scalar_string(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<String>, sqlx::Error> {
        self.as_pool_ref()
            .fetch_optional_scalar_string(sql, params)
            .await
    }

    pub async fn fetch_optional_scalar_opt_string(
        &self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        self.as_pool_ref()
            .fetch_optional_scalar_opt_string(sql, params)
            .await
    }

    /// Read-only zero-PII aggregate query returning `(approx_member_count, verified_merchant_count)`
    /// across all active (`is_banned = 0`) rows in `community_members` on BOTH SQLite and PostgreSQL.
    ///
    /// Queries strictly `roles_json` (never pubkeys, handles, or payout targets) and counts exact
    /// deserialized [`CommunityRole::VerifiedMerchant`] entries so banned members are excluded from
    /// both totals and non-merchant roles (`Owner`, `Neighbor`, etc.) never inflate merchant counts.
    pub async fn fetch_live_directory_counts(&self) -> Result<(u64, u64), DomainError> {
        let rows = self
            .fetch_all(
                "SELECT roles_json FROM community_members WHERE is_banned = 0",
                &[],
            )
            .await
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::RelayUnreachable,
                    "relay-server::db",
                    "nip11-live-counts",
                )
                .with_detail("failed querying active community_members directory counts")
            })?;

        let mut approx_member_count: u64 = 0;
        let mut verified_merchant_count: u64 = 0;
        for row in rows {
            approx_member_count = approx_member_count.saturating_add(1);
            if let Ok(roles_json) = row.try_get_string("roles_json") {
                if let Ok(roles) = serde_json::from_str::<Vec<CommunityRole>>(&roles_json) {
                    if roles.contains(&CommunityRole::VerifiedMerchant) {
                        verified_merchant_count = verified_merchant_count.saturating_add(1);
                    }
                }
            }
        }
        Ok((approx_member_count, verified_merchant_count))
    }
}

impl<'a> RelayDbPoolRef<'a> {
    #[must_use]
    pub const fn backend_name(self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    pub async fn begin(self) -> Result<RelayDbTx<'a>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => Ok(RelayDbTx::Sqlite(p.begin().await?)),
            Self::Postgres(p) => Ok(RelayDbTx::Postgres(p.begin().await?)),
        }
    }

    pub async fn begin_write_tx(self) -> Result<RelayDbTx<'a>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => Ok(RelayDbTx::Sqlite(p.begin_with("BEGIN IMMEDIATE").await?)),
            Self::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query("LOCK TABLE moderation_audit_log IN SHARE ROW EXCLUSIVE MODE")
                    .execute(&mut *tx)
                    .await?;
                Ok(RelayDbTx::Postgres(tx))
            }
        }
    }

    pub async fn execute(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<u64, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                let res = bind_sqlite(sqlx::query(sql), params).execute(p).await?;
                Ok(res.rows_affected())
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let res = bind_postgres(sqlx::query(&pg_sql), params)
                    .execute(p)
                    .await?;
                Ok(res.rows_affected())
            }
        }
    }

    pub async fn fetch_all(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Vec<RelayRow>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                let rows = bind_sqlite(sqlx::query(sql), params).fetch_all(p).await?;
                Ok(rows.into_iter().map(RelayRow::Sqlite).collect())
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let rows = bind_postgres(sqlx::query(&pg_sql), params)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(RelayRow::Postgres).collect())
            }
        }
    }

    pub async fn fetch_optional(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<RelayRow>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                let row = bind_sqlite(sqlx::query(sql), params)
                    .fetch_optional(p)
                    .await?;
                Ok(row.map(RelayRow::Sqlite))
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let row = bind_postgres(sqlx::query(&pg_sql), params)
                    .fetch_optional(p)
                    .await?;
                Ok(row.map(RelayRow::Postgres))
            }
        }
    }

    pub async fn fetch_scalar_i64(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i64, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i64>(sql), params)
                    .fetch_one(p)
                    .await
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i64>(&pg_sql), params)
                    .fetch_one(p)
                    .await
            }
        }
    }

    pub async fn fetch_scalar_i32(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i32, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i32>(sql), params)
                    .fetch_one(p)
                    .await
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i32>(&pg_sql), params)
                    .fetch_one(p)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_i32(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<i32>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i32>(sql), params)
                    .fetch_optional(p)
                    .await
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i32>(&pg_sql), params)
                    .fetch_optional(p)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_string(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<String>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, String>(sql), params)
                    .fetch_optional(p)
                    .await
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, String>(&pg_sql), params)
                    .fetch_optional(p)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_opt_string(
        self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        match self {
            Self::Sqlite(p) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, Option<String>>(sql), params)
                    .fetch_optional(p)
                    .await
            }
            Self::Postgres(p) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(
                    sqlx::query_scalar::<Postgres, Option<String>>(&pg_sql),
                    params,
                )
                .fetch_optional(p)
                .await
            }
        }
    }
}

impl RelayDbTx<'_> {
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        match self {
            Self::Sqlite(tx) => tx.commit().await,
            Self::Postgres(tx) => tx.commit().await,
        }
    }

    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        match self {
            Self::Sqlite(tx) => tx.rollback().await,
            Self::Postgres(tx) => tx.rollback().await,
        }
    }

    pub async fn execute(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<u64, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                let res = bind_sqlite(sqlx::query(sql), params)
                    .execute(&mut **tx)
                    .await?;
                Ok(res.rows_affected())
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let res = bind_postgres(sqlx::query(&pg_sql), params)
                    .execute(&mut **tx)
                    .await?;
                Ok(res.rows_affected())
            }
        }
    }

    pub async fn fetch_all(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Vec<RelayRow>, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                let rows = bind_sqlite(sqlx::query(sql), params)
                    .fetch_all(&mut **tx)
                    .await?;
                Ok(rows.into_iter().map(RelayRow::Sqlite).collect())
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let rows = bind_postgres(sqlx::query(&pg_sql), params)
                    .fetch_all(&mut **tx)
                    .await?;
                Ok(rows.into_iter().map(RelayRow::Postgres).collect())
            }
        }
    }

    pub async fn fetch_optional(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<RelayRow>, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                let row = bind_sqlite(sqlx::query(sql), params)
                    .fetch_optional(&mut **tx)
                    .await?;
                Ok(row.map(RelayRow::Sqlite))
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                let row = bind_postgres(sqlx::query(&pg_sql), params)
                    .fetch_optional(&mut **tx)
                    .await?;
                Ok(row.map(RelayRow::Postgres))
            }
        }
    }

    pub async fn fetch_scalar_i64(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i64, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i64>(sql), params)
                    .fetch_one(&mut **tx)
                    .await
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i64>(&pg_sql), params)
                    .fetch_one(&mut **tx)
                    .await
            }
        }
    }

    pub async fn fetch_scalar_i32(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<i32, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i32>(sql), params)
                    .fetch_one(&mut **tx)
                    .await
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i32>(&pg_sql), params)
                    .fetch_one(&mut **tx)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_i32(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<i32>, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, i32>(sql), params)
                    .fetch_optional(&mut **tx)
                    .await
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, i32>(&pg_sql), params)
                    .fetch_optional(&mut **tx)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_string(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<String>, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, String>(sql), params)
                    .fetch_optional(&mut **tx)
                    .await
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(sqlx::query_scalar::<Postgres, String>(&pg_sql), params)
                    .fetch_optional(&mut **tx)
                    .await
            }
        }
    }

    pub async fn fetch_optional_scalar_opt_string(
        &mut self,
        sql: &'static str,
        params: &[BindParam<'_>],
    ) -> Result<Option<Option<String>>, sqlx::Error> {
        match self {
            Self::Sqlite(tx) => {
                bind_sqlite_scalar(sqlx::query_scalar::<Sqlite, Option<String>>(sql), params)
                    .fetch_optional(&mut **tx)
                    .await
            }
            Self::Postgres(tx) => {
                let pg_sql = rewrite_sqlite_placeholders_for_pg(sql);
                bind_postgres_scalar(
                    sqlx::query_scalar::<Postgres, Option<String>>(&pg_sql),
                    params,
                )
                .fetch_optional(&mut **tx)
                .await
            }
        }
    }
}

impl RelayRow {
    pub fn try_get_string(&self, col: &str) -> Result<String, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_opt_string(&self, col: &str) -> Result<Option<String>, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_i64(&self, col: &str) -> Result<i64, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_opt_i64(&self, col: &str) -> Result<Option<i64>, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_i32(&self, col: &str) -> Result<i32, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_opt_i32(&self, col: &str) -> Result<Option<i32>, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }

    pub fn try_get_bytes(&self, col: &str) -> Result<Vec<u8>, sqlx::Error> {
        match self {
            Self::Sqlite(r) => r.try_get(col),
            Self::Postgres(r) => r.try_get(col),
        }
    }
}

/// Checks if `bytes[start..]` begins a valid PostgreSQL dollar-quote delimiter (`$$` or `$tag$`
/// where `tag` matches `[A-Za-z_][A-Za-z0-9_]*`), returning the delimiter byte length if valid.
fn match_dollar_quote_tag(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'$' {
        return Some(2);
    }
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return None;
    }
    let mut idx = start + 2;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'$' {
            return Some(idx + 1 - start);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        idx += 1;
    }
    None
}

/// Pure, zero-regex 5-state SQL lexical scanner rewriting SQLite numbered placeholders `?1`, `?2`, ...
/// into PostgreSQL positional placeholders `$1`, `$2`, ... (`SEC-P5S2-SPEC-03`).
///
/// Strictly skips all 5 SQL lexical states:
/// 1. Single-quoted string literals `'...'` (handling escaped `''`)
/// 2. Double-quoted identifiers `"..."` (handling escaped `""`)
/// 3. Line comments `-- ... \n`
/// 4. Nested block comments `/* ... /* ... */ ... */`
/// 5. Dollar-quoted literals `$$...$$` and `$tag$...$tag$` (`[A-Za-z_][A-Za-z0-9_]*`)
///
/// Outside those 5 states, rewrites ONLY `?` immediately followed by `[1-9][0-9]*`
/// (NEVER `?0`, NEVER bare `?`, NEVER PostgreSQL JSONB `?` / `?|` / `?&` operators).
#[must_use]
pub fn rewrite_sqlite_placeholders_for_pg(sql: &'static str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut last_flushed = 0usize;
    let mut i = 0usize;

    while i < len {
        match bytes[i] {
            // 1. Single-quoted string literal `'...'` with `''` escapes
            b'\'' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            // 2. Double-quoted identifier `"..."` with `""` escapes
            b'"' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'"' {
                        if bytes.get(i + 1) == Some(&b'"') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            // 3. Line comment `-- ... \n`
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i += 2;
                while i < len {
                    if bytes[i] == b'\n' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            // 4. Nested block comment `/* ... /* ... */ ... */`
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let mut depth = 1usize;
                i += 2;
                while i < len && depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            // 5. PostgreSQL dollar-quoted string literal `$$...$$` or `$tag$...$tag$`
            b'$' => {
                if let Some(dlen) = match_dollar_quote_tag(bytes, i) {
                    let delim = &bytes[i..i + dlen];
                    i += dlen;
                    let mut closed = false;
                    while i + dlen <= len {
                        if &bytes[i..i + dlen] == delim {
                            i += dlen;
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !closed {
                        // Unterminated dollar-quoted literal runs to EOF
                        i = len;
                    }
                } else {
                    i += 1;
                }
            }
            // Numbered SQLite placeholder `?[1-9][0-9]*` -> `$[1-9][0-9]*`
            b'?' => {
                if let Some(&first_digit) = bytes.get(i + 1) {
                    if (b'1'..=b'9').contains(&first_digit) {
                        let mut end = i + 2;
                        while end < len && bytes[end].is_ascii_digit() {
                            end += 1;
                        }
                        out.push_str(&sql[last_flushed..i]);
                        out.push('$');
                        out.push_str(&sql[i + 1..end]);
                        last_flushed = end;
                        i = end;
                        continue;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    out.push_str(&sql[last_flushed..]);
    out
}

fn db_policy_err(trace_id: &str, detail: &'static str) -> DomainError {
    DomainError::new(
        ErrorCode::RelayFailClosedMisconfigured,
        "relay-server::db",
        trace_id,
    )
    .with_detail(detail)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decodes a URI component, failing closed (`None`) on any malformed `%` sequence
/// or invalid UTF-8 byte sequence (`SEC-P5S2-SPEC-01`).
fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_strict_loopback_pg_host(explicit_host: &str) -> bool {
    if explicit_host == "localhost" {
        return true;
    }
    if let Ok(ip) = explicit_host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4 == Ipv4Addr::new(127, 0, 0, 1),
            IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
        };
    }
    false
}

fn hosts_match_normalized(explicit_host: &str, opts_host: &str) -> bool {
    let cleaned_opts = opts_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(opts_host);

    if let (Ok(a), Ok(b)) = (explicit_host.parse::<IpAddr>(), cleaned_opts.parse::<IpAddr>()) {
        return a == b;
    }
    explicit_host.eq_ignore_ascii_case(cleaned_opts)
}

/// Fail-closed pre-DB / pre-bind validator for `PCA_DATABASE_URL` (`ARCH-P5S2-001` §3.1,
/// `SEC-P5S2-SPEC-01`).
///
/// Guarantees:
/// - ZERO raw URL, password, or `sqlx::Error` echo in any returned `DomainError`.
/// - Rejects empty, `\u{FFFD}`, leading/trailing whitespace (no silent `.trim()`), `\`, control/DEL bytes.
/// - `sqlite://...`: requires non-empty path and rejects `:memory:` / `mode=memory` both raw & percent-decoded.
/// - `postgres://...` / `postgresql://...`: independent RFC 3986 authority + query pre-parse
///   cross-checked against `PgConnectOptions::from_str` (`opts.get_socket().is_none()`, host equality,
///   no `,`/`%`/zone-ID/`host`/`hostaddr`/duplicate-`sslmode`, strict `127.0.0.1`/`::1`/`localhost`
///   loopback allowlist, dual-checked non-loopback `sslmode` in `{require, verify-ca, verify-full}`).
pub fn validate_database_url_policy(
    raw_url: &str,
    trace_id: &str,
) -> Result<ValidatedDatabaseUrl, DomainError> {
    if raw_url.is_empty()
        || raw_url.contains('\u{FFFD}')
        || raw_url != raw_url.trim()
        || raw_url.contains('\\')
        || raw_url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(db_policy_err(
            trace_id,
            "PCA_DATABASE_URL missing or malformed",
        ));
    }

    if raw_url
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("sqlite://"))
    {
        let rest = &raw_url[9..];
        let (path_and_query, _frag) = match rest.split_once('#') {
            Some(_) => {
                return Err(db_policy_err(
                    trace_id,
                    "SQLite PCA_DATABASE_URL fragments are forbidden",
                ));
            }
            None => (rest, None::<&str>),
        };
        let (path_part, query_opt) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        if path_part.is_empty() {
            return Err(db_policy_err(
                trace_id,
                "SQLite PCA_DATABASE_URL requires a non-empty file path",
            ));
        }

        let raw_rest_lower = rest.to_ascii_lowercase();
        let decoded_rest = percent_decode_strict(rest)
            .ok_or_else(|| db_policy_err(trace_id, "malformed percent-encoding in SQLite URL"))?;
        let decoded_rest_lower = decoded_rest.to_ascii_lowercase();
        let decoded_path = percent_decode_strict(path_part)
            .ok_or_else(|| db_policy_err(trace_id, "malformed percent-encoding in SQLite path"))?;
        let decoded_path_lower = decoded_path.to_ascii_lowercase();

        if decoded_path.trim().is_empty()
            || path_part.to_ascii_lowercase().starts_with("sqlite:")
            || decoded_path_lower.starts_with("sqlite:")
            || raw_rest_lower.contains(":memory:")
            || decoded_rest_lower.contains(":memory:")
            || decoded_path_lower.contains(":memory:")
            || raw_rest_lower.contains("mode=memory")
            || decoded_rest_lower.contains("mode=memory")
        {
            return Err(db_policy_err(
                trace_id,
                "ephemeral SQLite :memory: or mode=memory URL is forbidden",
            ));
        }

        if let Some(query) = query_opt {
            for pair in query.split('&') {
                if pair.is_empty() {
                    return Err(db_policy_err(
                        trace_id,
                        "malformed empty query parameter in SQLite PCA_DATABASE_URL",
                    ));
                }
                let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
                let dec_k = percent_decode_strict(raw_k)
                    .ok_or_else(|| {
                        db_policy_err(trace_id, "malformed percent-encoding in SQLite query key")
                    })?
                    .to_ascii_lowercase();
                let dec_v = percent_decode_strict(raw_v)
                    .ok_or_else(|| {
                        db_policy_err(trace_id, "malformed percent-encoding in SQLite query value")
                    })?
                    .to_ascii_lowercase();
                if (dec_k == "mode" && dec_v == "memory") || (dec_k == "vfs" && dec_v == "memdb") {
                    return Err(db_policy_err(
                        trace_id,
                        "ephemeral SQLite mode=memory or memdb VFS URL is forbidden",
                    ));
                }
            }
        }

        // Cross-check SQLite URL parseability while discarding sqlx::Error completely
        SqliteConnectOptions::from_str(raw_url)
            .map_err(|_| db_policy_err(trace_id, "invalid SQLite PCA_DATABASE_URL"))?;

        return Ok(ValidatedDatabaseUrl {
            backend: DatabaseBackendKind::Sqlite,
            is_loopback: true,
        });
    }

    let pg_rest = if raw_url
        .get(..11)
        .is_some_and(|p| p.eq_ignore_ascii_case("postgres://"))
    {
        &raw_url[11..]
    } else if raw_url
        .get(..13)
        .is_some_and(|p| p.eq_ignore_ascii_case("postgresql://"))
    {
        &raw_url[13..]
    } else {
        return Err(db_policy_err(
            trace_id,
            "unsupported PCA_DATABASE_URL scheme",
        ));
    };

    if pg_rest.contains('#') {
        return Err(db_policy_err(
            trace_id,
            "PostgreSQL PCA_DATABASE_URL fragments are forbidden",
        ));
    }

    let (authority_and_path, query_opt) = match pg_rest.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (pg_rest, None),
    };
    let authority = match authority_and_path.split_once('/') {
        Some((auth, _path)) => auth,
        None => authority_and_path,
    };
    if authority.is_empty() {
        return Err(db_policy_err(
            trace_id,
            "PostgreSQL PCA_DATABASE_URL requires an explicit URI host",
        ));
    }

    if authority.bytes().filter(|&b| b == b'@').count() > 1 {
        return Err(db_policy_err(
            trace_id,
            "malformed authority in PostgreSQL PCA_DATABASE_URL",
        ));
    }
    let hostport = match authority.rsplit_once('@') {
        Some((_userinfo, hp)) => hp,
        None => authority,
    };

    if hostport.is_empty() {
        return Err(db_policy_err(
            trace_id,
            "PostgreSQL PCA_DATABASE_URL requires an explicit URI host",
        ));
    }
    if hostport.contains(',') {
        return Err(db_policy_err(
            trace_id,
            "multi-host PostgreSQL PCA_DATABASE_URL is forbidden",
        ));
    }
    if hostport.contains('%') {
        return Err(db_policy_err(
            trace_id,
            "percent-encoded host or IPv6 zone ID is forbidden in PostgreSQL PCA_DATABASE_URL",
        ));
    }

    let explicit_host: &str = if hostport.starts_with('[') {
        let Some(close_idx) = hostport.find(']') else {
            return Err(db_policy_err(
                trace_id,
                "malformed IPv6 bracketed host in PostgreSQL PCA_DATABASE_URL",
            ));
        };
        let ipv6_inner = &hostport[1..close_idx];
        if ipv6_inner.is_empty() || ipv6_inner.parse::<Ipv6Addr>().is_err() {
            return Err(db_policy_err(
                trace_id,
                "invalid IPv6 literal host in PostgreSQL PCA_DATABASE_URL",
            ));
        }
        let suffix = &hostport[close_idx + 1..];
        if !suffix.is_empty() {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return Err(db_policy_err(
                    trace_id,
                    "malformed port suffix after IPv6 host in PostgreSQL PCA_DATABASE_URL",
                ));
            };
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
            {
                return Err(db_policy_err(
                    trace_id,
                    "invalid port in PostgreSQL PCA_DATABASE_URL",
                ));
            }
        }
        ipv6_inner
    } else {
        if hostport.contains('[') || hostport.contains(']') {
            return Err(db_policy_err(
                trace_id,
                "malformed host brackets in PostgreSQL PCA_DATABASE_URL",
            ));
        }
        let colon_count = hostport.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err(db_policy_err(
                trace_id,
                "unbracketed IPv6 or malformed port in PostgreSQL PCA_DATABASE_URL",
            ));
        }
        let host_part = if let Some((h, port_str)) = hostport.split_once(':') {
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
            {
                return Err(db_policy_err(
                    trace_id,
                    "invalid port in PostgreSQL PCA_DATABASE_URL",
                ));
            }
            h
        } else {
            hostport
        };
        if host_part.is_empty()
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(db_policy_err(
                trace_id,
                "invalid host in PostgreSQL PCA_DATABASE_URL",
            ));
        }
        host_part
    };

    // Parse query parameters independently to defeat host/hostaddr overrides and duplicate sslmode
    let mut explicit_uri_sslmode: Option<String> = None;
    if let Some(query) = query_opt {
        if !query.is_empty() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    return Err(db_policy_err(
                        trace_id,
                        "empty query parameter in PostgreSQL PCA_DATABASE_URL",
                    ));
                }
                let (raw_k, raw_v_opt) = match pair.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (pair, None),
                };
                let dec_k = percent_decode_strict(raw_k)
                    .ok_or_else(|| {
                        db_policy_err(trace_id, "malformed percent-encoding in PostgreSQL query")
                    })?
                    .to_ascii_lowercase();
                let raw_k_lower = raw_k.to_ascii_lowercase();

                if dec_k == "host"
                    || dec_k == "hostaddr"
                    || raw_k_lower == "host"
                    || raw_k_lower == "hostaddr"
                {
                    return Err(db_policy_err(
                        trace_id,
                        "host and hostaddr query overrides are forbidden in PostgreSQL PCA_DATABASE_URL",
                    ));
                }

                // sqlx-postgres also recognizes `ssl-mode`; reject it outright so it can never bypass
                // or duplicate canonical `sslmode`!
                if dec_k == "ssl-mode" || raw_k_lower == "ssl-mode" {
                    return Err(db_policy_err(
                        trace_id,
                        "use canonical sslmode parameter (ssl-mode alias forbidden)",
                    ));
                }

                if dec_k == "sslmode" || raw_k_lower == "sslmode" {
                    if explicit_uri_sslmode.is_some() {
                        return Err(db_policy_err(
                            trace_id,
                            "duplicate sslmode query parameters are forbidden",
                        ));
                    }
                    let raw_v = raw_v_opt.ok_or_else(|| {
                        db_policy_err(trace_id, "sslmode query parameter requires a value")
                    })?;
                    let dec_v = percent_decode_strict(raw_v)
                        .ok_or_else(|| {
                            db_policy_err(trace_id, "malformed percent-encoding in sslmode")
                        })?
                        .to_ascii_lowercase();
                    if dec_v.is_empty() {
                        return Err(db_policy_err(trace_id, "sslmode value must not be empty"));
                    }
                    explicit_uri_sslmode = Some(dec_v);
                } else if let Some(raw_v) = raw_v_opt {
                    let _ = percent_decode_strict(raw_v).ok_or_else(|| {
                        db_policy_err(trace_id, "malformed percent-encoding in PostgreSQL query")
                    })?;
                }
            }
        }
    }

    let is_loopback = is_strict_loopback_pg_host(explicit_host);

    // Step B: Cross-check against sqlx::postgres::PgConnectOptions (discarding sqlx::Error completely!)
    let opts = PgConnectOptions::from_str(raw_url)
        .map_err(|_| db_policy_err(trace_id, "invalid PostgreSQL PCA_DATABASE_URL"))?;

    if opts.get_socket().is_some() || opts.get_host().starts_with('/') {
        return Err(db_policy_err(
            trace_id,
            "Unix domain socket connections are forbidden in PostgreSQL PCA_DATABASE_URL",
        ));
    }

    if !hosts_match_normalized(explicit_host, opts.get_host()) {
        return Err(db_policy_err(
            trace_id,
            "PostgreSQL URI host mismatch against parsed connection options",
        ));
    }

    // Step C: Dual-checked non-loopback PostgreSQL TLS enforcement (blocks ambient PGSSLMODE bypass!)
    if !is_loopback {
        let uri_tls_ok = matches!(
            explicit_uri_sslmode.as_deref(),
            Some("require" | "verify-ca" | "verify-full")
        );
        let opts_tls_ok = matches!(
            opts.get_ssl_mode(),
            PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull
        );
        if !uri_tls_ok || !opts_tls_ok {
            return Err(db_policy_err(
                trace_id,
                "non-loopback PostgreSQL PCA_DATABASE_URL requires explicit sslmode=require|verify-ca|verify-full",
            ));
        }
    }

    Ok(ValidatedDatabaseUrl {
        backend: DatabaseBackendKind::Postgres,
        is_loopback,
    })
}

/// Strips leading blank lines and `-- ...` SQL comment lines from a semicolon-split DDL statement
/// so leading SQL verbs (`PRAGMA`, `ALTER TABLE`) are recognized accurately on DB reopen
/// (`ARCH-P5S2-001` §2.3 F).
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

async fn sqlite_table_has_column(
    pool: &SqlitePool,
    table_pragma_sql: &'static str,
    column_name: &str,
) -> Result<bool, sqlx::Error> {
    let rows = sqlx::query(table_pragma_sql).fetch_all(pool).await?;
    for row in rows {
        let name: String = row.try_get("name")?;
        if name.eq_ignore_ascii_case(column_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Initializes a SQLite WAL (or `sqlite::memory:` for unit tests) pool with per-connection
/// `PRAGMA`s, `busy_timeout = 5s`, disabled statement logging (`SEC-P5S2-SPEC-03`), and
/// idempotent schema application (fixing the latent SQLite reopen bug in `ARCH-P5S2-001` §2.3 F).
pub async fn init_sqlite_pool(database_url: &str) -> Result<SqlitePool, DomainError> {
    let lower = database_url.to_ascii_lowercase();
    let is_mem = lower.contains(":memory:") || lower.contains("mode=memory");
    let max_conns = if is_mem { 1 } else { 8 };
    let opts = SqliteConnectOptions::from_str(database_url)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-db-opts",
            )
            .with_detail("invalid SQLite database URL")
        })?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
        .disable_statement_logging();

    let pool = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .connect_with(opts)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-db",
            )
            .with_detail("failed connecting SQLite pool")
        })?;

    for raw_stmt in SQLITE_INITIAL_SCHEMA_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema",
            )
            .with_detail("failed applying relay_sqlite initial schema")
        })?;
    }

    let has_payout_updated_col = sqlite_table_has_column(
        &pool,
        "PRAGMA table_info(community_members)",
        "payout_target_updated_at_unix",
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::sqlite",
            "init-schema-0002-pragma",
        )
        .with_detail("failed inspecting SQLite community_members columns")
    })?;

    for raw_stmt in SQLITE_SLICE5_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        let upper = stmt.to_ascii_uppercase();
        if has_payout_updated_col
            && upper.starts_with("ALTER TABLE COMMUNITY_MEMBERS ADD COLUMN PAYOUT_TARGET_UPDATED_AT_UNIX")
        {
            continue;
        }
        if let Err(err) = sqlx::query(stmt).execute(&pool).await {
            let is_dup_col = upper.starts_with("ALTER TABLE ")
                && err.to_string().to_ascii_lowercase().contains("duplicate column");
            if !is_dup_col {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::sqlite",
                    "init-schema-0002",
                )
                .with_detail("failed applying relay_sqlite migration 0002"));
            }
        }
    }

    for raw_stmt in SQLITE_SLICE22B_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema-0003",
            )
            .with_detail("failed applying relay_sqlite migration 0003")
        })?;
    }

    for raw_stmt in SQLITE_ADR07_STOREFRONTS_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema-0004",
            )
            .with_detail("failed applying relay_sqlite migration 0004")
        })?;
    }

    let has_neighborhood_col = sqlite_table_has_column(
        &pool,
        "PRAGMA table_info(regional_btcmap_merchants)",
        "neighborhood",
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::sqlite",
            "init-schema-0005-pragma",
        )
        .with_detail("failed inspecting SQLite regional_btcmap_merchants columns")
    })?;
    let has_opening_hours_col = sqlite_table_has_column(
        &pool,
        "PRAGMA table_info(regional_btcmap_merchants)",
        "opening_hours",
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::sqlite",
            "init-schema-0005-pragma",
        )
        .with_detail("failed inspecting SQLite regional_btcmap_merchants columns")
    })?;
    let has_accepts_lightning_col = sqlite_table_has_column(
        &pool,
        "PRAGMA table_info(regional_btcmap_merchants)",
        "accepts_lightning",
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::sqlite",
            "init-schema-0005-pragma",
        )
        .with_detail("failed inspecting SQLite regional_btcmap_merchants columns")
    })?;
    let has_accepts_onchain_col = sqlite_table_has_column(
        &pool,
        "PRAGMA table_info(regional_btcmap_merchants)",
        "accepts_onchain",
    )
    .await
    .map_err(|_| {
        DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::sqlite",
            "init-schema-0005-pragma",
        )
        .with_detail("failed inspecting SQLite regional_btcmap_merchants columns")
    })?;

    for raw_stmt in SQLITE_ADR07_A1_MAP_CONFIG_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        let upper = stmt.to_ascii_uppercase();
        if (has_neighborhood_col
            && upper.starts_with("ALTER TABLE REGIONAL_BTCMAP_MERCHANTS ADD COLUMN NEIGHBORHOOD"))
            || (has_opening_hours_col
                && upper.starts_with("ALTER TABLE REGIONAL_BTCMAP_MERCHANTS ADD COLUMN OPENING_HOURS"))
            || (has_accepts_lightning_col
                && upper.starts_with("ALTER TABLE REGIONAL_BTCMAP_MERCHANTS ADD COLUMN ACCEPTS_LIGHTNING"))
            || (has_accepts_onchain_col
                && upper.starts_with("ALTER TABLE REGIONAL_BTCMAP_MERCHANTS ADD COLUMN ACCEPTS_ONCHAIN"))
        {
            continue;
        }
        if let Err(err) = sqlx::query(stmt).execute(&pool).await {
            let is_dup_col = upper.starts_with("ALTER TABLE ")
                && err.to_string().to_ascii_lowercase().contains("duplicate column");
            if !is_dup_col {
                return Err(DomainError::new(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "relay-server::sqlite",
                    "init-schema-0005",
                )
                .with_detail("failed applying relay_sqlite migration 0005"));
            }
        }
    }

    for raw_stmt in SQLITE_SPRINT_F_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema-0006",
            )
            .with_detail("failed applying relay_sqlite migration 0006")
        })?;
    }

    for raw_stmt in SQLITE_SPRINT_H_MIGRATION_SQL.split(';') {
        let stmt = strip_leading_sql_comments(raw_stmt);
        if stmt.is_empty() || stmt.to_ascii_uppercase().starts_with("PRAGMA ") {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::sqlite",
                "init-schema-0007",
            )
            .with_detail("failed applying relay_sqlite migration 0007")
        })?;
    }
    Ok(pool)
}

/// Idempotently applies PostgreSQL `0001`..`0007` forward migrations using `sqlx::raw_sql`
/// (PostgreSQL simple-query protocol). Never echoes SQL errors or DSN details.
pub async fn apply_postgres_migrations(pool: &PgPool, trace_id: &str) -> Result<(), DomainError> {
    sqlx::raw_sql(PG_INITIAL_SCHEMA_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres initial schema")
        })?;

    sqlx::raw_sql(PG_SLICE5_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0002")
        })?;

    sqlx::raw_sql(PG_SLICE22B_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0003")
        })?;

    sqlx::raw_sql(PG_ADR07_STOREFRONTS_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0004")
        })?;

    sqlx::raw_sql(PG_ADR07_A1_MAP_CONFIG_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0005")
        })?;

    sqlx::raw_sql(PG_SPRINT_F_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0006")
        })?;

    sqlx::raw_sql(PG_SPRINT_H_MIGRATION_SQL)
        .execute(pool)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                trace_id,
            )
            .with_detail("failed applying relay_postgres migration 0007")
        })?;

    Ok(())
}

/// Initializes a fail-closed PostgreSQL 16+ pool (`ARCH-P5S2-001` §3.2):
/// - Enforces [`validate_database_url_policy`] (rejecting non-loopback without strict TLS).
/// - Hard-disables statement logging (`SEC-P5S2-SPEC-03`).
/// - Enforces bounded pool (`max_connections = 16`, `acquire_timeout = 5s`, `test_before_acquire`).
/// - Idempotently applies `0001` + `0002` via `sqlx::raw_sql`.
pub async fn init_postgres_pool(database_url: &str) -> Result<PgPool, DomainError> {
    let validated = validate_database_url_policy(database_url, "init-pg-policy")?;
    if validated.backend != DatabaseBackendKind::Postgres {
        return Err(db_policy_err(
            "init-pg-policy",
            "init_postgres_pool requires a postgres:// or postgresql:// URL",
        ));
    }

    let opts = PgConnectOptions::from_str(database_url)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                "init-pg-opts",
            )
            .with_detail("invalid PostgreSQL database URL")
        })?
        .disable_statement_logging();

    let pool = PgPoolOptions::new()
        .max_connections(POSTGRES_MAX_CONNECTIONS)
        .acquire_timeout(POSTGRES_ACQUIRE_TIMEOUT)
        .test_before_acquire(true)
        .connect_with(opts)
        .await
        .map_err(|_| {
            DomainError::new(
                ErrorCode::RelayFailClosedMisconfigured,
                "relay-server::postgres",
                "init-pg-pool",
            )
            .with_detail("failed connecting PostgreSQL pool")
        })?;

    apply_postgres_migrations(&pool, "init-pg-schema").await?;
    Ok(pool)
}

/// Production dual-storage pool initializer enforcing [`validate_database_url_policy`]
/// before opening either a SQLite WAL file pool or a PostgreSQL 16+ pool (`ARCH-P5S2-001` §3.2).
pub async fn init_relay_db_pool(
    database_url: &str,
    trace_id: &str,
) -> Result<RelayDbPool, DomainError> {
    let validated = validate_database_url_policy(database_url, trace_id)?;
    match validated.backend {
        DatabaseBackendKind::Sqlite => Ok(RelayDbPool::Sqlite(init_sqlite_pool(database_url).await?)),
        DatabaseBackendKind::Postgres => {
            Ok(RelayDbPool::Postgres(init_postgres_pool(database_url).await?))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_rewriter_handles_all_five_lexical_states_and_numbered_bounds() {
        // Basic ?1.. ?13 and repeated reuse (?2, ?2 and ?6, ?6)
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "INSERT INTO t VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
            ),
            "INSERT INTO t VALUES ($1, $2, $3, $4, $5, $6, $6, $7, $8, $9, $10, $11, $12, $13)"
        );
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "UPDATE m SET a = ?1, b = ?2, c = ?2 WHERE id = ?3"
            ),
            "UPDATE m SET a = $1, b = $2, c = $2 WHERE id = $3"
        );

        // NEVER rewrites ?0, ?01, bare ?, or PostgreSQL JSONB ?, ?|, ?& operators
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT ?0, ?01, data ? 'key', data ?| array['a'], data ?& array['b'] FROM t WHERE x = ? AND y = ?1"
            ),
            "SELECT ?0, ?01, data ? 'key', data ?| array['a'], data ?& array['b'] FROM t WHERE x = ? AND y = $1"
        );

        // State 1: single-quoted string literals with escaped ''
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT '?1', 'it''s ?2 still literal ''?3''' WHERE id = ?1"
            ),
            "SELECT '?1', 'it''s ?2 still literal ''?3''' WHERE id = $1"
        );

        // State 2: double-quoted identifiers with escaped ""
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT \"?1\", \"col\"\"?2\"\"name\" FROM \"t?3\" WHERE id = ?1"
            ),
            "SELECT \"?1\", \"col\"\"?2\"\"name\" FROM \"t?3\" WHERE id = $1"
        );

        // State 3: line comments `-- ... \n` (including unmatched apostrophe inside comment!)
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT id FROM t -- don't rewrite ?3 or ?10\nWHERE id = ?1 -- trailing ?2"
            ),
            "SELECT id FROM t -- don't rewrite ?3 or ?10\nWHERE id = $1 -- trailing ?2"
        );

        // State 4: nested block comments `/* outer /* ?2 */ ?3 */`
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "/* outer /* inner ?2 */ still outer ?3 */ SELECT id FROM t WHERE id = ?1 /* tail ?4 */"
            ),
            "/* outer /* inner ?2 */ still outer ?3 */ SELECT id FROM t WHERE id = $1 /* tail ?4 */"
        );

        // State 5: dollar-quoted literals `$$...$$` and `$tag$...$tag$` (including tight near-EOF)
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT $$literal ?1 and ?10$$, $fn$?2 $not_end$ ?3$fn$, $tag_9$?4$tag_9$ WHERE id = ?1 AND k = ?2"
            ),
            "SELECT $$literal ?1 and ?10$$, $fn$?2 $not_end$ ?3$fn$, $tag_9$?4$tag_9$ WHERE id = $1 AND k = $2"
        );
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg("SELECT $long_tag$?9$long_tag$=?1"),
            "SELECT $long_tag$?9$long_tag$=$1"
        );

        // Existing $1 is NOT misread as a dollar-quote tag (starts with digit!)
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg("SELECT $1, ?2 WHERE a = ?10"),
            "SELECT $1, $2 WHERE a = $10"
        );

        // Multi-byte UTF-8 content preserved losslessly
        assert_eq!(
            rewrite_sqlite_placeholders_for_pg(
                "SELECT 'café ☕ ?9' FROM t WHERE note = ?1 AND city = ?2"
            ),
            "SELECT 'café ☕ ?9' FROM t WHERE note = $1 AND city = $2"
        );
    }

    #[test]
    fn strip_leading_sql_comments_handles_0001_pragma_and_0002_alter_table() {
        let first_0001 = SQLITE_INITIAL_SCHEMA_SQL.split(';').next().unwrap();
        assert_eq!(
            strip_leading_sql_comments(first_0001),
            "PRAGMA journal_mode = WAL"
        );

        let first_0002 = SQLITE_SLICE5_MIGRATION_SQL.split(';').next().unwrap();
        assert_eq!(
            strip_leading_sql_comments(first_0002),
            "ALTER TABLE community_members ADD COLUMN payout_target_updated_at_unix INTEGER"
        );
    }

    #[test]
    fn validate_database_url_policy_enforces_all_fail_closed_invariants_without_password_echo() {
        let sentinel = "SUPER_SECRET_DB_PASS_CANARY_847291";

        let rejected_urls = [
            "".to_string(),
            "   ".to_string(),
            " sqlite:///var/lib/pca/relay.db".to_string(),
            "sqlite:///var/lib/pca/relay.db ".to_string(),
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?sslmode=disable "),
            format!(" postgres://pca:{sentinel}@127.0.0.1:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\u{FFFD}"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\\evil"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\n"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\r"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\0"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\x1f"),
            format!("postgres://pca:{sentinel}@127.0.0.1/pca\x7f"),
            // Unrecognized / bare schemes
            format!("mysql://pca:{sentinel}@127.0.0.1:3306/pca"),
            format!("http://pca:{sentinel}@127.0.0.1/pca"),
            "/var/lib/pca/relay.db".to_string(),
            "sqlite::memory:".to_string(),
            // SQLite bypass vectors
            "sqlite://".to_string(),
            "sqlite://?mode=ro".to_string(),
            "sqlite://:memory:".to_string(),
            "sqlite:///tmp/relay.db?mode=memory".to_string(),
            "sqlite:///tmp/relay.db?MODE=MEMORY".to_string(),
            "sqlite://%3Amemory%3A".to_string(),
            "sqlite:///tmp/relay.db?mode=%6demory".to_string(),
            "sqlite:///tmp/relay.db?mode%3Dmemory".to_string(),
            "sqlite:///tmp/relay.db?%6dode=memory".to_string(),
            // Postgres empty host / socket smuggling
            "postgres:///pca_relay".to_string(),
            format!("postgres://pca:{sentinel}@/pca_relay"),
            "postgres://:5432/pca_relay".to_string(),
            // Multi-host comma bypass
            format!("postgres://pca:{sentinel}@127.0.0.1,db.evil.example:5432/pca?sslmode=disable"),
            // Percent-encoded host & IPv6 zone ID
            format!("postgres://pca:{sentinel}@[::1%25eth0]:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@[::1%eth0]:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.%31:5432/pca?sslmode=disable"),
            // Query-param host / hostaddr overrides (raw + percent-encoded)
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?host=evil.example&sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?HOST=/tmp&sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?hostaddr=198.51.100.1&sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?%68ost=evil.example&sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca?%68ostaddr=198.51.100.1&sslmode=disable"),
            // Duplicate sslmode / ssl-mode alias ambiguity
            format!("postgres://pca:{sentinel}@postgres:5432/pca?sslmode=disable&sslmode=require"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca?sslmode=require&sslmode=disable"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca?sslmode=require&sslmode=require"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca?ssl-mode=require"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca?sslmode=require&ssl-mode=disable"),
            // Non-loopback missing or weakened TLS
            format!("postgres://pca:{sentinel}@postgres:5432/pca_relay"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=disable"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=allow"),
            format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=prefer"),
            format!("postgresql://pca:{sentinel}@db.internal.example:5432/pca_relay"),
            // Loopback lookalikes treated strictly as non-loopback
            format!("postgres://pca:{sentinel}@[::ffff:127.0.0.1]:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@0.0.0.0:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@[::]:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.1.evil.example:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@localhost.evil.example:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@localhost.:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@LOCALHOST:5432/pca?sslmode=disable"),
            format!("postgres://pca:{sentinel}@127.0.0.2:5432/pca?sslmode=disable"),
        ];

        for bad in &rejected_urls {
            let err = validate_database_url_policy(bad, "t-db-deny")
                .expect_err(&format!("expected URL to fail closed: {bad:?}"));
            assert_eq!(err.code, ErrorCode::RelayFailClosedMisconfigured);
            let detail = err.safe_detail.as_deref().unwrap_or("");
            assert!(
                !detail.contains(sentinel) && !err.to_string().contains(sentinel),
                "sentinel password leaked in DomainError for rejected URL!"
            );
        }

        // Positive allowlist
        let ok_sqlite = validate_database_url_policy("sqlite:///var/lib/pca/relay.db", "t-ok-sq")
            .unwrap();
        assert_eq!(ok_sqlite.backend, DatabaseBackendKind::Sqlite);

        for ok_pg_tls in [
            format!("postgres://pca:{sentinel}@postgres:5432/pca_relay?sslmode=require"),
            format!("postgresql://pca:{sentinel}@db.example.org:5432/pca_relay?sslmode=verify-ca&sslrootcert=/etc/pca/certs/pg-ca.crt"),
            format!("postgres://pca:{sentinel}@db.example.org:5432/pca_relay?sslmode=verify-full&sslrootcert=/etc/pca/certs/pg-ca.crt"),
        ] {
            let v = validate_database_url_policy(&ok_pg_tls, "t-ok-pg-tls").unwrap();
            assert_eq!(v.backend, DatabaseBackendKind::Postgres);
            assert!(!v.is_loopback);
        }

        for ok_pg_lo in [
            format!("postgres://pca:{sentinel}@127.0.0.1:5432/pca_parity?sslmode=disable"),
            format!("postgres://pca:{sentinel}@[::1]:5432/pca_parity?sslmode=disable"),
            format!("postgres://pca:{sentinel}@localhost:5432/pca_parity?sslmode=disable"),
        ] {
            let v = validate_database_url_policy(&ok_pg_lo, "t-ok-pg-lo").unwrap();
            assert_eq!(v.backend, DatabaseBackendKind::Postgres);
            assert!(v.is_loopback);
        }
    }

    #[tokio::test]
    async fn fetch_live_directory_counts_tracks_active_members_and_verified_merchants_excluding_banned()
    {
        let sqlite_pool = init_sqlite_pool("sqlite::memory:").await.unwrap();
        let pool = RelayDbPool::Sqlite(sqlite_pool);

        // Empty table -> (0, 0)
        assert_eq!(pool.fetch_live_directory_counts().await.unwrap(), (0, 0));

        let insert_member = |pk: String, roles: Vec<CommunityRole>, is_banned: i32| {
            let pool = pool.clone();
            async move {
                let roles_json = serde_json::to_string(&roles).unwrap();
                pool.execute(
                    "INSERT INTO community_members \
                     (pubkey_hex64, roles_json, enrolled_cohorts_json, admitted_at_unix, updated_at_unix, is_banned) \
                     VALUES (?1, ?2, '[]', 1700000000, 1700000000, ?3)",
                    &[
                        BindParam::Text(&pk),
                        BindParam::Text(&roles_json),
                        BindParam::I32(is_banned),
                    ],
                )
                .await
                .unwrap();
            }
        };

        // Active Owner + active Neighbor -> (2, 0)
        insert_member("1".repeat(64), vec![CommunityRole::Owner], 0).await;
        insert_member("2".repeat(64), vec![CommunityRole::Neighbor], 0).await;
        assert_eq!(pool.fetch_live_directory_counts().await.unwrap(), (2, 0));

        // Active VerifiedMerchant + active dual-role [BoardAdmin, VerifiedMerchant] -> (4, 2)
        insert_member("3".repeat(64), vec![CommunityRole::VerifiedMerchant], 0).await;
        insert_member(
            "4".repeat(64),
            vec![CommunityRole::BoardAdmin, CommunityRole::VerifiedMerchant],
            0,
        )
        .await;
        assert_eq!(pool.fetch_live_directory_counts().await.unwrap(), (4, 2));

        // Banned Neighbor + banned VerifiedMerchant MUST be excluded from BOTH totals!
        insert_member("5".repeat(64), vec![CommunityRole::Neighbor], 1).await;
        insert_member("6".repeat(64), vec![CommunityRole::VerifiedMerchant], 1).await;
        assert_eq!(pool.fetch_live_directory_counts().await.unwrap(), (4, 2));

        pool.close().await;
    }

    #[tokio::test]
    async fn migration_0005_sqlite_idempotency_and_check_constraints() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pca_m0005_idemp_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let db_file = tmp_dir.join("relay_0005.db");
        let _ = std::fs::remove_file(&db_file);
        let url = format!("sqlite://{}", db_file.to_string_lossy().replace('\\', "/"));

        let p1 = init_sqlite_pool(&url).await.unwrap();
        let owner_pk = "a".repeat(64);
        let pool1 = RelayDbPool::Sqlite(p1);

        // Valid singleton community_map_config row succeeds
        pool1
            .execute(
                "INSERT INTO community_map_config \
                 (id, center_lat_e5, center_lon_e5, radius_meters, tile_proxy_enabled, osm_sync_enabled, \
                  last_osm_sync_unix, updated_at_unix, updated_by_pubkey) \
                 VALUES (1, -115000, 3695000, 5000, 1, 1, NULL, 1700000000, ?1)",
                &[BindParam::Text(&owner_pk)],
            )
            .await
            .unwrap();

        // Invalid radius_meters (2500) rejected by CHECK constraint
        assert!(pool1
            .execute(
                "UPDATE community_map_config SET radius_meters = 2500 WHERE id = 1",
                &[],
            )
            .await
            .is_err());

        // Invalid singleton id = 2 rejected by CHECK (id = 1)
        assert!(pool1
            .execute(
                "INSERT INTO community_map_config \
                 (id, center_lat_e5, center_lon_e5, radius_meters, tile_proxy_enabled, osm_sync_enabled, \
                  last_osm_sync_unix, updated_at_unix, updated_by_pubkey) \
                 VALUES (2, 0, 0, 1000, 1, 1, NULL, 1700000000, ?1)",
                &[BindParam::Text(&owner_pk)],
            )
            .await
            .is_err());

        // 4 expanded OSM columns present on regional_btcmap_merchants
        pool1
            .execute(
                "INSERT INTO regional_btcmap_merchants \
                 (btcmap_id, name, category, lat_e5, lon_e5, osm_node_id, synced_at_unix, \
                  neighborhood, opening_hours, accepts_lightning, accepts_onchain) \
                 VALUES ('osm:node:99', 'Test Cafe', 'cafe', -115000, 3695000, 99, 1700000000, \
                         'Kimbo', 'Mo-Fr 08:00-18:00', 1, 1)",
                &[],
            )
            .await
            .unwrap();
        pool1.close().await;

        // Re-opening existing DB MUST apply 0005 idempotently without duplicate-column errors
        let p2 = init_sqlite_pool(&url).await.unwrap();
        let pool2 = RelayDbPool::Sqlite(p2);
        let row = pool2
            .fetch_optional(
                "SELECT neighborhood, opening_hours, accepts_lightning, accepts_onchain \
                 FROM regional_btcmap_merchants WHERE btcmap_id = 'osm:node:99'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_string("neighborhood").unwrap(), "Kimbo");
        assert_eq!(row.try_get_string("opening_hours").unwrap(), "Mo-Fr 08:00-18:00");
        assert_eq!(row.try_get_i32("accepts_lightning").unwrap(), 1);
        assert_eq!(row.try_get_i32("accepts_onchain").unwrap(), 1);
        pool2.close().await;

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn migration_0006_sqlite_idempotency_check_and_partial_unique_constraints() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pca_m0006_idemp_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let db_file = tmp_dir.join("relay_0006.db");
        let _ = std::fs::remove_file(&db_file);
        let url = format!("sqlite://{}", db_file.to_string_lossy().replace('\\', "/"));

        let p1 = init_sqlite_pool(&url).await.unwrap();
        let pool1 = RelayDbPool::Sqlite(p1);
        let pk_a = "a".repeat(64);
        let pk_b = "b".repeat(64);
        let code_sha = "c".repeat(64);

        // 1. Seed parent admission_invites row -> valid admission_invite_shop_links succeeds
        pool1
            .execute(
                "INSERT INTO admission_invites \
                 (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
                 VALUES (?1, 'verified_merchant', ?2, 1700000000, 1700003600, 1, 0, 0)",
                &[BindParam::Text(&code_sha), BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        pool1
            .execute(
                "INSERT INTO admission_invite_shop_links \
                 (code_sha256, osm_node_id, shop_name, shop_category, public_shop_lat_e5, public_shop_lon_e5, landmark_label, created_at_unix) \
                 VALUES (?1, 9001, 'Mombasa Roasters', 'cafe', -129206, 3682195, 'Near Blue Gate', 1700000000)",
                &[BindParam::Text(&code_sha)],
            )
            .await
            .unwrap();

        // Out-of-range latitude CHECK rejected on admission_invite_shop_links
        let code_sha2 = "d".repeat(64);
        pool1
            .execute(
                "INSERT INTO admission_invites \
                 (code_sha256, target_role, issued_by_pubkey, issued_at_unix, expires_at_unix, max_uses, uses, revoked) \
                 VALUES (?1, 'verified_merchant', ?2, 1700000000, 1700003600, 1, 0, 0)",
                &[BindParam::Text(&code_sha2), BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        assert!(pool1
            .execute(
                "INSERT INTO admission_invite_shop_links \
                 (code_sha256, osm_node_id, shop_name, shop_category, public_shop_lat_e5, public_shop_lon_e5, landmark_label, created_at_unix) \
                 VALUES (?1, NULL, 'Bad Coords', 'cafe', 9000000, 0, 'Pole', 1700000000)",
                &[BindParam::Text(&code_sha2)],
            )
            .await
            .is_err());

        // 2. Partial unique index idx_verified_merchant_storefronts_osm_node_unique:
        //    Allows multiple NULL osm_node_id storefronts, rejects duplicate non-NULL osm_node_id!
        pool1
            .execute(
                "INSERT INTO verified_merchant_storefronts \
                 (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, landmark_label, \
                  shop_name, shop_category, publish_public_pin, osm_node_id, osm_sync_consent, updated_at_unix) \
                 VALUES (?1, 'test-slug', -129206, 3682195, 'Market', 'Shop A', 'cafe', 1, 777, 0, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        assert!(pool1
            .execute(
                "INSERT INTO verified_merchant_storefronts \
                 (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, landmark_label, \
                  shop_name, shop_category, publish_public_pin, osm_node_id, osm_sync_consent, updated_at_unix) \
                 VALUES (?1, 'test-slug', -129206, 3682195, 'Market', 'Shop B', 'cafe', 1, 777, 0, 1700000000)",
                &[BindParam::Text(&pk_b)],
            )
            .await
            .is_err());
        let pk_c = "e".repeat(64);
        let pk_d = "f".repeat(64);
        for pk in [&pk_c, &pk_d] {
            pool1
                .execute(
                    "INSERT INTO verified_merchant_storefronts \
                     (merchant_pubkey, community_slug, public_shop_lat_e5, public_shop_lon_e5, landmark_label, \
                      shop_name, shop_category, publish_public_pin, osm_node_id, osm_sync_consent, updated_at_unix) \
                     VALUES (?1, 'test-slug', -129206, 3682195, 'Market', 'Non-OSM', 'cafe', 1, NULL, 0, 1700000000)",
                    &[BindParam::Text(pk)],
                )
                .await
                .unwrap();
        }

        // 3. Partial unique index idx_merchant_claims_one_pending_per_claimant:
        //    Allows 1 pending claim per claimant; rejects 2nd pending; allows 2nd after 1st is withdrawn!
        pool1
            .execute(
                "INSERT INTO merchant_verification_claims \
                 (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                  requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                  reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
                 VALUES ('mcl_000000000000000000000001', ?1, NULL, 'Bakery', 'bakery', 'Corner', \
                         ?2, ?3, 'Ask for me', 'pending', NULL, '', 1700000000, 1700000000)",
                &[
                    BindParam::Text(&pk_a),
                    BindParam::OptI32(None),
                    BindParam::OptI32(None),
                ],
            )
            .await
            .unwrap();
        assert!(pool1
            .execute(
                "INSERT INTO merchant_verification_claims \
                 (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                  requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                  reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
                 VALUES ('mcl_000000000000000000000002', ?1, NULL, 'Bakery 2', 'bakery', 'Corner', \
                         NULL, NULL, '', 'pending', NULL, '', 1700000001, 1700000001)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());
        pool1
            .execute(
                "UPDATE merchant_verification_claims SET status = 'withdrawn' \
                 WHERE claim_id = 'mcl_000000000000000000000001'",
                &[],
            )
            .await
            .unwrap();
        pool1
            .execute(
                "INSERT INTO merchant_verification_claims \
                 (claim_id, claimant_pubkey, osm_node_id, requested_shop_name, requested_category, \
                  requested_landmark, requested_lat_e5, requested_lon_e5, steward_note, status, \
                  reviewed_by_pubkey, review_reason, created_at_unix, updated_at_unix) \
                 VALUES ('mcl_000000000000000000000002', ?1, NULL, 'Bakery 2', 'bakery', 'Corner', \
                         -129206, 3682195, '', 'pending', NULL, '', 1700000002, 1700000002)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();

        // 4. admin_sign_requests CHECK constraints (kind IN (30004, 30023), expires_at_unix > created_at_unix)
        pool1
            .execute(
                "INSERT INTO admin_sign_requests \
                 (req_id, author_pubkey, kind, d_slug, summary_label, tags_json, content, status, \
                  published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('srq_000000000000000000000001', ?1, 30023, 'btc-101', 'Lesson 1', '[[\"d\",\"btc-101\"],[\"-\"]]', \
                         'Hello', 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        // Invalid kind = 1 rejected
        assert!(pool1
            .execute(
                "INSERT INTO admin_sign_requests \
                 (req_id, author_pubkey, kind, d_slug, summary_label, tags_json, content, status, \
                  published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('srq_000000000000000000000002', ?1, 1, 'bad', 'Bad', '[]', \
                         'Hello', 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());
        // expires_at_unix <= created_at_unix rejected
        assert!(pool1
            .execute(
                "INSERT INTO admin_sign_requests \
                 (req_id, author_pubkey, kind, d_slug, summary_label, tags_json, content, status, \
                  published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('srq_000000000000000000000003', ?1, 30004, 'bad-exp', 'Bad', '[]', \
                         'Hello', 'pending', NULL, 1700000000, 1700000000, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());

        pool1.close().await;

        // 5. Re-opening existing DB applies 0006 idempotently and preserves OptI32 decoding!
        let p2 = init_sqlite_pool(&url).await.unwrap();
        let pool2 = RelayDbPool::Sqlite(p2);
        let row = pool2
            .fetch_optional(
                "SELECT requested_lat_e5, requested_lon_e5 FROM merchant_verification_claims \
                 WHERE claim_id = 'mcl_000000000000000000000001'",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_opt_i32("requested_lat_e5").unwrap(), None);
        assert_eq!(row.try_get_opt_i32("requested_lon_e5").unwrap(), None);
        pool2.close().await;

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn migration_0007_sqlite_idempotency_and_constraints() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pca_m0007_idemp_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let db_file = tmp_dir.join("relay_0007.db");
        let _ = std::fs::remove_file(&db_file);
        let url = format!("sqlite://{}", db_file.to_string_lossy().replace('\\', "/"));

        let p1 = init_sqlite_pool(&url).await.unwrap();
        let pool1 = RelayDbPool::Sqlite(p1);
        let pk_a = "a".repeat(64);
        let ev_1 = "1".repeat(64);
        let dedup_1 = "2".repeat(64);
        let dedup_2 = "3".repeat(64);

        // 1. community_profile_config singleton id = 1 succeeds; id = 2 & invalid flags rejected
        pool1
            .execute(
                "INSERT INTO community_profile_config \
                 (id, display_name, description, welcome_message, contact, default_language, \
                  default_currency, tourist_can_post_general, market_categories_json, \
                  avatar_image_url, banner_image_url, pinned_announcement_ids_json, \
                  updated_by_pubkey, updated_at_unix) \
                 VALUES (1, 'Kimbo Village', 'Circular economy', 'Karibu', 'hello@kimbo.example', \
                         'en', 'KES', 1, '[\"Food & Produce\"]', NULL, NULL, '[]', ?1, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        assert!(pool1
            .execute(
                "INSERT INTO community_profile_config \
                 (id, display_name, updated_by_pubkey, updated_at_unix) \
                 VALUES (2, 'Second Row', ?1, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());
        assert!(pool1
            .execute(
                "UPDATE community_profile_config SET tourist_can_post_general = 2 WHERE id = 1",
                &[],
            )
            .await
            .is_err());
        assert!(pool1
            .execute(
                "UPDATE community_profile_config SET display_name = '' WHERE id = 1",
                &[],
            )
            .await
            .is_err());

        // 2. townsquare_report_signals: valid insert, UNIQUE (target_event_id, reporter_dedup_hash),
        //    category & status CHECK constraints
        pool1
            .execute(
                "INSERT INTO townsquare_report_signals \
                 (signal_id, target_event_id, category, reporter_dedup_hash, status, \
                  resolved_by_pubkey, resolved_at_unix, created_at_unix) \
                 VALUES ('rsg_000000000000000000000001', ?1, 'spam', ?2, 'pending', NULL, NULL, 1700000001)",
                &[BindParam::Text(&ev_1), BindParam::Text(&dedup_1)],
            )
            .await
            .unwrap();
        // Duplicate (target_event_id, reporter_dedup_hash) rejected
        assert!(pool1
            .execute(
                "INSERT INTO townsquare_report_signals \
                 (signal_id, target_event_id, category, reporter_dedup_hash, status, \
                  resolved_by_pubkey, resolved_at_unix, created_at_unix) \
                 VALUES ('rsg_000000000000000000000002', ?1, 'scam', ?2, 'pending', NULL, NULL, 1700000002)",
                &[BindParam::Text(&ev_1), BindParam::Text(&dedup_1)],
            )
            .await
            .is_err());
        // Different reporter_dedup_hash on same target succeeds
        pool1
            .execute(
                "INSERT INTO townsquare_report_signals \
                 (signal_id, target_event_id, category, reporter_dedup_hash, status, \
                  resolved_by_pubkey, resolved_at_unix, created_at_unix) \
                 VALUES ('rsg_000000000000000000000002', ?1, 'scam', ?2, 'pending', NULL, NULL, 1700000002)",
                &[BindParam::Text(&ev_1), BindParam::Text(&dedup_2)],
            )
            .await
            .unwrap();
        // Invalid category rejected
        assert!(pool1
            .execute(
                "INSERT INTO townsquare_report_signals \
                 (signal_id, target_event_id, category, reporter_dedup_hash, status, \
                  resolved_by_pubkey, resolved_at_unix, created_at_unix) \
                 VALUES ('rsg_000000000000000000000003', ?1, 'bogus', ?2, 'pending', NULL, NULL, 1700000003)",
                &[BindParam::Text(&ev_1), BindParam::Text(&"4".repeat(64))],
            )
            .await
            .is_err());

        // 3. admin_governance_sign_requests: kind IN (1, 30078), pin_after_publish CHECK, expiry CHECK
        pool1
            .execute(
                "INSERT INTO admin_governance_sign_requests \
                 (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
                  pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('gsq_000000000000000000000001', ?1, 1, 'announcements', 'Market Day', \
                         '[[\"-\"],[\"h\",\"announcements\"],[\"t\",\"announcement\"]]', 'See you Saturday', \
                         1, 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        pool1
            .execute(
                "INSERT INTO admin_governance_sign_requests \
                 (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
                  pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('gsq_000000000000000000000002', ?1, 30078, 'group-farmers', 'Farmers Circle', \
                         '[[\"-\"],[\"d\",\"kijiji/group/group-farmers\"]]', '{\"slug\":\"group-farmers\"}', \
                         0, 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .unwrap();
        // kind = 30078 with pin_after_publish = 1 rejected
        assert!(pool1
            .execute(
                "INSERT INTO admin_governance_sign_requests \
                 (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
                  pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('gsq_000000000000000000000003', ?1, 30078, 'group-bad', 'Bad Pin', '[]', '{}', \
                         1, 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());
        // Invalid kind = 9 rejected
        assert!(pool1
            .execute(
                "INSERT INTO admin_governance_sign_requests \
                 (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
                  pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('gsq_000000000000000000000004', ?1, 9, 'group-bad', 'Bad Kind', '[]', 'hi', \
                         0, 'pending', NULL, 1700000000, 1700000600, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());
        // expires_at_unix <= created_at_unix rejected
        assert!(pool1
            .execute(
                "INSERT INTO admin_governance_sign_requests \
                 (req_id, author_pubkey, kind, target_slug, summary_label, tags_json, content, \
                  pin_after_publish, status, published_event_id, created_at_unix, expires_at_unix, updated_at_unix) \
                 VALUES ('gsq_000000000000000000000005', ?1, 1, 'announcements', 'Bad Exp', '[]', 'hi', \
                         0, 'pending', NULL, 1700000000, 1700000000, 1700000000)",
                &[BindParam::Text(&pk_a)],
            )
            .await
            .is_err());

        pool1.close().await;

        // 4. Re-opening existing DB applies 0007 idempotently and preserves persisted rows
        let p2 = init_sqlite_pool(&url).await.unwrap();
        let pool2 = RelayDbPool::Sqlite(p2);
        let row = pool2
            .fetch_optional(
                "SELECT display_name, tourist_can_post_general FROM community_profile_config WHERE id = 1",
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_string("display_name").unwrap(), "Kimbo Village");
        assert_eq!(row.try_get_i32("tourist_can_post_general").unwrap(), 1);
        let sig_count = pool2
            .fetch_scalar_i64("SELECT COUNT(*) FROM townsquare_report_signals", &[])
            .await
            .unwrap();
        assert_eq!(sig_count, 2);
        let gov_count = pool2
            .fetch_scalar_i64("SELECT COUNT(*) FROM admin_governance_sign_requests", &[])
            .await
            .unwrap();
        assert_eq!(gov_count, 2);
        pool2.close().await;

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
