//! Thin production entrypoint for `services/relay-server` (`ADR-0004` Option B, `CR-P4S1-09`, `SEC-P4S1-12`).
//!
//! Supports native `--healthcheck` loopback HTTP/1.1 `/readyz` probe for `FROM scratch` containers,
//! fails closed pre-DB/pre-bind on missing/ephemeral `PCA_DATABASE_URL`, malformed `PCA_BIND_ADDR`,
//! invalid `PCA_LNURL_*` / `FF_*` / `PCA_METRICS_BIND_ADDR`, or any weakened 7-point `startup_preflight`
//! invariant, and optionally binds an isolated loopback/private `/metrics` listener (`0` new crates).

use core_ports::{ClockPort, EntropyPort, TileUpstreamPort};
use core_protocol_engine::nip42::RelayBootConfig;
use core_redaction::RedactionGate;
use core_types::{DirectoryCard7Fields, DomainError, ErrorCode};
use relay_server::{
    admin_api::{parse_admin_api_writes_enabled_env, parse_admin_extra_origins_env},
    admission::{parse_issue_invite_cli, run_issue_invite},
    db::{init_relay_db_pool, validate_database_url_policy},
    map_merchants::{OsmOverpassSyncPort, PinnedHttpsOsmOverpassSync},
    map_tiles::{PinnedHttpsTileUpstream, RelayMapConfig, UnavailableTileUpstream},
    platform_nip05::{build_platform_nip05_router, PlatformNip05State},
    startup_preflight::{
        parse_feature_flags_env_config, parse_lnurl_env_config, parse_metrics_bind_addr,
        parse_platform_nip05_boot_config, parse_server_mode, parse_trusted_proxy_ip,
        RelayServerConfig, ServerMode,
    },
    ws_transport::{
        build_metrics_router, build_router, parse_blossom_storage_env_config, RelayAppState,
    },
};
use std::env;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const DEFAULT_BIND_PORT: u16 = 8080;
const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTHCHECK_MAX_RESPONSE_BYTES: usize = 4_096;
const BLOSSOM_GC_INITIAL_DELAY: Duration = Duration::from_secs(120);
const BLOSSOM_GC_INTERVAL: Duration = Duration::from_secs(21_600);

struct SystemClock;
impl ClockPort for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

struct OsCsprngEntropy;
impl EntropyPort for OsCsprngEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if getrandom::getrandom(dest).is_err() {
            std::process::abort();
        }
    }
}

fn emit_boot_error(code: ErrorCode, detail: &'static str) {
    let payload = serde_json::json!({
        "level": "ERROR",
        "module_boundary": "relay-server::main",
        "trace_id": "boot",
        "error_code": code.as_str(),
        "detail": detail,
    });
    let _ = writeln!(std::io::stderr(), "{payload}");
}

/// Fail-closed env lookup: distinguishes unset (`None`) from non-UTF-8 (`Some("\u{FFFD}")`)
/// so malformed OS environment bytes never silently fall back to defaults.
fn get_env_fail_closed(key: &str) -> Option<String> {
    match env::var(key) {
        Ok(val) => Some(val),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => Some("\u{FFFD}".to_string()),
    }
}

/// Resolves the concrete TCP target for `--healthcheck` from optional `PCA_BIND_ADDR` (`CR-P5S1-02`):
/// - Unset -> `127.0.0.1:8080`
/// - Rejects malformed addresses or `port == 0`
/// - Maps wildcard binds (`0.0.0.0:p` -> `127.0.0.1:p`, `[::]:p` -> `[::1]:p`)
/// - Preserves concrete IPv4/IPv6 bind addresses (`[::1]:8443`, `172.28.0.10:8080`, etc.).
fn resolve_healthcheck_target(raw_bind: Option<&str>) -> Option<SocketAddr> {
    let Some(raw) = raw_bind else {
        return Some(SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_BIND_PORT)));
    };
    let addr = raw.parse::<SocketAddr>().ok()?;
    if addr.port() == 0 {
        return None;
    }
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, v4.port())))
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            Some(SocketAddr::from((Ipv6Addr::LOCALHOST, v6.port())))
        }
        concrete => Some(concrete),
    }
}

/// Returns `true` when `metrics` would collide with `primary` at bind time (`CR-P5S1-08`).
fn bind_addrs_overlap(primary: SocketAddr, metrics: SocketAddr) -> bool {
    primary.port() == metrics.port()
        && (primary.ip().is_unspecified() || metrics.ip() == primary.ip())
}

/// Validates RFC 9112 HTTP/1.1 or HTTP/1.0 `200` status line (accepting empty reason-phrase
/// `HTTP/1.1 200\r\n` as well as `HTTP/1.1 200 OK\r\n`, while rejecting `HTTP/1.1 2000` or
/// truncated status lines lacking a newline terminator).
fn is_http_200_status_line(raw: &[u8]) -> bool {
    if !raw.contains(&b'\n') {
        return false;
    }
    let Some(rest) = raw
        .strip_prefix(b"HTTP/1.1 200")
        .or_else(|| raw.strip_prefix(b"HTTP/1.0 200"))
    else {
        return false;
    };
    matches!(rest.first(), Some(b' ' | b'\r' | b'\n'))
}

/// Spawns a shared graceful-shutdown signal watcher handling `SIGINT`/`Ctrl-C` and Unix `SIGTERM`
/// (Linux PID 1 container stop) without introducing external crates (`OPS-P5S1-07`).
fn spawn_shutdown_signal() -> (
    tokio::sync::watch::Sender<bool>,
    tokio::sync::watch::Receiver<bool>,
) {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let signal_tx = tx.clone();
    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };

        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sigterm) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sigterm.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
        let _ = signal_tx.send(true);
    });
    (tx, rx)
}

async fn wait_for_shutdown(mut rx: tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    let _ = rx.wait_for(|&signaled| signaled).await;
}

/// Executes one deterministic Blossom GC cycle (90d Class B-2 Hard-TTL + 24h/7d Orphan GC),
/// logging strictly zero-PII numeric counts or static error codes (`FA1`).
async fn run_blossom_gc_cycle(state: &RelayAppState) {
    let b2_res = state.run_class_b2_hard_ttl_gc("blossom-gc-b2").await;
    let orphan_res = state.run_orphan_blob_gc("blossom-gc-orphan").await;
    match (b2_res, orphan_res) {
        (Ok(class_b2_deleted), Ok(orphan_deleted)) => {
            let payload = serde_json::json!({
                "level": "INFO",
                "module_boundary": "relay-server::blossom_gc",
                "trace_id": "blossom-gc",
                "class_b2_deleted": class_b2_deleted,
                "orphan_deleted": orphan_deleted,
            });
            let _ = writeln!(std::io::stderr(), "{payload}");
        }
        (b2, orphan) => {
            if let Err(err) = b2 {
                state
                    .metrics
                    .record_error("relay-server::blossom_gc", err.code);
                emit_boot_error(err.code, "scheduled class B-2 hard-TTL GC failed");
            }
            if let Err(err) = orphan {
                state
                    .metrics
                    .record_error("relay-server::blossom_gc", err.code);
                emit_boot_error(err.code, "scheduled Blossom orphan GC failed");
            }
        }
    }
}

/// Spawns the shutdown-aware background Blossom GC task (`120 s` initial boot delay, `6 h` =
/// `21_600 s` cadence, zero panics, zero PII/secrets — `FA1`).
fn spawn_blossom_gc_task(
    state: Arc<RelayAppState>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            () = wait_for_shutdown(shutdown_rx.clone()) => return,
            () = tokio::time::sleep(BLOSSOM_GC_INITIAL_DELAY) => {}
        }
        let mut ticker = tokio::time::interval(BLOSSOM_GC_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = wait_for_shutdown(shutdown_rx.clone()) => break,
                _ = ticker.tick() => {
                    run_blossom_gc_cycle(&state).await;
                }
            }
        }
    })
}

/// Pure-Tokio lightweight HTTP/1.1 `GET /readyz` probe (`<= 4 KiB` status line, `2s` timeout).
/// Enables native OCI `HEALTHCHECK` in `FROM scratch` images without shipping `curl`/`wget`.
async fn probe_local_readyz(target: SocketAddr) -> bool {
    let probe_fut = async {
        let stream = tokio::net::TcpStream::connect(target).await.ok()?;
        let req = format!("GET /readyz HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
        let req_bytes = req.as_bytes();
        let mut written = 0usize;
        while written < req_bytes.len() {
            stream.writable().await.ok()?;
            match stream.try_write(&req_bytes[written..]) {
                Ok(0) => return None,
                Ok(n) => written += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return None,
            }
        }

        let mut buf = [0u8; HEALTHCHECK_MAX_RESPONSE_BYTES];
        let mut total = 0usize;
        while total < buf.len() {
            stream.readable().await.ok()?;
            match stream.try_read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if buf[..total].contains(&b'\n') {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return None,
            }
        }

        Some(is_http_200_status_line(&buf[..total]))
    };

    matches!(
        tokio::time::timeout(HEALTHCHECK_TIMEOUT, probe_fut).await,
        Ok(Some(true))
    )
}

/// Selects the boot [`TileUpstreamPort`] (`ADR-0007` §4.2, §9.2):
/// - `tile_proxy_enabled == true` OR `admin_api_writes_enabled == true`: constructs live SSRF-pinned
///   [`PinnedHttpsTileUpstream`] so enabling map tiles later via `/admin/` works immediately without restart.
/// - Both `false`: keeps fail-closed [`UnavailableTileUpstream`].
fn build_boot_tile_upstream(
    map_config: &RelayMapConfig,
    admin_api_writes_enabled: bool,
    trace_id: &str,
) -> Result<Arc<dyn TileUpstreamPort>, DomainError> {
    if map_config.tile_proxy_enabled || admin_api_writes_enabled {
        let upstream = PinnedHttpsTileUpstream::new(&map_config.tile_upstream_base_url, trace_id)?;
        Ok(Arc::new(upstream))
    } else {
        Ok(Arc::new(UnavailableTileUpstream))
    }
}

/// Rejects `--issue-invite` CLI invocations unconditionally when `PCA_SERVER_MODE=platform_nip05`
/// (`ADR-0006` §18.4, `SEC-FC-11`).
fn reject_issue_invite_in_platform_mode(
    mode: ServerMode,
    cli_args: &[String],
    trace_id: &str,
) -> Result<(), DomainError> {
    if mode == ServerMode::PlatformNip05 && cli_args.iter().any(|a| a == "--issue-invite") {
        return Err(DomainError::new(
            ErrorCode::RelayFailClosedMisconfigured,
            "relay-server::main",
            trace_id,
        )
        .with_detail("--issue-invite CLI is forbidden when PCA_SERVER_MODE=platform_nip05"));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli_args: Vec<String> = env::args().skip(1).collect();

    // ADR-0006 §18.4 / SEC-FC-11: Parse PCA_SERVER_MODE (default "relay") fail-closed with zero raw echo!
    let server_mode = match parse_server_mode(get_env_fail_closed, "boot") {
        Ok(mode) => mode,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_SERVER_MODE configuration (expected 'relay' or 'platform_nip05')",
            );
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = reject_issue_invite_in_platform_mode(server_mode, &cli_args, "boot") {
        emit_boot_error(
            e.code,
            "--issue-invite CLI is forbidden when PCA_SERVER_MODE=platform_nip05",
        );
        return ExitCode::FAILURE;
    }

    // Slice M2.2b (`ARCH-M2S2B-001` §2.4): `--issue-invite` CLI subcommand (also rejects `--healthcheck` + `--issue-invite`!)
    match parse_issue_invite_cli(&cli_args, get_env_fail_closed) {
        Ok(Some(cli_cfg)) => {
            let pool = match init_relay_db_pool(cli_cfg.database_url(), "cli-issue-invite").await {
                Ok(p) => p,
                Err(e) => {
                    emit_boot_error(e.code, "failed initializing relay database pool for --issue-invite");
                    return ExitCode::FAILURE;
                }
            };
            let issued = match run_issue_invite(
                &pool,
                &cli_cfg,
                &SystemClock,
                &OsCsprngEntropy,
                "cli-issue-invite",
            )
            .await
            {
                Ok(out) => out,
                Err(e) => {
                    pool.close().await;
                    emit_boot_error(e.code, "failed issuing admission invite via --issue-invite");
                    return ExitCode::FAILURE;
                }
            };
            let serialized = match serde_json::to_string(&issued) {
                Ok(s) => Zeroizing::new(s),
                Err(_) => {
                    drop(issued);
                    drop(cli_cfg);
                    pool.close().await;
                    emit_boot_error(
                        ErrorCode::RelayUnreachable,
                        "failed serializing --issue-invite output JSON",
                    );
                    return ExitCode::FAILURE;
                }
            };
            let write_ok = writeln!(std::io::stdout(), "{}", serialized.as_str()).is_ok();
            drop(serialized);
            drop(issued);
            drop(cli_cfg);
            pool.close().await;
            return if write_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Ok(None) => {}
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid --issue-invite CLI flags or environment configuration",
            );
            return ExitCode::FAILURE;
        }
    }

    if cli_args.iter().any(|a| a == "--healthcheck") {
        let raw_bind = get_env_fail_closed("PCA_BIND_ADDR");
        let Some(target) = resolve_healthcheck_target(raw_bind.as_deref()) else {
            return ExitCode::FAILURE;
        };
        return if probe_local_readyz(target).await {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    // ADR-0006 §18.4 / SEC-FC-11: Dedicated neutral `platform_nip05` mode (`0` WS relay, `0` Blossom, `0` Admin API)
    if server_mode == ServerMode::PlatformNip05 {
        let platform_cfg = match parse_platform_nip05_boot_config(get_env_fail_closed, "boot") {
            Ok(cfg) => cfg,
            Err(e) => {
                emit_boot_error(
                    e.code,
                    "invalid platform_nip05 boot configuration (fail-closed pre-DB/pre-bind exit)",
                );
                return ExitCode::FAILURE;
            }
        };
        let Some(db_url) = get_env_fail_closed("PCA_DATABASE_URL") else {
            emit_boot_error(
                ErrorCode::RelayFailClosedMisconfigured,
                "PCA_DATABASE_URL is required in platform_nip05 mode",
            );
            return ExitCode::FAILURE;
        };
        let pool = match init_relay_db_pool(&db_url, "boot").await {
            Ok(p) => p,
            Err(e) => {
                emit_boot_error(e.code, "failed initializing platform_nip05 database pool");
                return ExitCode::FAILURE;
            }
        };
        let bind_addr = platform_cfg.bind_addr;
        let state = PlatformNip05State::new(
            pool.clone(),
            platform_cfg,
            Arc::new(RedactionGate::new()),
            Arc::new(SystemClock),
        );
        let Ok(listener) = tokio::net::TcpListener::bind(bind_addr).await else {
            pool.close().await;
            emit_boot_error(
                ErrorCode::RelayUnreachable,
                "failed binding platform_nip05 TCP listener",
            );
            return ExitCode::FAILURE;
        };
        let (_shutdown_tx, shutdown_rx) = spawn_shutdown_signal();
        let app = build_platform_nip05_router(state);
        let serve_result = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_shutdown(shutdown_rx))
        .await;
        pool.close().await;
        if serve_result.is_err() {
            emit_boot_error(
                ErrorCode::RelayUnreachable,
                "platform_nip05 Axum server exited with error",
            );
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let bind_addr = match get_env_fail_closed("PCA_BIND_ADDR") {
        None => SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_BIND_PORT)),
        Some(raw) => match raw.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => {
                emit_boot_error(
                    ErrorCode::RelayFailClosedMisconfigured,
                    "invalid PCA_BIND_ADDR socket address",
                );
                return ExitCode::FAILURE;
            }
        },
    };

    // SEC-P4S1-12, CR-P4S1-09 & SEC-P5S2-SPEC-01: Refuse to boot pre-DB/pre-bind on missing,
    // non-UTF-8, ephemeral SQLite :memory:, or non-loopback PostgreSQL without strict TLS (zero raw echo!)
    let Some(db_url) = get_env_fail_closed("PCA_DATABASE_URL") else {
        emit_boot_error(
            ErrorCode::RelayFailClosedMisconfigured,
            "PCA_DATABASE_URL is required (ephemeral in-memory DB forbidden in production)",
        );
        return ExitCode::FAILURE;
    };
    if let Err(e) = validate_database_url_policy(&db_url, "boot") {
        emit_boot_error(
            e.code,
            "invalid PCA_DATABASE_URL policy (ephemeral SQLite :memory: or insecure non-loopback PostgreSQL rejected)",
        );
        return ExitCode::FAILURE;
    }

    // SEC-P4S5-CODE-06 (d) & SEC-P4S6-SPEC-06: Fail closed on any partial/malformed PCA_LNURL_*
    // BEFORE DB init or TcpListener::bind; NEVER echo raw environment values to stderr!
    let parsed_lnurl = match parse_lnurl_env_config(get_env_fail_closed, "boot") {
        Ok(parsed) => parsed,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_LNURL_* environment configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };

    // Phase 5 Slice 5.1: Fail closed pre-DB & pre-bind on invalid FF_* kill-switch flags (zero raw echo!)
    let feature_flags = match parse_feature_flags_env_config(get_env_fail_closed, "boot") {
        Ok(flags) => flags,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid FF_* feature flag environment configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };

    // Phase 5 Slice 5.1: Fail closed pre-DB & pre-bind on invalid/non-loopback PCA_METRICS_BIND_ADDR (zero raw echo!)
    let metrics_bind_addr = match parse_metrics_bind_addr(get_env_fail_closed, "boot") {
        Ok(addr) => addr,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_METRICS_BIND_ADDR configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };
    if metrics_bind_addr.is_some_and(|m_addr| bind_addrs_overlap(bind_addr, m_addr)) {
        emit_boot_error(
            ErrorCode::RelayFailClosedMisconfigured,
            "PCA_METRICS_BIND_ADDR must not overlap with PCA_BIND_ADDR",
        );
        return ExitCode::FAILURE;
    }

    // Phase 5 Slice 5.1 (`SEC-P5S1-02`, `OPS-P5S1-04`): Fail closed pre-DB & pre-bind on invalid PCA_TRUSTED_PROXY_IP (zero raw echo!)
    let trusted_proxy_ip = match parse_trusted_proxy_ip(get_env_fail_closed, "boot") {
        Ok(ip) => ip,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_TRUSTED_PROXY_IP configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };

    // ADR-0006 §4.3 & §12: Fail closed pre-DB & pre-bind on invalid FF_ADMIN_API_WRITES_ENABLED / PCA_ADMIN_EXTRA_ORIGINS
    let admin_api_writes_enabled = match parse_admin_api_writes_enabled_env(get_env_fail_closed, "boot") {
        Ok(enabled) => enabled,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid FF_ADMIN_API_WRITES_ENABLED configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };
    let admin_extra_origins = match parse_admin_extra_origins_env(get_env_fail_closed, "boot") {
        Ok(origins) => origins,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid PCA_ADMIN_EXTRA_ORIGINS configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };

    // FA1: Fail closed pre-DB & pre-bind on invalid PCA_BLOSSOM_* storage circuit-breaker env vars
    let blossom_storage_cfg =
        match parse_blossom_storage_env_config(get_env_fail_closed, Some(&db_url), "boot") {
            Ok(cfg) => cfg,
            Err(e) => {
                emit_boot_error(
                    e.code,
                    "invalid PCA_BLOSSOM_* storage circuit-breaker configuration (fail-closed pre-bind exit)",
                );
                return ExitCode::FAILURE;
            }
        };

    // ADR-0007 Slice 1 + §9 Amendment 1: Fail closed pre-DB & pre-bind on invalid FF_MAP_* / PCA_MAP_BBOX / PCA_TILE_*
    let map_config = match RelayMapConfig::from_env_lookup(get_env_fail_closed, "boot") {
        Ok(cfg) => cfg,
        Err(e) => {
            emit_boot_error(
                e.code,
                "invalid ADR-0007 map tile proxy / PCA_MAP_BBOX configuration (fail-closed pre-bind exit)",
            );
            return ExitCode::FAILURE;
        }
    };
    let tile_upstream =
        match build_boot_tile_upstream(&map_config, admin_api_writes_enabled, "boot") {
            Ok(u) => u,
            Err(e) => {
                emit_boot_error(
                    e.code,
                    "failed initializing ADR-0007 pinned HTTPS tile upstream (fail-closed pre-bind exit)",
                );
                return ExitCode::FAILURE;
            }
        };
    let osm_overpass_sync: Arc<dyn OsmOverpassSyncPort> =
        match PinnedHttpsOsmOverpassSync::new(&map_config.osm_overpass_url, "boot") {
            Ok(client) => Arc::new(client),
            Err(e) => {
                emit_boot_error(
                    e.code,
                    "failed initializing ADR-0007 pinned HTTPS OSM Overpass upstream (fail-closed pre-bind exit)",
                );
                return ExitCode::FAILURE;
            }
        };

    let cfg = RelayServerConfig {
        community_slug: env::var("PCA_COMMUNITY_SLUG").unwrap_or_default(),
        boot: RelayBootConfig {
            require_relay_membership: env::var("REQUIRE_RELAY_MEMBERSHIP").as_deref() == Ok("true"),
            nip42_enforce_read: env::var("NIP42_ENFORCE_READ").as_deref() == Ok("true"),
            nip42_enforce_write: env::var("NIP42_ENFORCE_WRITE").as_deref() == Ok("true"),
            reject_legacy_nip04: env::var("REJECT_LEGACY_NIP04").as_deref() == Ok("true"),
            canonical_wss_url: env::var("PCA_CANONICAL_WSS_URL").unwrap_or_default(),
            rate_limiter_enabled: env::var("PCA_RATE_LIMITER_ENABLED").as_deref() == Ok("true"),
            owner_pubkey_hex64: env::var("OWNER_PUBKEY").unwrap_or_default(),
        },
        blossom_url: env::var("PCA_BLOSSOM_URL").unwrap_or_default(),
        max_connections_per_pubkey: 5,
        events_per_minute_per_pubkey: 60,
        pre_auth_timeout_secs: 15,
        enforce_blossom_host_header: true,
        allow_shop_manager_in_merchants: true,
        directory_card: DirectoryCard7Fields {
            name: env::var("PCA_COMMUNITY_NAME").unwrap_or_else(|_| "Community".to_string()),
            welcome_summary: env::var("PCA_WELCOME_SUMMARY")
                .unwrap_or_else(|_| "Closed Bitcoin circular economy community.".to_string()),
            approx_member_count: 1,
            verified_merchant_count: 0,
            supported_languages: vec!["en".to_string()],
            local_currency: env::var("PCA_LOCAL_CURRENCY").unwrap_or_else(|_| "KES".to_string()),
            public_classroom_preview_refs: vec![],
        },
        lnurl_profile: parsed_lnurl.profile,
        lnurl_min_sendable_msats: parsed_lnurl.min_sendable_msats,
        lnurl_max_sendable_msats: parsed_lnurl.max_sendable_msats,
        platform_lnurl_nostr_pubkey: parsed_lnurl.platform_lnurl_nostr_pubkey,
    };

    let pool = match init_relay_db_pool(&db_url, "boot").await {
        Ok(p) => p,
        Err(e) => {
            emit_boot_error(e.code, "failed initializing relay database pool");
            return ExitCode::FAILURE;
        }
    };
    let state = match RelayAppState::try_new_with_ops_map_and_admin(
        pool.clone(),
        cfg,
        feature_flags,
        trusted_proxy_ip,
        Arc::new(RedactionGate::new()),
        Arc::new(SystemClock),
        Arc::new(OsCsprngEntropy),
        map_config,
        tile_upstream,
        osm_overpass_sync,
        admin_api_writes_enabled,
        admin_extra_origins,
        "boot",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            pool.close().await;
            emit_boot_error(e.code, "startup preflight failed closed");
            return ExitCode::FAILURE;
        }
    };
    state.set_blossom_storage_circuit_breaker(blossom_storage_cfg);

    let Ok(listener) = tokio::net::TcpListener::bind(bind_addr).await else {
        pool.close().await;
        emit_boot_error(ErrorCode::RelayUnreachable, "failed binding TCP listener");
        return ExitCode::FAILURE;
    };

    let (shutdown_tx, shutdown_rx) = spawn_shutdown_signal();
    let mut gc_task = spawn_blossom_gc_task(state.clone(), shutdown_rx.clone());
    let serve_result = if let Some(m_addr) = metrics_bind_addr {
        let Ok(metrics_listener) = tokio::net::TcpListener::bind(m_addr).await else {
            let _ = shutdown_tx.send(true);
            gc_task.abort();
            pool.close().await;
            emit_boot_error(
                ErrorCode::RelayUnreachable,
                "failed binding loopback/private metrics TCP listener",
            );
            return ExitCode::FAILURE;
        };
        let app = build_router(state.clone());
        let metrics_app = build_metrics_router(state);
        let primary_fut = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_shutdown(shutdown_rx.clone()));
        let metrics_fut = axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(wait_for_shutdown(shutdown_rx));
        tokio::try_join!(primary_fut, metrics_fut).map(|((), ())| ())
    } else {
        let app = build_router(state);
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_shutdown(shutdown_rx))
        .await
    };

    // Signal background tasks immediately even if `axum::serve` exited early with an error (`CR-FA-10`).
    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(2), &mut gc_task)
        .await
        .is_err()
    {
        gc_task.abort();
        emit_boot_error(
            ErrorCode::RelayUnreachable,
            "background Blossom GC task timed out during shutdown",
        );
    }
    pool.close().await;
    if serve_result.is_err() {
        emit_boot_error(ErrorCode::RelayUnreachable, "Axum server exited with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    async fn serve_single_raw_response_on(
        bind_addr: &str,
        raw_response: &'static [u8],
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_tx, req_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = stream.readable().await;
                let n = stream.try_read(&mut req_buf).unwrap_or(0);
                let _ = req_tx.send(String::from_utf8_lossy(&req_buf[..n]).into_owned());
                let mut written = 0usize;
                while written < raw_response.len() {
                    if stream.writable().await.is_err() {
                        break;
                    }
                    match stream.try_write(&raw_response[written..]) {
                        Ok(0) => break,
                        Ok(n) => written += n,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
            }
        });
        (addr, req_rx)
    }

    async fn serve_single_raw_response(raw_response: &'static [u8]) -> SocketAddr {
        serve_single_raw_response_on("127.0.0.1:0", raw_response)
            .await
            .0
    }

    #[test]
    fn healthcheck_target_resolution_maps_wildcards_preserves_concrete_and_rejects_port_zero() {
        assert_eq!(
            resolve_healthcheck_target(None),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
        );
        assert_eq!(
            resolve_healthcheck_target(Some("0.0.0.0:9000")),
            Some("127.0.0.1:9000".parse().unwrap())
        );
        assert_eq!(
            resolve_healthcheck_target(Some("[::]:9000")),
            Some("[::1]:9000".parse().unwrap())
        );
        assert_eq!(
            resolve_healthcheck_target(Some("127.0.0.1:8081")),
            Some("127.0.0.1:8081".parse().unwrap())
        );
        assert_eq!(
            resolve_healthcheck_target(Some("[::1]:8443")),
            Some("[::1]:8443".parse().unwrap())
        );
        assert_eq!(
            resolve_healthcheck_target(Some("172.28.0.10:8080")),
            Some("172.28.0.10:8080".parse().unwrap())
        );
        // Ephemeral port 0 & malformed / non-UTF-8 inputs MUST fail closed
        for rejected in [
            "0.0.0.0:0",
            "127.0.0.1:0",
            "[::]:0",
            "[::1]:0",
            "172.28.0.10:0",
            "not-a-socket",
            "",
            "\u{FFFD}",
        ] {
            assert_eq!(
                resolve_healthcheck_target(Some(rejected)),
                None,
                "expected {rejected:?} to fail closed"
            );
        }
    }

    #[test]
    fn bind_overlap_check_blocks_wildcard_and_identical_same_port_collisions() {
        assert!(bind_addrs_overlap(
            "0.0.0.0:8080".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        ));
        assert!(bind_addrs_overlap(
            "[::]:8080".parse().unwrap(),
            "[::1]:8080".parse().unwrap()
        ));
        assert!(bind_addrs_overlap(
            "[::]:8080".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        ));
        assert!(bind_addrs_overlap(
            "127.0.0.1:8080".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        ));
        assert!(!bind_addrs_overlap(
            "0.0.0.0:8080".parse().unwrap(),
            "127.0.0.1:9090".parse().unwrap()
        ));
        assert!(!bind_addrs_overlap(
            "172.29.0.10:8080".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn native_healthcheck_probe_supports_ipv4_ipv6_rfc9112_empty_reason_and_rejects_bad() {
        let addr_200 = serve_single_raw_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\"}",
        )
        .await;
        assert!(probe_local_readyz(addr_200).await);

        let addr_10_200 = serve_single_raw_response(b"HTTP/1.0 200 OK\r\n\r\n").await;
        assert!(probe_local_readyz(addr_10_200).await);

        // RFC 9112 allows an empty reason-phrase (`HTTP/1.1 200\r\n`)
        let addr_empty_reason = serve_single_raw_response(b"HTTP/1.1 200\r\n\r\n").await;
        assert!(probe_local_readyz(addr_empty_reason).await);

        let addr_10_empty_reason = serve_single_raw_response(b"HTTP/1.0 200\r\n\r\n").await;
        assert!(probe_local_readyz(addr_10_empty_reason).await);

        let addr_503 = serve_single_raw_response(
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n{\"status\":\"not_ready\"}",
        )
        .await;
        assert!(!probe_local_readyz(addr_503).await);

        let addr_bad = serve_single_raw_response(b"HTTP/1.1 2000 Weird\r\n\r\n").await;
        assert!(!probe_local_readyz(addr_bad).await);

        let addr_truncated = serve_single_raw_response(b"HTTP/1.1 200").await;
        assert!(!probe_local_readyz(addr_truncated).await);

        // IPv6 `[::1]` loopback healthcheck verifies RFC 9110 bracketed `Host: [::1]:<port>`
        let (addr_v6, req_rx) =
            serve_single_raw_response_on("[::1]:0", b"HTTP/1.1 200\r\n\r\n").await;
        assert!(probe_local_readyz(addr_v6).await);
        let captured_req = req_rx.await.unwrap();
        let expected_host_hdr = format!("Host: [::1]:{}\r\n", addr_v6.port());
        assert!(
            captured_req.contains(&expected_host_hdr),
            "expected RFC 9110 bracketed Host header {expected_host_hdr:?}, got {captured_req:?}"
        );

        // Closed/unreachable port fails closed
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        assert!(!probe_local_readyz(closed_addr).await);
    }

    #[tokio::test]
    async fn shared_watch_graceful_shutdown_wakes_primary_and_metrics_listeners() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let primary = tokio::spawn(wait_for_shutdown(rx.clone()));
        let metrics = tokio::spawn(wait_for_shutdown(rx));
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            primary.await.unwrap();
            metrics.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn boot_tile_upstream_switches_cleanly_between_disabled_and_enabled_map_configs() {
        // 1. Default disabled config with unset PCA_MAP_BBOX boots fail-closed with UnavailableTileUpstream
        let disabled_cfg = RelayMapConfig::from_env_lookup(
            |k| match k {
                "FF_MAP_TILE_PROXY_ENABLED" => Some("false".to_string()),
                "FF_MAP_BTCMAP_SYNC_ENABLED" => Some("false".to_string()),
                "PCA_TILE_CACHE_DIR" => Some("/var/lib/pca/tile-cache".to_string()),
                "PCA_TILE_CACHE_MAX_BYTES" => Some("52428800".to_string()),
                "PCA_TILE_CACHE_TTL_SECONDS" => Some("1209600".to_string()),
                _ => None,
            },
            "t-boot-off",
        )
        .unwrap();
        assert!(!disabled_cfg.tile_proxy_enabled);
        assert!(disabled_cfg.bbox.is_none());
        let disabled_upstream =
            build_boot_tile_upstream(&disabled_cfg, false, "t-boot-off").unwrap();
        let disabled_err = disabled_upstream
            .fetch_tile_png(15, 19736, 16502, "t-off-call")
            .unwrap_err();
        assert_eq!(disabled_err.code, ErrorCode::RelayUnreachable);
        assert_eq!(
            disabled_err.safe_detail.as_deref(),
            Some("tile upstream transport not configured")
        );

        // 1b. When admin_api_writes_enabled == true, boot constructs live PinnedHttpsTileUpstream
        //     even when env tile_proxy_enabled == false so enabling tiles via /admin/ works without restart!
        assert!(build_boot_tile_upstream(&disabled_cfg, true, "t-boot-admin-on").is_ok());

        // 2. Empty PCA_MAP_BBOX="" MUST still fail closed!
        assert_eq!(
            RelayMapConfig::from_env_lookup(
                |k| match k {
                    "PCA_MAP_BBOX" => Some(String::new()),
                    _ => None,
                },
                "t-empty-bbox"
            )
            .unwrap_err()
            .code,
            ErrorCode::RelayFailClosedMisconfigured
        );

        // 3. Enabled tile proxy with valid PCA_MAP_BBOX constructs live PinnedHttpsTileUpstream
        let enabled_cfg = RelayMapConfig::from_env_lookup(
            |k| match k {
                "FF_MAP_TILE_PROXY_ENABLED" => Some("true".to_string()),
                "PCA_MAP_BBOX" => Some("-1.35,36.75,-1.25,36.85".to_string()),
                "PCA_TILE_CACHE_DIR" => Some("/var/lib/pca/tile-cache".to_string()),
                "PCA_TILE_CACHE_MAX_BYTES" => Some("52428800".to_string()),
                "PCA_TILE_CACHE_TTL_SECONDS" => Some("1209600".to_string()),
                _ => None,
            },
            "t-boot-on",
        )
        .unwrap();
        assert!(enabled_cfg.tile_proxy_enabled);
        assert!(enabled_cfg.bbox.is_some());
        assert!(build_boot_tile_upstream(&enabled_cfg, false, "t-boot-on").is_ok());
    }

    #[test]
    fn fa1_blossom_storage_env_parser_defaults_and_fails_closed() {
        let defaults = parse_blossom_storage_env_config(|_| None, None, "t-def").unwrap();
        assert_eq!(defaults.circuit_breaker_pct, 95);
        assert_eq!(defaults.max_blossom_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(defaults.data_dir_max_bytes, None);

        let custom = parse_blossom_storage_env_config(
            |k| match k {
                "PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT" => Some("80".to_string()),
                "PCA_BLOSSOM_MAX_BYTES" => Some("1048576".to_string()),
                "PCA_DATA_DIR_MAX_BYTES" => Some("2097152".to_string()),
                _ => None,
            },
            Some("sqlite:///var/lib/pca/relay.db?mode=rwc"),
            "t-custom",
        )
        .unwrap();
        assert_eq!(custom.circuit_breaker_pct, 80);
        assert_eq!(custom.max_blossom_bytes, 1_048_576);
        assert_eq!(custom.data_dir_max_bytes, Some(2_097_152));
        assert!(custom.sqlite_file_path.is_some());

        for bad_pct in ["49", "100", "0", "abc", "", "\u{FFFD}"] {
            assert_eq!(
                parse_blossom_storage_env_config(
                    |k| (k == "PCA_BLOSSOM_DISK_CIRCUIT_BREAKER_PCT").then(|| bad_pct.to_string()),
                    None,
                    "t-bad-pct"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured
            );
        }
        for bad_bytes in ["0", "512", "nope", "", "\u{FFFD}"] {
            assert_eq!(
                parse_blossom_storage_env_config(
                    |k| (k == "PCA_BLOSSOM_MAX_BYTES").then(|| bad_bytes.to_string()),
                    None,
                    "t-bad-max"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured
            );
            assert_eq!(
                parse_blossom_storage_env_config(
                    |k| (k == "PCA_DATA_DIR_MAX_BYTES").then(|| bad_bytes.to_string()),
                    None,
                    "t-bad-dir"
                )
                .unwrap_err()
                .code,
                ErrorCode::RelayFailClosedMisconfigured
            );
        }
    }

    #[test]
    fn issue_invite_cli_is_rejected_in_platform_nip05_mode_and_permitted_in_relay_mode() {
        let invite_args = vec![
            "--issue-invite".to_string(),
            "--role".to_string(),
            "neighbor".to_string(),
        ];
        assert!(reject_issue_invite_in_platform_mode(ServerMode::Relay, &invite_args, "t-1").is_ok());
        assert_eq!(
            reject_issue_invite_in_platform_mode(ServerMode::PlatformNip05, &invite_args, "t-2")
                .unwrap_err()
                .code,
            ErrorCode::RelayFailClosedMisconfigured
        );
        let health_args = vec!["--healthcheck".to_string()];
        assert!(
            reject_issue_invite_in_platform_mode(ServerMode::PlatformNip05, &health_args, "t-3")
                .is_ok()
        );
    }
}
