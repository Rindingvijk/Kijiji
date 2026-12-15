#!/usr/bin/env node
/**
 * Project_Communty_App — Stage 6 Dual-Storage Parity & Reversible Rollback Orchestrator
 * Enforces ARCH-P5S2-001 §5.2 & SEC-P5S2-SPEC-05:
 *   - Portable across Windows, macOS, and Linux (zero bash-only assumptions).
 *   - Uses pre-provisioned `PCA_TEST_POSTGRES_URL` when already set in env (CI service mode),
 *     or launches an ephemeral loopback-only (`127.0.0.1:<port>:5432`) PostgreSQL 16 container.
 *   - Passes `-e POSTGRES_PASSWORD` strictly via child-process `env` (NEVER in CLI `argv`).
 *   - Scrubs any DSN, `PCA_TEST_POSTGRES_URL`, `POSTGRES_PASSWORD`, or ephemeral password
 *     from all emitted stdout/stderr output.
 *   - Always enforces `PCA_REQUIRE_LIVE_POSTGRES=1` so Stage 6 NEVER silently skips Postgres.
 *   - Always cleans up spawned ephemeral containers in `finally` (and on SIGINT/SIGTERM).
 *
 * Usage:
 *   node scripts/test_storage_parity.mjs [--image <img@sha256:...>] [--timeout <sec>] [--filter <name>] [--online]
 */

import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_POSTGRES_IMAGE = "postgres:16.8-alpine";
export const DEFAULT_PG_USER = "pca_test";
export const DEFAULT_PG_DB = "pca_parity_test";
export const DEFAULT_READY_TIMEOUT_SEC = 30;
export const SCHEMA_NAME_RE = /^test_[a-z0-9_]{1,48}$/;

const CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$/;
const PG_IDENT_RE = /^[a-z][a-z0-9_]{0,47}$/;
const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/;
const POSTGRES_URI_RE = /\bpostgres(?:ql)?:\/\/[^\s"'`<>)}\]]+/gi;
const SENSITIVE_ENV_ASSIGN_RE =
  /\b(PCA_TEST_POSTGRES_URL|POSTGRES_PASSWORD)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s;,)}\]]+)/gi;

/**
 * Strictly validates an ephemeral PostgreSQL test schema identifier (`SEC-P5S2-SPEC-05`).
 * Enforces `/^test_[a-z0-9_]{1,48}$/` (max 53 chars, strictly below PostgreSQL 63-byte NAMEDATALEN).
 * Fail-closed: throws Error on invalid input; returns the validated schema name on success.
 */
export function validateSchemaName(name) {
  if (typeof name !== "string" || !SCHEMA_NAME_RE.test(name)) {
    throw new Error(
      "Invalid PostgreSQL test schema name: must strictly match /^test_[a-z0-9_]{1,48}$/",
    );
  }
  return name;
}

/**
 * Builds a hardened, deterministic `docker run` invocation spec for an ephemeral
 * loopback-only PostgreSQL 16 parity container (`ARCH-P5S2-001` §5.2, `SEC-P5S2-SPEC-05`).
 *
 * Security invariants enforced fail-closed:
 *   1. Publishes strictly to `127.0.0.1:<port>:5432` (never `0.0.0.0` or wildcard).
 *   2. Passes `-e POSTGRES_PASSWORD` as a bare env-key name in `args` and supplies the
 *      secret value strictly in `env.POSTGRES_PASSWORD` (ZERO argv password exposure).
 */
export function buildDockerRunSpec({
  containerName,
  port,
  password,
  image = DEFAULT_POSTGRES_IMAGE,
  user = DEFAULT_PG_USER,
  db = DEFAULT_PG_DB,
} = {}) {
  if (typeof containerName !== "string" || !CONTAINER_NAME_RE.test(containerName)) {
    throw new Error(
      "Invalid Docker containerName: must match /^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$/",
    );
  }
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid loopback TCP port: must be an integer in 1..=65535");
  }
  if (typeof password !== "string" || password.length < 16 || CONTROL_OR_SPACE_RE.test(password)) {
    throw new Error(
      "Invalid ephemeral PostgreSQL password: must be >= 16 non-whitespace printable chars",
    );
  }
  const resolvedImage = typeof image === "string" && image.trim() !== "" ? image.trim() : DEFAULT_POSTGRES_IMAGE;
  if (CONTROL_OR_SPACE_RE.test(resolvedImage)) {
    throw new Error("Invalid PostgreSQL Docker image reference: whitespace/control chars forbidden");
  }
  if (typeof user !== "string" || !PG_IDENT_RE.test(user)) {
    throw new Error("Invalid PostgreSQL user identifier");
  }
  if (typeof db !== "string" || !PG_IDENT_RE.test(db)) {
    throw new Error("Invalid PostgreSQL database identifier");
  }

  const portBinding = `127.0.0.1:${port}:5432`;
  const args = [
    "run",
    "-d",
    "--rm",
    "--name",
    containerName,
    "-p",
    portBinding,
    "-e",
    `POSTGRES_USER=${user}`,
    "-e",
    `POSTGRES_DB=${db}`,
    "-e",
    "POSTGRES_PASSWORD",
    resolvedImage,
  ];

  // Defense-in-depth invariant check: password MUST NEVER appear in CLI argv
  if (args.some((tok) => tok.includes(password))) {
    throw new Error("FATAL invariant breach: ephemeral password appeared in Docker CLI argv");
  }

  return {
    command: "docker",
    args,
    env: {
      POSTGRES_PASSWORD: password,
    },
  };
}

/**
 * Scrubs any `PCA_TEST_POSTGRES_URL`, `POSTGRES_PASSWORD`, `postgres://...`,
 * `postgresql://...`, or explicit ephemeral secrets (raw or percent-encoded)
 * from parity runner output (`SEC-P5S2-SPEC-05`).
 */
export function sanitizeParityOutput(text, secrets = []) {
  if (text == null) return "";
  let out = String(text);
  if (out === "") return "";

  const secretSet = new Set();
  const addSecret = (val) => {
    if (typeof val !== "string" || val.length === 0) return;
    secretSet.add(val);
    try {
      const encoded = encodeURIComponent(val);
      if (encoded && encoded !== val) {
        secretSet.add(encoded);
      }
    } catch {
      // Ignore malformed lone surrogates cleanly
    }
  };

  if (typeof secrets === "string") {
    addSecret(secrets);
  } else if (secrets && typeof secrets[Symbol.iterator] === "function") {
    for (const s of secrets) {
      addSecret(s);
    }
  }

  // Replace longest secrets first so full DSNs are scrubbed before shorter embedded passwords
  const orderedSecrets = [...secretSet].sort((a, b) => b.length - a.length);
  for (const secret of orderedSecrets) {
    if (out.includes(secret)) {
      out = out.split(secret).join("<REDACTED_SECRET>");
    }
  }

  out = out.replace(SENSITIVE_ENV_ASSIGN_RE, "$1=<REDACTED_SECRET>");
  out = out.replace(POSTGRES_URI_RE, "<REDACTED_POSTGRES_URL>");
  return out;
}

/**
 * Parses CLI flags and optional image env overrides fail-closed.
 */
export function parseArgs(argv = [], env = {}) {
  const envImage =
    (typeof env.PCA_TEST_POSTGRES_IMAGE === "string" && env.PCA_TEST_POSTGRES_IMAGE.trim()) ||
    (typeof env.PCA_POSTGRES_IMAGE === "string" && env.PCA_POSTGRES_IMAGE.trim()) ||
    DEFAULT_POSTGRES_IMAGE;

  let image = envImage;
  let timeoutSec = DEFAULT_READY_TIMEOUT_SEC;
  let filter = null;
  let offline = true;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--image") {
      if (i + 1 >= argv.length) {
        throw new Error("--image requires a PostgreSQL image reference");
      }
      const next = argv[++i].trim();
      if (!next || CONTROL_OR_SPACE_RE.test(next)) {
        throw new Error("--image value must be a non-empty image reference without whitespace");
      }
      image = next;
    } else if (arg === "--timeout" || arg === "--timeout-sec") {
      if (i + 1 >= argv.length) {
        throw new Error(`${arg} requires an integer timeout in seconds (1..=300)`);
      }
      const raw = argv[++i].trim();
      if (!/^\d+$/.test(raw)) {
        throw new Error(`${arg} must be a positive integer in seconds (1..=300)`);
      }
      const parsed = Number.parseInt(raw, 10);
      if (parsed < 1 || parsed > 300) {
        throw new Error(`${arg} must be between 1 and 300 seconds`);
      }
      timeoutSec = parsed;
    } else if (arg === "--filter") {
      if (i + 1 >= argv.length) {
        throw new Error("--filter requires a test name filter argument");
      }
      const next = argv[++i].trim();
      if (!next || CONTROL_OR_SPACE_RE.test(next)) {
        throw new Error("--filter value must be non-empty without whitespace or control chars");
      }
      filter = next;
    } else if (arg === "--online") {
      offline = false;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  if (CONTROL_OR_SPACE_RE.test(image)) {
    throw new Error("Resolved PostgreSQL Docker image contains forbidden whitespace/control chars");
  }

  return { image, timeoutSec, filter, offline, help };
}

function extractSecretsFromDsn(dsn) {
  const found = [];
  if (typeof dsn !== "string" || dsn.length === 0) return found;
  found.push(dsn);
  try {
    const parsed = new URL(dsn);
    if (parsed.password) {
      found.push(parsed.password);
      try {
        const decoded = decodeURIComponent(parsed.password);
        if (decoded && decoded !== parsed.password) {
          found.push(decoded);
        }
      } catch {
        // Keep raw password even if percent-decoding fails
      }
    }
  } catch {
    // Fallback regex sanitization still covers unparseable URIs
  }
  return found;
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      server.close((closeErr) => {
        if (closeErr) return reject(closeErr);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          return reject(new Error("Failed to allocate an ephemeral 127.0.0.1 TCP port"));
        }
        resolve(port);
      });
    });
  });
}

function createSanitizingStreamWriter(targetStream, secrets) {
  let pending = "";
  return {
    write(chunk) {
      pending += chunk.toString("utf8");
      const lastNl = pending.lastIndexOf("\n");
      if (lastNl !== -1) {
        const ready = pending.slice(0, lastNl + 1);
        pending = pending.slice(lastNl + 1);
        targetStream.write(sanitizeParityOutput(ready, secrets));
      }
    },
    flush() {
      if (pending.length > 0) {
        targetStream.write(sanitizeParityOutput(pending, secrets));
        pending = "";
      }
    },
  };
}

function runCargoParityTests({ repoRoot, postgresUrl, offline, filter, secrets }) {
  const cargoArgs = ["test", "-p", "relay-server", "--test", "storage_parity_tests"];
  if (offline) {
    cargoArgs.push("--offline");
  }
  if (filter) {
    cargoArgs.push(filter);
  }
  cargoArgs.push("--", "--nocapture");

  const cargoEnv = {
    ...process.env,
    SQLX_OFFLINE: "true",
    PCA_TEST_POSTGRES_URL: postgresUrl,
    PCA_REQUIRE_LIVE_POSTGRES: "1",
  };

  return new Promise((resolve, reject) => {
    const child = spawn("cargo", cargoArgs, {
      cwd: repoRoot,
      env: cargoEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const outWriter = createSanitizingStreamWriter(process.stdout, secrets);
    const errWriter = createSanitizingStreamWriter(process.stderr, secrets);

    child.stdout.on("data", (chunk) => outWriter.write(chunk));
    child.stderr.on("data", (chunk) => errWriter.write(chunk));

    child.on("error", (err) => {
      outWriter.flush();
      errWriter.flush();
      reject(err);
    });

    child.on("close", (code, signal) => {
      outWriter.flush();
      errWriter.flush();
      if (signal) {
        resolve(1);
      } else {
        resolve(typeof code === "number" ? code : 1);
      }
    });
  });
}

async function waitForPostgresReady({ containerName, timeoutSec }) {
  const deadline = Date.now() + timeoutSec * 1000;
  let lastError = "timed out waiting for pg_isready";

  while (Date.now() < deadline) {
    // Check both TCP listener (-h 127.0.0.1 -p 5432) and database readiness so we never
    // race against docker-entrypoint.sh's temporary Unix-socket-only initdb startup phase.
    const probe = spawnSync(
      "docker",
      [
        "exec",
        containerName,
        "pg_isready",
        "-h",
        "127.0.0.1",
        "-p",
        "5432",
        "-U",
        DEFAULT_PG_USER,
        "-d",
        DEFAULT_PG_DB,
      ],
      { encoding: "utf8", timeout: 5_000 },
    );

    if (!probe.error && probe.status === 0) {
      return;
    }
    if (probe.stderr && probe.stderr.trim()) {
      lastError = probe.stderr.trim();
    } else if (probe.stdout && probe.stdout.trim()) {
      lastError = probe.stdout.trim();
    } else if (probe.error) {
      lastError = probe.error.message;
    }
    await sleepMs(500);
  }

  throw new Error(
    `Ephemeral PostgreSQL container "${containerName}" did not become ready within ${timeoutSec}s (${lastError})`,
  );
}

function removeDockerContainer(containerName) {
  if (!containerName) return;
  try {
    spawnSync("docker", ["rm", "-f", containerName], {
      stdio: "ignore",
      timeout: 15_000,
    });
  } catch {
    // Best-effort cleanup
  }
}

async function main() {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const { image, timeoutSec, filter, offline, help } = parseArgs(process.argv.slice(2), process.env);

  if (help) {
    console.log(
      [
        "Usage: node scripts/test_storage_parity.mjs [options]",
        "",
        "Options:",
        `  --image <ref>     PostgreSQL Docker image (default: PCA_TEST_POSTGRES_IMAGE || ${DEFAULT_POSTGRES_IMAGE})`,
        `  --timeout <sec>   Readiness wait timeout in seconds, 1..=300 (default: ${DEFAULT_READY_TIMEOUT_SEC})`,
        "  --filter <name>   Optional cargo test filter for storage_parity_tests",
        "  --online          Omit --offline when invoking cargo test",
        "  -h, --help        Show this help message",
      ].join("\n"),
    );
    return 0;
  }

  const preprovisionedUrl =
    typeof process.env.PCA_TEST_POSTGRES_URL === "string"
      ? process.env.PCA_TEST_POSTGRES_URL.trim()
      : "";

  let spawnedContainerName = null;
  let cleanedUp = false;
  const secrets = [];

  const ensureCleanup = () => {
    if (spawnedContainerName && !cleanedUp) {
      cleanedUp = true;
      removeDockerContainer(spawnedContainerName);
    }
  };

  const onSignal = (sig) => {
    ensureCleanup();
    process.stderr.write(`ABORT [Stage 6 Parity]: Received ${sig}; cleaned up ephemeral container.\n`);
    process.exit(130);
  };

  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    let postgresUrl = preprovisionedUrl;

    if (postgresUrl !== "") {
      secrets.push(...extractSecretsFromDsn(postgresUrl));
      console.log(
        "INFO [Stage 6 Parity]: Using pre-provisioned PCA_TEST_POSTGRES_URL from environment (URL redacted; Docker launch skipped).",
      );
    } else {
      const dockerInfo = spawnSync("docker", ["info"], {
        encoding: "utf8",
        timeout: 15_000,
      });
      if (dockerInfo.error || dockerInfo.status !== 0) {
        const detail = dockerInfo.error
          ? dockerInfo.error.code === "ENOENT"
            ? "docker CLI not found in PATH"
            : dockerInfo.error.message
          : (dockerInfo.stderr || dockerInfo.stdout || "docker info exited non-zero").trim();
        console.error(
          `FATAL [Stage 6 Parity]: Docker daemon is unavailable (${sanitizeParityOutput(detail, secrets)}).`,
        );
        console.error(
          "ACTION: Start Docker Desktop (or the local Docker Engine) and re-run `just test-storage-parity`, or export PCA_TEST_POSTGRES_URL pointing to a reachable loopback PostgreSQL 16+ instance.",
        );
        return 1;
      }

      const ephemeralPassword = crypto.randomBytes(16).toString("hex");
      const loopbackPort = await findFreeLoopbackPort();
      const containerName = `pca-pg-parity-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;

      postgresUrl = `postgres://${DEFAULT_PG_USER}:${ephemeralPassword}@127.0.0.1:${loopbackPort}/${DEFAULT_PG_DB}?sslmode=disable`;
      secrets.push(postgresUrl, ephemeralPassword);

      const spec = buildDockerRunSpec({
        containerName,
        port: loopbackPort,
        password: ephemeralPassword,
        image,
        user: DEFAULT_PG_USER,
        db: DEFAULT_PG_DB,
      });

      console.log(
        `INFO [Stage 6 Parity]: Launching ephemeral loopback PostgreSQL (${image}) on 127.0.0.1:${loopbackPort} (container: ${containerName})...`,
      );

      spawnedContainerName = containerName;
      const runRes = spawnSync(spec.command, spec.args, {
        encoding: "utf8",
        env: { ...process.env, ...spec.env },
        timeout: 180_000,
      });
      if (runRes.error || runRes.status !== 0) {
        const detail = runRes.error
          ? runRes.error.message
          : (runRes.stderr || runRes.stdout || "docker run failed").trim();
        console.error(
          `FATAL [Stage 6 Parity]: Failed to start ephemeral PostgreSQL container: ${sanitizeParityOutput(detail, secrets)}`,
        );
        return 1;
      }

      console.log(
        `INFO [Stage 6 Parity]: Waiting up to ${timeoutSec}s for PostgreSQL readiness (pg_isready)...`,
      );
      await waitForPostgresReady({ containerName, timeoutSec });
      console.log("INFO [Stage 6 Parity]: Ephemeral PostgreSQL ready; running storage_parity_tests...");
    }

    const exitCode = await runCargoParityTests({
      repoRoot,
      postgresUrl,
      offline,
      filter,
      secrets,
    });

    if (exitCode === 0) {
      console.log(
        "PASS [Stage 6 Parity]: Dual-storage SQLite WAL + live PostgreSQL 16+ parity tests succeeded (PCA_REQUIRE_LIVE_POSTGRES=1).",
      );
    } else {
      console.error(
        `FAIL [Stage 6 Parity]: storage_parity_tests exited with status ${exitCode}.`,
      );
    }
    return exitCode;
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    console.error(`FATAL [Stage 6 Parity]: ${sanitizeParityOutput(rawMsg, secrets)}`);
    return 1;
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    ensureCleanup();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`FATAL [Stage 6 Parity]: ${sanitizeParityOutput(msg, [process.env.PCA_TEST_POSTGRES_URL || ""])}`);
      process.exit(1);
    });
}
