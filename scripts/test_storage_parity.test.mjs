import assert from "node:assert/strict";
import test from "node:test";

import {
  DEFAULT_PG_DB,
  DEFAULT_PG_USER,
  DEFAULT_POSTGRES_IMAGE,
  DEFAULT_READY_TIMEOUT_SEC,
  buildDockerRunSpec,
  parseArgs,
  sanitizeParityOutput,
  validateSchemaName,
} from "./test_storage_parity.mjs";

test("SEC-P5S2-SPEC-05: validateSchemaName accepts strictly valid test_[a-z0-9_]{1,48} names", () => {
  const maxLenValid = `test_${"a".repeat(48)}`; // 53 chars total (<= 63 PostgreSQL NAMEDATALEN)
  const validCases = [
    "test_a",
    "test_0",
    "test__",
    "test_storage_parity_01",
    "test_nip42_tombstone_roundtrip_1234567890",
    maxLenValid,
  ];

  for (const name of validCases) {
    assert.equal(validateSchemaName(name), name);
  }
});

test("SEC-P5S2-SPEC-05: validateSchemaName rejects uppercase, dashes, SQL injection, quotes, empty, and oversized names", () => {
  const overMax49 = `test_${"a".repeat(49)}`; // 54 chars (> 48 suffix limit)
  const overPg63 = `test_${"a".repeat(60)}`; // 65 chars (> 63 PostgreSQL NAMEDATALEN)

  const invalidCases = [
    "",
    "test_",
    "TEST_abc",
    "test_Abc",
    "test_UPPER",
    "test-abc",
    "test_a-b",
    "public",
    "pg_catalog",
    "other_test_a",
    "test_a; DROP TABLE nostr_events; --",
    "test_a;",
    "test_a' OR '1'='1",
    'test_a"b',
    "test_a`b",
    "test_a b",
    " test_a",
    "test_a ",
    "test_a\n",
    "test_a\0b",
    "test_a.b",
    overMax49,
    overPg63,
    null,
    undefined,
    12345,
    {},
  ];

  for (const bad of invalidCases) {
    assert.throws(
      () => validateSchemaName(bad),
      /Invalid PostgreSQL test schema name/,
      `Expected validateSchemaName(${JSON.stringify(bad)}) to reject fail-closed`,
    );
  }
});

test("ARCH-P5S2-001 §5.2 & SEC-P5S2-SPEC-05: buildDockerRunSpec binds strictly 127.0.0.1 and passes POSTGRES_PASSWORD via env ONLY", () => {
  const syntheticPw = "0123456789abcdef0123456789abcdef";
  const spec = buildDockerRunSpec({
    containerName: "pca-pg-parity-unit-01",
    port: 54321,
    password: syntheticPw,
  });

  assert.equal(spec.command, "docker");

  // Strict loopback binding ONLY (never 0.0.0.0 or bare host port)
  const pIdx = spec.args.indexOf("-p");
  assert.notEqual(pIdx, -1, "Expected -p port publish flag");
  assert.equal(spec.args[pIdx + 1], "127.0.0.1:54321:5432");
  assert.equal(spec.args.join(" ").includes("0.0.0.0"), false, "Must NEVER bind 0.0.0.0");

  // Default image is postgres:16.8-alpine
  assert.equal(spec.args[spec.args.length - 1], DEFAULT_POSTGRES_IMAGE);
  assert.equal(DEFAULT_POSTGRES_IMAGE, "postgres:16.8-alpine");

  // Ephemeral DB/user defaults
  assert.ok(spec.args.includes(`POSTGRES_USER=${DEFAULT_PG_USER}`));
  assert.ok(spec.args.includes(`POSTGRES_DB=${DEFAULT_PG_DB}`));

  // CRITICAL: -e POSTGRES_PASSWORD appears ONLY as key name in argv; value strictly in env
  let foundBarePasswordEnvFlag = false;
  for (let i = 0; i < spec.args.length - 1; i += 1) {
    if (spec.args[i] === "-e" && spec.args[i + 1] === "POSTGRES_PASSWORD") {
      foundBarePasswordEnvFlag = true;
    }
    assert.equal(
      spec.args[i + 1].startsWith("POSTGRES_PASSWORD="),
      false,
      "Must NEVER pass POSTGRES_PASSWORD=<value> in CLI argv",
    );
  }
  assert.equal(foundBarePasswordEnvFlag, true, "Expected bare `-e POSTGRES_PASSWORD` flag in argv");
  assert.equal(
    spec.args.join(" ").includes(syntheticPw),
    false,
    "Ephemeral password MUST NOT appear anywhere in Docker CLI argv",
  );
  assert.equal(spec.env.POSTGRES_PASSWORD, syntheticPw);
});

test("ARCH-P5S2-001 §5.2: buildDockerRunSpec honors digest-pinned image override and rejects malformed inputs", () => {
  const syntheticPw = "fedcba9876543210fedcba9876543210";
  const pinnedImage =
    "postgres:16.8-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000";

  const spec = buildDockerRunSpec({
    containerName: "pca-pg-parity-pinned",
    port: 55432,
    password: syntheticPw,
    image: pinnedImage,
  });
  assert.equal(spec.args[spec.args.length - 1], pinnedImage);
  assert.equal(spec.args.join(" ").includes(syntheticPw), false);

  // Reject invalid ports, short passwords, unsafe container names, and whitespace in image
  assert.throws(() =>
    buildDockerRunSpec({ containerName: "pca-pg-1", port: 0, password: syntheticPw }),
  );
  assert.throws(() =>
    buildDockerRunSpec({ containerName: "pca-pg-1", port: 70000, password: syntheticPw }),
  );
  assert.throws(() =>
    buildDockerRunSpec({ containerName: "pca-pg-1", port: "0.0.0.0:5432", password: syntheticPw }),
  );
  assert.throws(() =>
    buildDockerRunSpec({ containerName: "pca-pg-1", port: 54321, password: "short" }),
  );
  assert.throws(() =>
    buildDockerRunSpec({ containerName: "bad;name", port: 54321, password: syntheticPw }),
  );
  assert.throws(() =>
    buildDockerRunSpec({
      containerName: "pca-pg-1",
      port: 54321,
      password: syntheticPw,
      image: "postgres:16.8-alpine --privileged",
    }),
  );
});

test("SEC-P5S2-SPEC-05: sanitizeParityOutput strips postgres://, postgresql://, PCA_TEST_POSTGRES_URL, and ephemeral passwords completely", () => {
  const ephemeralPw = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const specialPw = "ephemeral+pw/with=chars&123456";
  const dsn = `postgres://pca_test:${ephemeralPw}@127.0.0.1:54321/pca_parity_test?sslmode=disable`;
  const pgSchemeDsn = "postgresql://admin_user:synthetic_secret_pw@db.internal:5432/relay?sslmode=verify-full";

  const rawOutput = [
    "running 5 tests",
    `thread 'parity_boot' panicked at: failed opening ${dsn}`,
    `env leak: PCA_TEST_POSTGRES_URL=${dsn}`,
    `POSTGRES_PASSWORD="${ephemeralPw}"`,
    `standalone secret token: ${ephemeralPw}`,
    `encoded special secret: ${encodeURIComponent(specialPw)} and raw ${specialPw}`,
    `secondary dsn without explicit secrets list: ${pgSchemeDsn}`,
    `quoted bare dsn: "postgres://user:secret@host/db"`,
    "test storage_parity_tests::sqlite_ok ... ok",
  ].join("\n");

  const sanitized = sanitizeParityOutput(rawOutput, [dsn, ephemeralPw, specialPw]);

  assert.equal(sanitized.includes(ephemeralPw), false, "Must strip raw ephemeral password");
  assert.equal(sanitized.includes(specialPw), false, "Must strip raw special password");
  assert.equal(
    sanitized.includes(encodeURIComponent(specialPw)),
    false,
    "Must strip percent-encoded password",
  );
  assert.equal(sanitized.includes("synthetic_secret_pw"), false, "Must strip postgresql:// password");
  assert.equal(sanitized.includes("postgres://user:secret@host/db"), false, "Must strip generic postgres:// DSN");
  assert.equal(sanitized.includes("postgres://pca_test"), false, "Must strip postgres:// prefix and user");
  assert.equal(sanitized.includes("postgresql://"), false, "Must strip postgresql:// URI");
  assert.ok(sanitized.includes("<REDACTED_SECRET>"));
  assert.ok(sanitized.includes("<REDACTED_POSTGRES_URL>"));
  assert.ok(sanitized.includes("test storage_parity_tests::sqlite_ok ... ok"));
});

test("SEC-P5S2-SPEC-05: sanitizeParityOutput scrubs postgres://user:secret@host/db even when secrets array is omitted", () => {
  const input =
    "FATAL connection error for postgres://user:secret@host/db and PCA_TEST_POSTGRES_URL=postgresql://u:p@127.0.0.1:5432/db";
  const cleaned = sanitizeParityOutput(input);

  assert.equal(cleaned.includes("secret"), false);
  assert.equal(cleaned.includes("user:secret"), false);
  assert.equal(cleaned.includes("u:p@"), false);
  assert.equal(cleaned.includes("postgres://"), false);
  assert.equal(cleaned.includes("postgresql://"), false);
});

test("parseArgs resolves default image, PCA_TEST_POSTGRES_IMAGE env override, CLI flags, and rejects invalid args", () => {
  const defaults = parseArgs([], {});
  assert.deepEqual(defaults, {
    image: DEFAULT_POSTGRES_IMAGE,
    timeoutSec: DEFAULT_READY_TIMEOUT_SEC,
    filter: null,
    offline: true,
    help: false,
  });

  const fromTestEnv = parseArgs([], {
    PCA_TEST_POSTGRES_IMAGE: "postgres:16.8-alpine@sha256:abcd",
    PCA_POSTGRES_IMAGE: "postgres:16.8-alpine@sha256:ef01",
  });
  assert.equal(fromTestEnv.image, "postgres:16.8-alpine@sha256:abcd");

  const fromFallbackEnv = parseArgs([], {
    PCA_POSTGRES_IMAGE: "postgres:16.8-alpine@sha256:ef01",
  });
  assert.equal(fromFallbackEnv.image, "postgres:16.8-alpine@sha256:ef01");

  const fromCli = parseArgs(
    ["--image", "postgres:16.8-alpine", "--timeout", "45", "--filter", "tombstone", "--online"],
    { PCA_TEST_POSTGRES_IMAGE: "postgres:16.8-alpine@sha256:ignored" },
  );
  assert.deepEqual(fromCli, {
    image: "postgres:16.8-alpine",
    timeoutSec: 45,
    filter: "tombstone",
    offline: false,
    help: false,
  });

  assert.equal(parseArgs(["--help"]).help, true);
  assert.equal(parseArgs(["-h"]).help, true);

  assert.throws(() => parseArgs(["--unknown-flag"]), /Unknown CLI argument/);
  assert.throws(() => parseArgs(["--image"]), /--image requires/);
  assert.throws(() => parseArgs(["--timeout", "0"]), /between 1 and 300/);
  assert.throws(() => parseArgs(["--timeout", "999"]), /between 1 and 300/);
  assert.throws(() => parseArgs(["--timeout", "abc"]), /positive integer/);
  assert.throws(() => parseArgs(["--filter"]), /--filter requires/);
});
