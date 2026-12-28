import test from "node:test";
import assert from "node:assert/strict";
import {
  checkForbiddenFeaturesAndCrates,
  checkStaticBitcoinOnlySourceAudit,
  checkWorkspaceBoundaryIsolation,
  checkZeroMainnetLeakInStaging,
  extractCargoTreeCrateNames,
  findUnauthorizedReqwestParents,
  splitRustProdAndTests,
  stripRustComments,
} from "./check_spark_bitcoin_only.mjs";

const VALID_CARGO_TOML = `
[features]
default = []
live-tls = ["dep:rustls"]
live-spark-sdk = ["live-tls", "dep:breez-sdk-spark"]
live-spark-mainnet = ["live-spark-sdk"]

[dependencies]
breez-sdk-spark = { git = "https://github.com/breez/spark-sdk", rev = "9deac1b8ec7bfd338d59b66618ff0be1d26ae16c", default-features = false, features = ["sqlite"], optional = true }
`;

const VALID_APP_RUNTIME_CARGO_TOML = `
[features]
default = []
live-network = ["adapter-relay-sync/live-network"]
live-spark-sdk = ["adapter-wallet-spark/live-spark-sdk"]
live-spark-mainnet = ["live-spark-sdk", "adapter-wallet-spark/live-spark-mainnet"]
`;

const VALID_LIVE_SPARK_RS = `
pub fn validate_spark_lnurl_domain(raw: &str) -> Result<String, ()> {
    if raw == "breez.tips" { return Err(()); }
    Ok(raw.to_string())
}

pub fn build_bitcoin_only_spark_config(net: LiveSparkNetwork, cfg: &LiveSparkConfig) -> Result<Config, ()> {
    let sdk_network = match net {
        LiveSparkNetwork::Regtest => breez_sdk_spark::Network::Regtest,
        #[cfg(feature = "live-spark-mainnet")]
        LiveSparkNetwork::Mainnet => breez_sdk_spark::Network::Mainnet,
    };
    let mut config = breez_sdk_spark::default_config(sdk_network);
    config.lnurl_domain = validate_optional_spark_lnurl_domain(cfg.lnurl_domain.as_deref(), "t")?;
    config.stable_balance_config = None;
    config.cross_chain_config = None;
    config.token_optimization_config.auto_enabled = false;
    config.use_default_external_input_parsers = false;
    config.external_input_parsers = None;
    config.real_time_sync_server_url = None;
    Ok(config)
}

#[cfg(test)]
mod tests {
    fn neg_token_check() {
        let _ = breez_sdk_spark::PaymentMethod::Token;
    }
}
`;

test("Gate 1: accepts isolated live-spark-sdk and rejects default/non-wallet/foreign-module leaks", () => {
  const pass = checkWorkspaceBoundaryIsolation({
    defaultWorkspaceTree: "adapter-wallet-spark v0.1.0\n├── tokio v1.0.0\n",
    nonWalletCrateTrees: {
      "core-protocol-engine": "core-protocol-engine v0.1.0\n",
      "relay-server": "relay-server v0.1.0\n",
      "core-custody": "core-custody v0.1.0\n",
    },
    liveSparkFeatureTree: 'breez-sdk-spark feature "sqlite"\n└── breez-sdk-spark v0.29.0\n',
    otherWorkspaceRsFiles: [{ relPath: "crates/core-protocol-engine/src/lib.rs", content: "// clean\n" }],
  });
  assert.equal(pass.ok, true, pass.errors.join("; "));

  const leakDefault = checkWorkspaceBoundaryIsolation({
    defaultWorkspaceTree: "adapter-wallet-spark v0.1.0\n└── flashnet v0.1.0\n",
    nonWalletCrateTrees: { "relay-server": "relay-server v0.1.0\n" },
    liveSparkFeatureTree: "breez-sdk-spark v0.29.0\n",
    otherWorkspaceRsFiles: [],
  });
  assert.equal(leakDefault.ok, false);
  assert.match(leakDefault.errors[0], /flashnet/);

  const leakStandaloneSpark = checkWorkspaceBoundaryIsolation({
    defaultWorkspaceTree: "adapter-wallet-spark v0.1.0\n└── spark v0.1.0\n",
    nonWalletCrateTrees: {},
    liveSparkFeatureTree: "breez-sdk-spark v0.1.0\n",
    otherWorkspaceRsFiles: [],
  });
  assert.equal(leakStandaloneSpark.ok, false);
  assert.match(leakStandaloneSpark.errors[0], /'spark'/);
  assert.equal(extractCargoTreeCrateNames("adapter-wallet-spark v0.1.0\n").has("spark"), false);

  const leakModule = checkWorkspaceBoundaryIsolation({
    defaultWorkspaceTree: "adapter-wallet-spark v0.1.0\n",
    nonWalletCrateTrees: {},
    liveSparkFeatureTree: "breez-sdk-spark v0.29.0\n",
    otherWorkspaceRsFiles: [
      { relPath: "crates/adapter-wallet-spark/src/lib.rs", content: "use breez_sdk_spark::BreezSdk;" },
    ],
  });
  assert.equal(leakModule.ok, false);
  assert.match(leakModule.errors[0], /outside crates\/adapter-wallet-spark\/src\/live_spark\.rs/);
});

test("Gate 2: accepts sqlite-only + platform-utils reqwest; rejects boltz, forbidden features, aws-lc, and unauthorized reqwest", () => {
  const cleanFeatureTree = [
    'breez-sdk-spark feature "sqlite"',
    "└── breez-sdk-spark v0.29.0",
    '    └── rustls feature "ring"',
  ].join("\n");
  const cleanCrateTree = [
    "adapter-wallet-spark v0.1.0",
    "└── breez-sdk-spark v0.29.0",
    "    ├── breez-sdk-common v0.1.0",
    "    │   └── reqwest v0.12.28",
    "    └── platform-utils v0.1.0",
    "        └── reqwest v0.12.28 (*)",
  ].join("\n");

  const pass = checkForbiddenFeaturesAndCrates({
    liveSparkFeatureTree: cleanFeatureTree,
    liveSparkCrateTree: cleanCrateTree,
  });
  assert.equal(pass.ok, true, pass.errors.join("; "));

  const boltzFail = checkForbiddenFeaturesAndCrates({
    liveSparkFeatureTree: `${cleanFeatureTree}\n└── breez-sdk-spark feature "boltz"\n    └── boltz-client v0.1.0`,
    liveSparkCrateTree: cleanCrateTree,
  });
  assert.equal(boltzFail.ok, false);
  assert.ok(boltzFail.errors.some((e) => e.includes("'boltz'")));
  assert.ok(boltzFail.errors.some((e) => e.includes("boltz-client")));

  const awsFail = checkForbiddenFeaturesAndCrates({
    liveSparkFeatureTree: `${cleanFeatureTree}\n└── tokio-rustls feature "aws_lc_rs"`,
    liveSparkCrateTree: cleanCrateTree,
  });
  assert.equal(awsFail.ok, false);
  assert.match(awsFail.errors[0], /aws_lc_rs/);

  const badReqwestTree = [
    "adapter-wallet-spark v0.1.0",
    "├── reqwest v0.12.23",
    "└── breez-sdk-spark v0.29.0",
    "    └── platform-utils v0.29.0",
    "        └── reqwest v0.12.23 (*)",
  ].join("\n");
  assert.deepEqual(findUnauthorizedReqwestParents(badReqwestTree), ["adapter-wallet-spark"]);
  const reqwestFail = checkForbiddenFeaturesAndCrates({
    liveSparkFeatureTree: cleanFeatureTree,
    liveSparkCrateTree: badReqwestTree,
  });
  assert.equal(reqwestFail.ok, false);
  assert.match(reqwestFail.errors[0], /adapter-wallet-spark/);
});

test("Gate 3: enforces 6 unconditional Config locks + validated lnurl_domain, bans breez.tips/non-Bitcoin APIs, and enforces immutable SHA Cargo pin", () => {
  const pass = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(pass.ok, true, pass.errors.join("; "));

  const missingLnurlLock = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: VALID_LIVE_SPARK_RS.replace(
          'config.lnurl_domain = validate_optional_spark_lnurl_domain(cfg.lnurl_domain.as_deref(), "t")?;',
          ""
        ),
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(missingLnurlLock.ok, false);
  assert.match(missingLnurlLock.errors[0], /validate_optional_spark_lnurl_domain/);

  const breezTipsProdLeak = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: `${VALID_LIVE_SPARK_RS}\nfn sneaky() -> &'static str { "breez.tips" }`,
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(breezTipsProdLeak.ok, false);
  assert.match(breezTipsProdLeak.errors[0], /breez\.tips/);

  const bannedApi = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: `${VALID_LIVE_SPARK_RS}\nfn evil() { let _ = buy_bitcoin(); }`,
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(bannedApi.ok, false);
  assert.match(bannedApi.errors[0], /buy_bitcoin/);

  const prodTokenSend = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: `${VALID_LIVE_SPARK_RS.replace(
          "config.stable_balance_config = None;",
          "config.stable_balance_config = None;\nlet _ = breez_sdk_spark::PaymentMethod::Token;"
        )}`,
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(prodTokenSend.ok, false);
  assert.match(prodTokenSend.errors[0], /PaymentMethod::Token/);

  const mutableTagPin = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML.replace(
      'rev = "9deac1b8ec7bfd338d59b66618ff0be1d26ae16c"',
      'tag = "0.29.0"'
    ),
  });
  assert.equal(mutableTagPin.ok, false);
  assert.match(mutableTagPin.errors[0], /40-char Git commit rev SHA/);

  // Negative prod checks: re-enabling any locked Config field, raw lnurl_domain = Some(...), or passing token/conversion options in prod fails closed.
  for (const snippet of [
    'config.lnurl_domain = Some("getkijiji.com".to_string());',
    'config.lnurl_domain = Some("breez.tips".to_string());',
    "config.stable_balance_config = Some(x);",
    "config.cross_chain_config = Some(x);",
    'config.real_time_sync_server_url = Some("https://sync.example".to_string());',
    "config.use_default_external_input_parsers = true;",
    "config.external_input_parsers = Some(vec![]);",
    "config.token_optimization_config.auto_enabled = true;",
    'let req = Req { token_identifier: Some("btkn1".into()) };',
    "let req = Req { conversion_options: Some(opts) };",
  ]) {
    const mutated = VALID_LIVE_SPARK_RS.replace(
      "    Ok(config)\n}",
      `    ${snippet}\n    Ok(config)\n}`
    );
    const res = checkStaticBitcoinOnlySourceAudit({
      adapterSrcFiles: [{ relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: mutated }],
      adapterCargoToml: VALID_CARGO_TOML,
    });
    assert.equal(res.ok, false, `expected Gate 3 failure for prod re-enable snippet: ${snippet}`);
  }
});

test("SEC-P5S3B-02: item-aware splitRustProdAndTests & raw-string-safe stripRustComments preserve subsequent prod code", () => {
  // Mid-file #[cfg(test)] helper (like lnurl_http.rs::with_root_store) must NOT hide subsequent prod code!
  const midFileTestThenProdLeak = `
pub struct Connector;
impl Connector {
    #[cfg(test)]
    pub fn with_root_store() {
        let brace_in_str = "}";
        let _ = PaymentMethod::Token;
    }

    pub fn prod_connect() {
        let _ = PaymentMethod::Token;
    }
}
#[cfg(all(test, feature = "live-tls"))]
mod live_tls_tests {
    fn t() { let _ = PaymentMethod::Token; }
}
#[cfg(test)]
use super::PaymentMethod;
pub fn trailing_prod() {
    let _ = LiveSparkNetwork::Mainnet;
}
`;
  const stripped = stripRustComments(midFileTestThenProdLeak);
  const { prod } = splitRustProdAndTests(stripped);
  assert.match(prod, /pub fn prod_connect/);
  assert.match(prod, /pub fn trailing_prod/);
  assert.equal(prod.includes("with_root_store"), false);
  assert.equal(prod.includes("live_tls_tests"), false);

  const g3MidLeak = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
      { relPath: "crates/adapter-wallet-spark/src/lnurl_http.rs", content: midFileTestThenProdLeak },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(g3MidLeak.ok, false);
  assert.ok(g3MidLeak.errors.some((e) => e.includes("lnurl_http.rs") && e.includes("PaymentMethod::Token")));

  const g4TrailingLeak = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [{ relPath: "crates/adapter-wallet-spark/src/lnurl_http.rs", content: midFileTestThenProdLeak }],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(g4TrailingLeak.ok, false);
  assert.ok(g4TrailingLeak.errors.some((e) => e.includes("lnurl_http.rs") && e.includes("NOT directly guarded")));

  // Raw strings containing `/*` or `//` or `"` must NOT eat subsequent production code!
  const rawStringWithCommentTokens = `
pub fn helper() {
    let s1 = r#"/* not a comment "#;
    let s2 = br##"quote " and // not a comment"##;
    let _ = buy_bitcoin();
}
`;
  const strippedRaw = stripRustComments(rawStringWithCommentTokens);
  assert.match(strippedRaw, /buy_bitcoin/);
  const g3Raw = checkStaticBitcoinOnlySourceAudit({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
      { relPath: "crates/adapter-wallet-spark/src/extra.rs", content: rawStringWithCommentTokens },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(g3Raw.ok, false);
  assert.match(g3Raw.errors[0], /buy_bitcoin/);
});

test("Gate 4: blocks unguarded Network::Mainnet and live-spark-mainnet leaks in Staging", () => {
  const pass = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(pass.ok, true, pass.errors.join("; "));

  const unguardedMainnet = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: "fn bad() { let _ = breez_sdk_spark::Network::Mainnet; }",
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(unguardedMainnet.ok, false);
  assert.match(unguardedMainnet.errors[0], /NOT directly guarded/);

  const leakedFeature = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML.replace(
      'live-spark-sdk = ["live-tls", "dep:breez-sdk-spark"]',
      'live-spark-sdk = ["live-tls", "live-spark-mainnet", "dep:breez-sdk-spark"]'
    ),
  });
  assert.equal(leakedFeature.ok, false);
  assert.match(leakedFeature.errors[0], /must NOT enable live-spark-mainnet/);

  const leakedArbitraryFeature = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: `${VALID_CARGO_TOML.replace(
      'live-spark-mainnet = ["live-spark-sdk"]',
      'live-spark-mainnet = ["live-spark-sdk"]\nstaging-backdoor = ["live-spark-mainnet"]'
    )}`,
  });
  assert.equal(leakedArbitraryFeature.ok, false);
  assert.match(leakedArbitraryFeature.errors[0], /staging-backdoor.*must NOT enable live-spark-mainnet/);

  // CR-P5S3B-03: `;`-terminated statement must consume #[cfg(feature = "live-spark-mainnet")] so next line fails closed!
  const semicolonBypass = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: [
          "fn bad() {",
          '    #[cfg(feature = "live-spark-mainnet")]',
          "    let _ = 1;",
          "    let _ = LiveSparkNetwork::Mainnet;",
          "    let _ = breez_sdk_spark::Network::Mainnet;",
          "}",
        ].join("\n"),
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(semicolonBypass.ok, false);
  assert.equal(semicolonBypass.errors.length, 2);

  // CR-P5S3B-03: single-line `{ ... }` block must consume #[cfg(feature = "live-spark-mainnet")]!
  const singleLineBraceBypass = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      {
        relPath: "crates/adapter-wallet-spark/src/live_spark.rs",
        content: [
          '#[cfg(feature = "live-spark-mainnet")]',
          "fn ok() { let _ = Network::Mainnet; }",
          "fn leaked() { let _ = LiveSparkNetwork::Mainnet; }",
        ].join("\n"),
      },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
  });
  assert.equal(singleLineBraceBypass.ok, false);
  assert.equal(singleLineBraceBypass.errors.length, 1);
  assert.match(singleLineBraceBypass.errors[0], /live_spark\.rs:3/);

  // Comments mentioning Network::Mainnet do not trigger false positives.
  assert.equal(
    stripRustComments("// Network::Mainnet comment\nlet x = 1;").includes("Network::Mainnet"),
    false
  );

  // SEC-FC-08: Expanded Gate 4 checks crates/app-runtime Cargo.toml, src/**, and live-spark-sdk feature tree!
  const appRuntimePass = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
    appRuntimeSrcFiles: [
      {
        relPath: "crates/app-runtime/src/lib.rs",
        content: [
          "fn pick() {",
          '    if cfg!(feature = "live-spark-mainnet") {',
          "        let _ = LiveSparkNetwork::Mainnet;",
          "    }",
          "}",
        ].join("\n"),
      },
    ],
    appRuntimeCargoToml: VALID_APP_RUNTIME_CARGO_TOML,
    appRuntimeLiveSparkFeatureTree: 'app-runtime feature "live-spark-sdk"\n└── adapter-wallet-spark feature "live-spark-sdk"\n',
  });
  assert.equal(appRuntimePass.ok, true, appRuntimePass.errors.join("; "));

  const appRuntimeSrcLeak = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
    appRuntimeSrcFiles: [
      {
        relPath: "crates/app-runtime/src/lib.rs",
        content: "fn bad_rt() { let _ = LiveSparkNetwork::Mainnet; }",
      },
    ],
    appRuntimeCargoToml: VALID_APP_RUNTIME_CARGO_TOML,
  });
  assert.equal(appRuntimeSrcLeak.ok, false);
  assert.match(appRuntimeSrcLeak.errors[0], /app-runtime\/src\/lib\.rs:1/);

  const appRuntimeNegCfgBypass = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
    appRuntimeSrcFiles: [
      {
        relPath: "crates/app-runtime/src/lib.rs",
        content: [
          "fn bad_neg() {",
          '    if !cfg!(feature = "live-spark-mainnet") {',
          "        let _ = LiveSparkNetwork::Mainnet;",
          "    }",
          "}",
        ].join("\n"),
      },
    ],
    appRuntimeCargoToml: VALID_APP_RUNTIME_CARGO_TOML,
  });
  assert.equal(appRuntimeNegCfgBypass.ok, false);

  const appRuntimeCargoLeak = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
    appRuntimeSrcFiles: [],
    appRuntimeCargoToml: VALID_APP_RUNTIME_CARGO_TOML.replace(
      'live-spark-sdk = ["adapter-wallet-spark/live-spark-sdk"]',
      'live-spark-sdk = ["adapter-wallet-spark/live-spark-mainnet"]'
    ),
  });
  assert.equal(appRuntimeCargoLeak.ok, false);
  assert.match(appRuntimeCargoLeak.errors[0], /crates\/app-runtime feature 'live-spark-sdk'/);

  const appRuntimeTreeLeak = checkZeroMainnetLeakInStaging({
    adapterSrcFiles: [
      { relPath: "crates/adapter-wallet-spark/src/live_spark.rs", content: VALID_LIVE_SPARK_RS },
    ],
    adapterCargoToml: VALID_CARGO_TOML,
    appRuntimeSrcFiles: [],
    appRuntimeCargoToml: VALID_APP_RUNTIME_CARGO_TOML,
    appRuntimeLiveSparkFeatureTree: 'app-runtime feature "live-spark-mainnet"\n',
  });
  assert.equal(appRuntimeTreeLeak.ok, false);
  assert.match(appRuntimeTreeLeak.errors[0], /unexpectedly activated live-spark-mainnet/);
});
