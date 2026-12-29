//! Declarative `connectors.yaml` configuration loader (§9).
//!
//! Credentials stay strictly outside YAML: connectors reference environment
//! variable names via `secret_env`.

use std::{collections::BTreeMap, path::Path};

use falak_core::{
    diagnostics::Diagnostic,
    reader::{Ctx, MapReader, read_bool, read_str, read_u32},
    yaml::{self, Node},
};
use serde::{Deserialize, Serialize};

/// Named outbound connector configuration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorConfig {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_endpoint: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_minute: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

fn default_timeout_ms() -> u64 {
    15_000
}

fn default_rate_limit() -> u32 {
    60
}

/// Complete parsed `connectors.yaml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorsConfig {
    pub connectors_version: u32,
    pub connectors: BTreeMap<String, ConnectorConfig>,
}

impl ConnectorsConfig {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        Self::parse_yaml(&path.display().to_string(), &text)
    }

    pub fn parse_yaml(file: &str, text: &str) -> Result<Self, String> {
        let node = yaml::parse(file, text).map_err(|diags| {
            diags
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        })?;
        let mut diags: Vec<Diagnostic> = Vec::new();
        let mut ctx = Ctx {
            file,
            diags: &mut diags,
        };
        let Some(mut root) = MapReader::new(
            &mut ctx,
            &node,
            "connectors.yaml",
            &["connectors_version", "connectors"],
        ) else {
            return Err(format_diags(&diags));
        };
        let connectors_version = root
            .require(&mut ctx, "connectors_version")
            .and_then(|n| read_u32(&mut ctx, n, "connectors_version", 1, 1))
            .unwrap_or(1);

        let mut connectors = BTreeMap::new();
        if let Some(cnode) = root.require(&mut ctx, "connectors")
            && let Some(cm) = MapReader::new(&mut ctx, cnode, "connectors", &[])
        {
            for entry in cm.entries() {
                if let Some(cfg) = parse_connector(&mut ctx, &entry.key, &entry.value) {
                    connectors.insert(entry.key.clone(), cfg);
                }
            }
        }
        root.finish(&mut ctx);
        if falak_core::diagnostics::has_errors(&diags) {
            return Err(format_diags(&diags));
        }
        Ok(Self {
            connectors_version,
            connectors,
        })
    }

    /// Return redacted summaries suitable for Studio/API responses (never exposes secret values).
    pub fn redacted_summaries(&self) -> Vec<serde_json::Value> {
        self.connectors
            .values()
            .map(|c| {
                serde_json::json!({
                    "name": c.name,
                    "kind": c.kind,
                    "endpoint": c.endpoint,
                    "allow_hosts": c.allow_hosts,
                    "allow_private_endpoint": c.allow_private_endpoint,
                    "secret_env": c.secret_env,
                    "timeout_ms": c.timeout_ms,
                    "max_retries": c.max_retries,
                    "rate_limit_per_minute": c.rate_limit_per_minute,
                    "allowed_tools": c.allowed_tools,
                })
            })
            .collect()
    }
}

fn format_diags(diags: &[Diagnostic]) -> String {
    diags
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn read_str_list(ctx: &mut Ctx, n: &Node, what: &str) -> Vec<String> {
    let yaml::Value::Seq(items) = &n.value else {
        ctx.error(
            "wrong_type",
            n.position,
            format!("{what} must be a list of strings"),
        );
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Some(s) = read_str(ctx, item, what) {
            out.push(s.to_string());
        }
    }
    out
}

fn parse_connector(ctx: &mut Ctx, name: &str, node: &Node) -> Option<ConnectorConfig> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("connectors.{name}"),
        &[
            "kind",
            "endpoint",
            "allow_hosts",
            "allow_private_endpoint",
            "secret_env",
            "timeout_ms",
            "max_retries",
            "rate_limit_per_minute",
            "allowed_tools",
            "extra",
        ],
    )?;
    let kind = m
        .require(ctx, "kind")
        .and_then(|n| read_str(ctx, n, "kind").map(str::to_string))?;
    let endpoint = m
        .take("endpoint")
        .and_then(|n| read_str(ctx, n, "endpoint").map(str::to_string));
    let allow_hosts = m
        .take("allow_hosts")
        .map(|n| read_str_list(ctx, n, "allow_hosts"))
        .unwrap_or_default();
    let allow_private_endpoint = m
        .take("allow_private_endpoint")
        .and_then(|n| read_bool(ctx, n, "allow_private_endpoint"))
        .unwrap_or(false);
    let secret_env = m
        .take("secret_env")
        .and_then(|n| read_str(ctx, n, "secret_env").map(str::to_string));
    let timeout_ms = m
        .take("timeout_ms")
        .and_then(|n| read_u32(ctx, n, "timeout_ms", 100, 300_000))
        .map_or(15_000, u64::from);
    let max_retries = m
        .take("max_retries")
        .and_then(|n| read_u32(ctx, n, "max_retries", 0, 10))
        .unwrap_or(0);
    let rate_limit_per_minute = m
        .take("rate_limit_per_minute")
        .and_then(|n| read_u32(ctx, n, "rate_limit_per_minute", 1, 100_000))
        .unwrap_or(60);
    let allowed_tools = m
        .take("allowed_tools")
        .map(|n| read_str_list(ctx, n, "allowed_tools"))
        .unwrap_or_default();
    let mut extra = BTreeMap::new();
    if let Some(en) = m.take("extra")
        && let Some(em) = MapReader::new(ctx, en, &format!("connectors.{name}.extra"), &[])
    {
        for e in em.entries() {
            if let Some(v) = read_str(ctx, &e.value, &e.key) {
                extra.insert(e.key.clone(), v.to_string());
            }
        }
    }
    m.finish(ctx);

    Some(ConnectorConfig {
        name: name.to_string(),
        kind,
        endpoint,
        allow_hosts,
        allow_private_endpoint,
        secret_env,
        timeout_ms,
        max_retries,
        rate_limit_per_minute,
        allowed_tools,
        extra,
    })
}
