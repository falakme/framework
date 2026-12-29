//! Declarative `models.yaml` configuration loader (§5).
//!
//! Uses Falak's strict YAML parser so unknown keys, duplicate keys and invalid
//! types fail with actionable file/line diagnostics. Credentials are never stored
//! in YAML; providers reference environment variable names via `api_key_env`.

use std::{collections::BTreeMap, path::Path};

use falak_core::{
    diagnostics::Diagnostic,
    reader::{Ctx, MapReader, read_bool, read_str, read_u32},
    yaml::{self, Node},
};
use falak_flow::DataClassification;
use serde::{Deserialize, Serialize};

use crate::provider::ModelBinding;

/// Supported model provider transport kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenaiCompatible,
    LocalHttp,
    Fixture,
}

/// Declarative provider entry inside `models.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_endpoint: bool,
    pub region: String,
}

/// Multi-scope integer monetary and token budget ceilings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_cap_microcents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens_per_run: Option<u64>,
}

/// Complete parsed `models.yaml` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelsConfig {
    pub models_version: u32,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub bindings: BTreeMap<String, ModelBinding>,
    #[serde(default)]
    pub budgets: BudgetPolicy,
}

impl ModelsConfig {
    /// Load and validate `models.yaml` from disk.
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        let file = path.display().to_string();
        Self::parse_yaml(&file, &text)
    }

    /// Parse and strictly validate `models.yaml` text.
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
            "models.yaml",
            &["models_version", "providers", "bindings", "budgets"],
        ) else {
            return Err(format_diags(&diags));
        };

        let models_version = root
            .require(&mut ctx, "models_version")
            .and_then(|n| read_u32(&mut ctx, n, "models_version", 1, 1))
            .unwrap_or(1);

        let mut providers = BTreeMap::new();
        if let Some(pnode) = root.require(&mut ctx, "providers")
            && let Some(pm) = MapReader::new(&mut ctx, pnode, "providers", &[])
        {
            for entry in pm.entries() {
                if let Some(p) = parse_provider(&mut ctx, &entry.key, &entry.value) {
                    providers.insert(entry.key.clone(), p);
                }
            }
        }

        let mut bindings = BTreeMap::new();
        if let Some(bnode) = root.require(&mut ctx, "bindings")
            && let Some(bm) = MapReader::new(&mut ctx, bnode, "bindings", &[])
        {
            for entry in bm.entries() {
                if let Some(b) = parse_binding(&mut ctx, &entry.key, &entry.value, &providers) {
                    bindings.insert(entry.key.clone(), b);
                }
            }
        }

        let budgets = match root.take("budgets") {
            Some(bn) => parse_budgets(&mut ctx, bn).unwrap_or_default(),
            None => BudgetPolicy::default(),
        };

        root.finish(&mut ctx);

        // Cross-check provider & fallback references (never allow missing providers).
        for b in bindings.values() {
            if !providers.contains_key(&b.provider) {
                return Err(format!(
                    "{file}: binding `{}` references unknown provider `{}`",
                    b.name, b.provider
                ));
            }
            for fb in &b.fallbacks {
                if !bindings.contains_key(fb) {
                    return Err(format!(
                        "{file}: binding `{}` fallback `{fb}` does not exist in `bindings`",
                        b.name
                    ));
                }
            }
        }

        if falak_core::diagnostics::has_errors(&diags) {
            return Err(format_diags(&diags));
        }

        Ok(Self {
            models_version,
            providers,
            bindings,
            budgets,
        })
    }
}

fn format_diags(diags: &[Diagnostic]) -> String {
    diags
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn read_u64_node(ctx: &mut Ctx, n: &Node, what: &str) -> Option<u64> {
    match n.value {
        yaml::Value::Int(v) if v >= 0 => Some(v as u64),
        _ => {
            ctx.error(
                "wrong_type",
                n.position,
                format!("{what} must be a non-negative integer"),
            );
            None
        }
    }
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

fn parse_provider(ctx: &mut Ctx, name: &str, node: &Node) -> Option<ProviderConfig> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("providers.{name}"),
        &[
            "kind",
            "endpoint",
            "api_key_env",
            "allow_hosts",
            "allow_private_endpoint",
            "region",
        ],
    )?;
    let kind_node = m.require(ctx, "kind")?;
    let kind = match read_str(ctx, kind_node, "kind")? {
        "openai_compatible" => ProviderKind::OpenaiCompatible,
        "local_http" => ProviderKind::LocalHttp,
        "fixture" => ProviderKind::Fixture,
        other => {
            ctx.error(
                "invalid_value",
                kind_node.position,
                format!("unknown provider kind `{other}` (expected openai_compatible, local_http or fixture)"),
            );
            return None;
        }
    };
    let endpoint = m
        .take("endpoint")
        .and_then(|n| read_str(ctx, n, "endpoint").map(str::to_string));
    let api_key_env = m
        .take("api_key_env")
        .and_then(|n| read_str(ctx, n, "api_key_env").map(str::to_string));
    let allow_hosts = m
        .take("allow_hosts")
        .map(|n| read_str_list(ctx, n, "allow_hosts"))
        .unwrap_or_default();
    let allow_private_endpoint = m
        .take("allow_private_endpoint")
        .and_then(|n| read_bool(ctx, n, "allow_private_endpoint"))
        .unwrap_or(false);
    let region = m
        .take("region")
        .and_then(|n| read_str(ctx, n, "region").map(str::to_string))
        .unwrap_or_else(|| "local".into());
    m.finish(ctx);

    if matches!(
        kind,
        ProviderKind::OpenaiCompatible | ProviderKind::LocalHttp
    ) && endpoint.is_none()
    {
        ctx.error(
            "missing_field",
            node.position,
            format!("provider `{name}` requires `endpoint`"),
        );
        return None;
    }

    Some(ProviderConfig {
        kind,
        endpoint,
        api_key_env,
        allow_hosts,
        allow_private_endpoint,
        region,
    })
}

fn parse_classification(s: &str) -> Option<DataClassification> {
    match s {
        "public" => Some(DataClassification::Public),
        "internal" => Some(DataClassification::Internal),
        "confidential" => Some(DataClassification::Confidential),
        "restricted" => Some(DataClassification::Restricted),
        _ => None,
    }
}

fn parse_binding(
    ctx: &mut Ctx,
    name: &str,
    node: &Node,
    providers: &BTreeMap<String, ProviderConfig>,
) -> Option<ModelBinding> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("bindings.{name}"),
        &[
            "capability",
            "provider",
            "model",
            "endpoint",
            "region",
            "max_output_tokens",
            "max_response_bytes",
            "input_price_microcents_per_1k",
            "output_price_microcents_per_1k",
            "allowed_classifications",
            "allowed_regions",
            "allow_private_endpoint",
            "prompt_revision",
            "timeout_ms",
            "max_retries",
            "fallbacks",
        ],
    )?;
    let capability = m
        .require(ctx, "capability")
        .and_then(|n| read_str(ctx, n, "capability").map(str::to_string))?;
    let provider = m
        .require(ctx, "provider")
        .and_then(|n| read_str(ctx, n, "provider").map(str::to_string))?;
    let model = m
        .require(ctx, "model")
        .and_then(|n| read_str(ctx, n, "model").map(str::to_string))?;
    let prov = providers.get(&provider);
    let endpoint = m
        .take("endpoint")
        .and_then(|n| read_str(ctx, n, "endpoint").map(str::to_string))
        .or_else(|| prov.and_then(|p| p.endpoint.clone()));
    let region = m
        .take("region")
        .and_then(|n| read_str(ctx, n, "region").map(str::to_string))
        .unwrap_or_else(|| prov.map_or_else(|| "local".into(), |p| p.region.clone()));
    let max_output_tokens = m
        .take("max_output_tokens")
        .and_then(|n| read_u32(ctx, n, "max_output_tokens", 1, 128_000))
        .unwrap_or(512);
    let max_response_bytes = m
        .take("max_response_bytes")
        .and_then(|n| read_u64_node(ctx, n, "max_response_bytes"))
        .map(|v| v as usize);
    let input_price_microcents_per_1k = m
        .take("input_price_microcents_per_1k")
        .and_then(|n| read_u64_node(ctx, n, "input_price_microcents_per_1k"))
        .unwrap_or(0);
    let output_price_microcents_per_1k = m
        .take("output_price_microcents_per_1k")
        .and_then(|n| read_u64_node(ctx, n, "output_price_microcents_per_1k"))
        .unwrap_or(0);
    let allowed_classifications = match m.take("allowed_classifications") {
        Some(n) => read_str_list(ctx, n, "allowed_classifications")
            .into_iter()
            .filter_map(|s| {
                let parsed = parse_classification(&s);
                if parsed.is_none() {
                    ctx.error(
                        "invalid_value",
                        n.position,
                        format!("unknown data classification `{s}`"),
                    );
                }
                parsed
            })
            .collect(),
        None => vec![DataClassification::Public, DataClassification::Internal],
    };
    let allowed_regions = m
        .take("allowed_regions")
        .map(|n| read_str_list(ctx, n, "allowed_regions"))
        .unwrap_or_default();
    let allow_private_endpoint = m
        .take("allow_private_endpoint")
        .and_then(|n| read_bool(ctx, n, "allow_private_endpoint"))
        .unwrap_or_else(|| prov.is_some_and(|p| p.allow_private_endpoint));
    let prompt_revision = m
        .take("prompt_revision")
        .and_then(|n| read_str(ctx, n, "prompt_revision").map(str::to_string))
        .unwrap_or_else(|| "v1".into());
    let timeout_ms = m
        .take("timeout_ms")
        .and_then(|n| read_u64_node(ctx, n, "timeout_ms"));
    let max_retries = m
        .take("max_retries")
        .and_then(|n| read_u32(ctx, n, "max_retries", 0, 10))
        .unwrap_or(0);
    let fallbacks = m
        .take("fallbacks")
        .map(|n| read_str_list(ctx, n, "fallbacks"))
        .unwrap_or_default();
    m.finish(ctx);

    Some(ModelBinding {
        name: name.to_string(),
        capability,
        provider,
        model,
        endpoint,
        region,
        max_output_tokens,
        input_price_microcents_per_1k,
        output_price_microcents_per_1k,
        allowed_classifications,
        allow_private_endpoint,
        prompt_revision,
        max_response_bytes,
        timeout_ms,
        max_retries,
        fallbacks,
        allowed_regions,
    })
}

fn parse_budgets(ctx: &mut Ctx, node: &Node) -> Option<BudgetPolicy> {
    let mut m = MapReader::new(
        ctx,
        node,
        "budgets",
        &[
            "app_cap_microcents",
            "tenant_cap_microcents",
            "workflow_cap_microcents",
            "run_cap_microcents",
            "daily_cap_microcents",
            "monthly_cap_microcents",
            "max_tokens_per_run",
        ],
    )?;
    let policy = BudgetPolicy {
        app_cap_microcents: m
            .take("app_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "app_cap_microcents")),
        tenant_cap_microcents: m
            .take("tenant_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "tenant_cap_microcents")),
        workflow_cap_microcents: m
            .take("workflow_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "workflow_cap_microcents")),
        run_cap_microcents: m
            .take("run_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "run_cap_microcents")),
        daily_cap_microcents: m
            .take("daily_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "daily_cap_microcents")),
        monthly_cap_microcents: m
            .take("monthly_cap_microcents")
            .and_then(|n| read_u64_node(ctx, n, "monthly_cap_microcents")),
        max_tokens_per_run: m
            .take("max_tokens_per_run")
            .and_then(|n| read_u64_node(ctx, n, "max_tokens_per_run")),
    };
    m.finish(ctx);
    Some(policy)
}
