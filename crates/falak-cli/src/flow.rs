//! Optional Falak Flow CLI integration (`--features flow`).
//!
//! Keeps Core-only apps without `flows/` untouched. Builds compiled without the `flow`
//! feature reject Flow apps and `falak flow` subcommands with a clear message.

use std::{fs, path::Path};

use falak_contracts::ir::Ir;
use falak_core::diagnostics::Diagnostic;

#[cfg(not(feature = "flow"))]
const FLOW_DISABLED_MSG: &str = "Falak Flow is not enabled in this build (rebuild with `cargo build -p falak-cli --features flow`)";

/// Returns `true` when `<dir>/flows` exists and holds at least one non-hidden file.
pub fn has_flow_sources(dir: &Path) -> Result<bool, String> {
    let flows_dir = dir.join("flows");
    if !flows_dir.is_dir() {
        return Ok(false);
    }
    let entries = fs::read_dir(&flows_dir)
        .map_err(|e| format!("cannot read `{}`: {e}", flows_dir.display()))?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with('.') && entry.path().is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(feature = "flow")]
pub type FlowCompileResult = (
    Vec<falak_flow::FlowPlan>,
    Vec<falak_flow::FlowSourceFile>,
    Vec<Diagnostic>,
);

/// Validate flows in `dir` against the compiled Core IR.
#[cfg(feature = "flow")]
pub fn compile_dir(dir: &Path, ir: &Ir) -> Result<FlowCompileResult, String> {
    if !has_flow_sources(dir)? {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let sources = read_flow_sources(dir)?;
    let catalog = falak_flow::OperationCatalog::with_builtins();
    let (plans, diags) = falak_flow::compile_sources(&sources, ir, &catalog);
    Ok((plans, sources, diags))
}

#[cfg(feature = "flow")]
pub fn check_flows(dir: &Path, ir: &Ir) -> Result<(usize, Vec<Diagnostic>), String> {
    let (plans, sources, diags) = compile_dir(dir, ir)?;
    let _ = plans;
    Ok((sources.len(), diags))
}

#[cfg(not(feature = "flow"))]
pub fn check_flows(dir: &Path, _ir: &Ir) -> Result<(usize, Vec<Diagnostic>), String> {
    if has_flow_sources(dir)? {
        return Err(format!(
            "this app defines workflows in `flows/`; {FLOW_DISABLED_MSG}"
        ));
    }
    Ok((0, Vec::new()))
}

/// Validate and stage Flow outputs (`falak-flow.lock` and `.falak/flows/<name>.json`).
/// Returns `Ok(Some(count))` on success, or `Ok(None)` if diagnostics contained errors.
#[cfg(feature = "flow")]
#[allow(dead_code)]
pub fn write_staged_flows(
    dir: &Path,
    ir: &Ir,
    framework_version: &str,
) -> Result<Option<usize>, String> {
    if !has_flow_sources(dir)? {
        return Ok(Some(0));
    }
    let (plans, sources, diags) = compile_dir(dir, ir)?;
    let (errors, warnings) = crate::project::print_diagnostics(&diags);
    if errors > 0 || falak_core::diagnostics::has_errors(&diags) {
        eprintln!("flow build failed: {errors} error(s), {warnings} warning(s)");
        return Ok(None);
    }

    let out = crate::project::ensure_private_out_dir(dir)?;
    let staging = out.join("flows.staging");
    if staging.exists() {
        fs::remove_dir_all(&staging)
            .map_err(|e| format!("cannot clear `{}`: {e}", staging.display()))?;
    }
    fs::create_dir_all(&staging)
        .map_err(|e| format!("cannot create `{}`: {e}", staging.display()))?;

    for plan in &plans {
        let json = plan.to_canonical_json_pretty();
        let target = staging.join(format!("{}.json", plan.name));
        fs::write(&target, json)
            .map_err(|e| format!("cannot write `{}`: {e}", target.display()))?;
    }

    let lock = falak_flow::lock::render(&plans, ir, framework_version, &sources);
    let recorded = falak_flow::lock::recorded_core_ir_hash(&lock);
    if recorded != Some(ir.content_hash.as_str()) {
        return Err("internal: Flow lock Core IR digest mismatch".into());
    }
    let lock_tmp = dir.join("falak-flow.lock.tmp");
    fs::write(&lock_tmp, &lock)
        .map_err(|e| format!("cannot write `{}`: {e}", lock_tmp.display()))?;

    let final_dir = out.join("flows");
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir)
            .map_err(|e| format!("cannot replace `{}`: {e}", final_dir.display()))?;
    }
    fs::rename(&staging, &final_dir)
        .map_err(|e| format!("cannot activate `{}`: {e}", final_dir.display()))?;
    fs::rename(&lock_tmp, dir.join("falak-flow.lock"))
        .map_err(|e| format!("cannot activate falak-flow.lock: {e}"))?;

    Ok(Some(plans.len()))
}

#[cfg(feature = "flow")]
fn read_flow_sources(dir: &Path) -> Result<Vec<falak_flow::FlowSourceFile>, String> {
    let flows_dir = dir.join("flows");
    let mut names: Vec<String> = fs::read_dir(&flows_dir)
        .map_err(|e| format!("cannot read `{}`: {e}", flows_dir.display()))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let full = flows_dir.join(&name);
        let text = fs::read_to_string(&full)
            .map_err(|e| format!("cannot read `{}`: {e}", full.display()))?;
        out.push(falak_flow::FlowSourceFile {
            path: format!("flows/{name}"),
            text,
        });
    }
    Ok(out)
}

#[cfg(feature = "flow")]
pub fn cmd_catalog(as_json: bool) -> Result<u8, String> {
    let catalog = falak_flow::OperationCatalog::with_builtins();
    let ops = catalog.list();
    if as_json {
        let json = serde_json::to_string_pretty(&ops)
            .map_err(|e| format!("cannot serialize catalog: {e}"))?;
        println!("{json}");
    } else {
        for op in ops {
            println!(
                "{:<26} {:<20} {:<14} {}",
                op.id(),
                format!("{:?}", op.effect_class),
                format!("{:?}", op.classification),
                op.description
            );
        }
    }
    Ok(0)
}

#[cfg(not(feature = "flow"))]
pub fn cmd_catalog(_as_json: bool) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}

#[cfg(feature = "flow")]
pub fn cmd_graph(dir: &Path, name: &str, format: &str) -> Result<u8, String> {
    if format != "mermaid" {
        return Err(format!(
            "unsupported graph format `{format}` (supported: mermaid)"
        ));
    }
    let outcome = crate::project::compile_dir(dir)?;
    let (_, _) = crate::project::print_diagnostics(&outcome.diagnostics);
    let Some(compiled) = outcome.compiled else {
        return Ok(1);
    };
    let (plans, _, diags) = compile_dir(dir, &compiled.ir)?;
    let (errors, _) = crate::project::print_diagnostics(&diags);
    if errors > 0 {
        return Ok(1);
    }
    let plan = plans
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| format!("flow `{name}` not found in `{}`", dir.display()))?;
    print!("{}", falak_flow::to_mermaid(plan));
    Ok(0)
}

#[cfg(not(feature = "flow"))]
pub fn cmd_graph(_dir: &Path, _name: &str, _format: &str) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}

#[cfg(feature = "flow")]
#[allow(clippy::too_many_arguments)]
pub fn cmd_simulate(
    dir: &Path,
    name: &str,
    input_path: Option<&Path>,
    decision: &str,
    max_steps: usize,
    fixtures_path: Option<&Path>,
    clock_step_ms: i64,
    as_json: bool,
) -> Result<u8, String> {
    use falak_flow::transition::{
        Event, RunState, RunStatus, TransitionCommand, WaitDecision, apply,
    };

    if !matches!(decision, "approved" | "rejected" | "expired" | "wait") {
        return Err(format!(
            "invalid `--decision` `{decision}` (expected approved, rejected, expired or wait)"
        ));
    }

    let outcome = crate::project::compile_dir(dir)?;
    let (_, _) = crate::project::print_diagnostics(&outcome.diagnostics);
    let Some(compiled) = outcome.compiled else {
        return Ok(1);
    };
    let (plans, _, diags) = compile_dir(dir, &compiled.ir)?;
    let (errors, _) = crate::project::print_diagnostics(&diags);
    if errors > 0 {
        return Ok(1);
    }
    let plan = plans
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| format!("flow `{name}` not found in `{}`", dir.display()))?;

    // Validate all operation dependencies against the known catalog before simulating.
    let catalog = falak_flow::OperationCatalog::with_builtins();
    let unresolved_dependencies: Vec<String> = plan
        .operations
        .keys()
        .filter(|id| catalog.get(id).is_none())
        .cloned()
        .collect();
    if !unresolved_dependencies.is_empty() {
        let msg = format!(
            "unresolved operation dependencies: {}",
            unresolved_dependencies.join(", ")
        );
        if as_json {
            let out = serde_json::json!({
                "flow": plan.name,
                "revision": plan.revision,
                "plan_hash": plan.content_hash,
                "status": "missing_dependency",
                "unresolved_dependencies": unresolved_dependencies,
                "exit_code": 3,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        } else {
            eprintln!("error: {msg}");
        }
        return Ok(3);
    }

    let input: serde_json::Value = match input_path {
        Some(p) => {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("cannot read input `{}`: {e}", p.display()))?;
            serde_json::from_str(&text)
                .map_err(|e| format!("invalid JSON in `{}`: {e}", p.display()))?
        }
        None => serde_json::json!({ "id": "sim-input", "revision": 1 }),
    };
    let fixtures: serde_json::Map<String, serde_json::Value> = match fixtures_path {
        Some(p) => {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("cannot read fixtures `{}`: {e}", p.display()))?;
            serde_json::from_str(&text)
                .map_err(|e| format!("invalid JSON fixtures in `{}`: {e}", p.display()))?
        }
        None => serde_json::Map::new(),
    };
    let input_revision = input
        .get("revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1);

    let mut now_ms: i64 = 1_000_000;
    let mut state = RunState::new(plan, "sim-001", input, input_revision);
    let mut pending = apply(plan, &mut state, Event::Start, now_ms).map_err(|e| e.to_string())?;
    let mut steps_executed = 0_usize;
    let mut hit_step_limit = false;

    for iter in 0..max_steps {
        let ready: Vec<String> = state
            .steps
            .iter()
            .filter(|(_, s)| s.status == falak_flow::transition::StepStatus::Ready)
            .map(|(id, _)| id.clone())
            .collect();
        if !ready.is_empty() {
            for step_id in ready {
                now_ms = now_ms.saturating_add(clock_step_ms);
                let cmds = apply(
                    plan,
                    &mut state,
                    Event::Claim {
                        step_id: step_id.clone(),
                        worker_id: "fixture-sim".into(),
                        lease_ms: 30_000,
                    },
                    now_ms,
                )
                .map_err(|e| e.to_string())?;
                pending.extend(cmds);
            }
        }

        if pending.is_empty() {
            break;
        }
        let batch = std::mem::take(&mut pending);
        let mut parked_wait = false;
        for cmd in batch {
            match cmd {
                TransitionCommand::DispatchAction {
                    step_id,
                    uses,
                    input,
                    fencing_token,
                    ..
                } => {
                    steps_executed += 1;
                    now_ms = now_ms.saturating_add(clock_step_ms);
                    let output = fixtures
                        .get(&step_id)
                        .or_else(|| fixtures.get(&uses))
                        .cloned()
                        .unwrap_or_else(|| fixture_output(&uses, &input, input_revision));
                    let next = apply(
                        plan,
                        &mut state,
                        Event::Complete {
                            step_id,
                            fencing_token,
                            output,
                        },
                        now_ms,
                    )
                    .map_err(|e| e.to_string())?;
                    pending.extend(next);
                }
                TransitionCommand::AwaitApproval {
                    wait_id,
                    subject_digest,
                    deadline_ms,
                    ..
                } => {
                    if decision == "wait" {
                        parked_wait = true;
                        continue;
                    }
                    let next = match decision {
                        "approved" => {
                            now_ms = now_ms.saturating_add(clock_step_ms);
                            apply(
                                plan,
                                &mut state,
                                Event::ResolveWait {
                                    wait_id,
                                    decision: WaitDecision::Approve,
                                    expected_subject_digest: subject_digest,
                                    expected_revision: input_revision,
                                    actor: "sim-supervisor".into(),
                                },
                                now_ms,
                            )
                        }
                        "rejected" => {
                            now_ms = now_ms.saturating_add(clock_step_ms);
                            apply(
                                plan,
                                &mut state,
                                Event::ResolveWait {
                                    wait_id,
                                    decision: WaitDecision::Reject,
                                    expected_subject_digest: subject_digest,
                                    expected_revision: input_revision,
                                    actor: "sim-supervisor".into(),
                                },
                                now_ms,
                            )
                        }
                        _ => {
                            now_ms = deadline_ms;
                            apply(plan, &mut state, Event::Tick, now_ms)
                        }
                    }
                    .map_err(|e| e.to_string())?;
                    pending.extend(next);
                }
                TransitionCommand::RunCompleted { .. }
                | TransitionCommand::NeedsReconciliation { .. } => {}
            }
        }
        if parked_wait && pending.is_empty() {
            break;
        }
        if iter + 1 == max_steps
            && (!pending.is_empty()
                || state
                    .steps
                    .values()
                    .any(|s| s.status == falak_flow::transition::StepStatus::Ready))
        {
            hit_step_limit = true;
        }
    }

    let exit_code: u8 = if hit_step_limit {
        4
    } else {
        match state.status {
            RunStatus::Succeeded => 0,
            RunStatus::Waiting => 2,
            RunStatus::Failed | RunStatus::NeedsAttention | RunStatus::Cancelled => 3,
            RunStatus::Queued | RunStatus::Running => 4,
        }
    };

    if as_json {
        let out = serde_json::json!({
            "flow": plan.name,
            "revision": plan.revision,
            "plan_hash": plan.content_hash,
            "status": state.status,
            "outcome": state.outcome,
            "steps_executed": steps_executed,
            "hit_step_limit": hit_step_limit,
            "unresolved_dependencies": unresolved_dependencies,
            "exit_code": exit_code,
            "trace": state.events,
            "state": state,
        });
        let json = serde_json::to_string_pretty(&out)
            .map_err(|e| format!("cannot serialize simulation state: {e}"))?;
        println!("{json}");
    } else {
        println!(
            "flow: {} rev {} (sha256:{})",
            plan.name, plan.revision, plan.content_hash
        );
        println!(
            "status: {:?}  outcome: {}  steps: {}  exit_code: {}",
            state.status,
            state.outcome.as_deref().unwrap_or("<none>"),
            steps_executed,
            exit_code
        );
        if hit_step_limit {
            eprintln!("warning: simulation stopped at --max-steps={max_steps} (incomplete)");
        }
        for ev in &state.events {
            println!(
                "  #{:<2} t={} {:<22} step={:<10} {}",
                ev.seq,
                ev.at_ms,
                ev.kind,
                ev.step_id.as_deref().unwrap_or("-"),
                ev.detail
            );
        }
    }
    Ok(exit_code)
}

#[cfg(not(feature = "flow"))]
#[allow(clippy::too_many_arguments)]
pub fn cmd_simulate(
    _dir: &Path,
    _name: &str,
    _input_path: Option<&Path>,
    _decision: &str,
    _max_steps: usize,
    _fixtures_path: Option<&Path>,
    _clock_step_ms: i64,
    _as_json: bool,
) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}

#[cfg(feature = "flow")]
fn fixture_output(uses: &str, input: &serde_json::Value, revision: u64) -> serde_json::Value {
    match uses {
        "ai.classify@1.0.0" => serde_json::json!({
            "category": "billing",
            "confidence_bps": 9200,
            "source_revision": revision,
        }),
        "core.command@1.0.0" => serde_json::json!({
            "command": input.get("command").and_then(serde_json::Value::as_str).unwrap_or("unknown"),
            "applied": true,
        }),
        "documents.extract@1.0.0" => serde_json::json!({
            "artifact_id": input.get("artifact_id").and_then(serde_json::Value::as_str).unwrap_or("fixture-doc"),
            "pages": 1,
            "spans": [],
        }),
        _ => serde_json::json!({ "ok": true }),
    }
}

#[cfg(feature = "flow")]
#[allow(dead_code)]
pub fn write_flow_artifacts(
    dir: &Path,
    ir: &Ir,
    write_ts: bool,
    write_openapi: bool,
) -> Result<(), String> {
    if !has_flow_sources(dir)? {
        return Ok(());
    }
    let (plans, _, diags) = compile_dir(dir, ir)?;
    let (errors, _) = crate::project::print_diagnostics(&diags);
    if errors > 0 {
        return Err("cannot generate Flow artifacts due to validation errors".into());
    }
    let out = crate::project::ensure_private_out_dir(dir)?;
    if write_openapi {
        let doc = falak_flow::generate_openapi(&ir.app.name, &plans);
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("cannot serialize Flow OpenAPI: {e}"))?;
        let p = out.join("flow-openapi.json");
        fs::write(&p, text).map_err(|e| format!("cannot write `{}`: {e}", p.display()))?;
        println!("wrote {}", p.display());
    }
    if write_ts {
        let ts = falak_flow::generate_typescript(&ir.app.name, &plans);
        let p = out.join("flow-client.ts");
        fs::write(&p, ts).map_err(|e| format!("cannot write `{}`: {e}", p.display()))?;
        println!("wrote {}", p.display());
    }
    Ok(())
}

#[cfg(not(feature = "flow"))]
#[allow(dead_code)]
pub fn write_flow_artifacts(
    _dir: &Path,
    _ir: &Ir,
    _write_ts: bool,
    _write_openapi: bool,
) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "flow")]
pub fn cmd_run(
    name: &str,
    input_path: Option<&Path>,
    key: Option<&str>,
    url: &str,
    token: Option<&str>,
) -> Result<u8, String> {
    let input: serde_json::Value = match input_path {
        Some(p) => {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("cannot read input `{}`: {e}", p.display()))?;
            serde_json::from_str(&text)
                .map_err(|e| format!("invalid JSON in `{}`: {e}", p.display()))?
        }
        None => serde_json::json!({ "revision": 1 }),
    };
    let rev = input
        .get("revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1);
    let endpoint = format!("{}/flow/v1/plans/{name}/runs", url.trim_end_matches('/'));
    let body = serde_json::json!({
        "input": input,
        "revision": rev,
        "key": key,
    });
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut req = agent
        .post(&endpoint)
        .header("content-type", "application/json");
    if let Some(k) = key {
        req = req.header("idempotency-key", k);
    }
    if let Some(tok) = token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let mut resp = req
        .send_json(body)
        .map_err(|e| format!("request to `{endpoint}` failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    println!("{text}");
    Ok(if (200..300).contains(&status) { 0 } else { 1 })
}

#[cfg(not(feature = "flow"))]
pub fn cmd_run(
    _name: &str,
    _input_path: Option<&Path>,
    _key: Option<&str>,
    _url: &str,
    _token: Option<&str>,
) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}

#[cfg(feature = "flow")]
pub fn cmd_inspect(
    run_id: &str,
    url: &str,
    token: Option<&str>,
    as_json: bool,
) -> Result<u8, String> {
    let endpoint = format!("{}/flow/v1/runs/{run_id}", url.trim_end_matches('/'));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut req = agent.get(&endpoint);
    if let Some(tok) = token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let mut resp = req
        .call()
        .map_err(|e| format!("request to `{endpoint}` failed: {e}"))?;
    let status = resp.status().as_u16();
    let val: serde_json::Value = resp
        .body_mut()
        .read_json()
        .unwrap_or_else(|_| serde_json::json!({}));
    if as_json || !(200..300).contains(&status) {
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
        );
    } else {
        println!(
            "run: {}  flow: {} rev {}  status: {}",
            val.pointer("/summary/run_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(run_id),
            val.pointer("/summary/flow_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
            val.pointer("/summary/flow_revision")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            val.pointer("/summary/status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
        );
    }
    Ok(if (200..300).contains(&status) { 0 } else { 1 })
}

#[cfg(not(feature = "flow"))]
pub fn cmd_inspect(
    _run_id: &str,
    _url: &str,
    _token: Option<&str>,
    _as_json: bool,
) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}

#[cfg(feature = "flow")]
pub fn cmd_replay(
    dir: &Path,
    run_id: &str,
    offline: bool,
    database_url: Option<&str>,
    tenant: &str,
    as_json: bool,
) -> Result<u8, String> {
    if !offline {
        return Err("`falak flow replay` currently supports `--offline` mode only".into());
    }
    let outcome = crate::project::compile_dir(dir)?;
    let _ = crate::project::print_diagnostics(&outcome.diagnostics);
    let Some(compiled) = outcome.compiled else {
        return Ok(1);
    };
    let app_name = compiled.ir.app.name;
    let db_url = match database_url {
        Some(u) => u.to_string(),
        None => {
            let db_path = crate::project::out_dir(dir).join("data.db");
            if !db_path.is_file() {
                return Err(format!(
                    "database `{}` not found (pass `--database-url` to replay from another store)",
                    db_path.display()
                ));
            }
            format!("sqlite://{}", db_path.display())
        }
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime: {e}"))?;

    let report_res = rt.block_on(async {
        if db_url.starts_with("postgres://") || db_url.starts_with("postgresql://") {
            #[cfg(feature = "flow-postgres")]
            {
                let driver = falak_driver_postgres::PostgresDriver::open(
                    falak_driver_postgres::PostgresConfig {
                        url: db_url,
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| {
                    falak_flow_runtime::StoreError::Storage(format!(
                        "cannot open postgres store: {e}"
                    ))
                })?;
                let store = falak_flow_runtime::PostgresFlowStore::new(driver);
                falak_flow_runtime::replay_historical_run(&store, &app_name, tenant, run_id).await
            }
            #[cfg(not(feature = "flow-postgres"))]
            {
                Err(falak_flow_runtime::StoreError::Storage(
                    "PostgreSQL replay requires building `falak-cli` with `--features flow-postgres`"
                        .into(),
                ))
            }
        } else {
            let driver =
                falak_driver_sqlite::SqliteDriver::open(falak_driver_sqlite::SqliteConfig {
                    url: db_url,
                    ..Default::default()
                })
                .await
                .map_err(|e| {
                    falak_flow_runtime::StoreError::Storage(format!(
                        "cannot open sqlite store: {e}"
                    ))
                })?;
            let store = falak_flow_runtime::SqliteFlowStore::new(driver);
            falak_flow_runtime::replay_historical_run(&store, &app_name, tenant, run_id).await
        }
    });

    let report = match report_res {
        Ok(r) => r,
        Err(falak_flow_runtime::StoreError::NotFound) => {
            return Err(format!(
                "historical run `{run_id}` (or its pinned plan revision) not found for app `{app_name}`"
            ));
        }
        Err(e) => return Err(format!("offline replay failed: {e}")),
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| format!("cannot serialize replay report: {e}"))?
        );
    } else {
        println!(
            "replay: {} ({} rev {}, plan sha256:{})",
            report.run_id, report.flow_name, report.flow_revision, report.plan_hash
        );
        println!(
            "status: original={:?} replayed={:?}  outcome: original={} replayed={}",
            report.original_status,
            report.replayed_status,
            report.original_outcome.as_deref().unwrap_or("<none>"),
            report.replayed_outcome.as_deref().unwrap_or("<none>"),
        );
        println!(
            "events: original={} replayed={}  model_calls_replayed={}  consistent={}",
            report.original_events,
            report.replayed_events,
            report.model_calls_replayed,
            report.consistent
        );
        for m in &report.mismatches {
            println!("  MISMATCH [{}]: {}", m.kind, m.message);
        }
    }
    Ok(if report.consistent { 0 } else { 3 })
}

#[cfg(not(feature = "flow"))]
pub fn cmd_replay(
    _dir: &Path,
    _run_id: &str,
    _offline: bool,
    _database_url: Option<&str>,
    _tenant: &str,
    _as_json: bool,
) -> Result<u8, String> {
    Err(FLOW_DISABLED_MSG.into())
}
