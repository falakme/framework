//! Integration tests: YAML vs Rust builder equivalence, simulation, and diagnostics.

use std::collections::BTreeSet;

use falak_contracts::ir::Ir;
use falak_core::{compile::compile, load::SourceFile};
use falak_flow::{
    ApprovalRoutes, ErrorClass, FlowBuilder, FlowSourceFile, OperationCatalog, StepError,
    compile_sources,
    plan::{FlowPlan, RetryPolicy},
    to_mermaid,
    transition::{
        Event, RunState, RunStatus, StepStatus, TransitionCommand, TransitionError, WaitDecision,
        WaitStatus, apply, compute_subject_digest,
    },
};
use serde_json::json;

fn support_triage_core_ir() -> Ir {
    let files = vec![
        SourceFile {
            path: "app.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/app.yaml").into(),
        },
        SourceFile {
            path: "entities/ticket.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/entities/ticket.yaml").into(),
        },
        SourceFile {
            path: "policies/ticket.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/policies/ticket.yaml").into(),
        },
        SourceFile {
            path: "commands/record_category.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/support_triage/commands/record_category.yaml"
            )
            .into(),
        },
    ];
    let (compiled, diags) = compile(&files, "1.1.1");
    assert!(
        compiled.is_some(),
        "support_triage core should compile cleanly: {diags:?}"
    );
    compiled.unwrap().ir
}

fn triage_yaml_plan(ir: &Ir) -> FlowPlan {
    let sources = vec![FlowSourceFile {
        path: "flows/triage.yaml".into(),
        text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
    }];
    let catalog = OperationCatalog::with_builtins();
    let (plans, diags) = compile_sources(&sources, ir, &catalog);
    assert!(
        diags.is_empty(),
        "triage.yaml should compile without diagnostics: {diags:?}"
    );
    assert_eq!(plans.len(), 1);
    plans.into_iter().next().unwrap()
}

fn triage_rust_plan(ir: &Ir) -> FlowPlan {
    let catalog = OperationCatalog::with_builtins();
    FlowBuilder::manual("triage", 1, "ticket_ref")
        .step(
            "classify",
            "ai.classify@1.0.0",
            [
                ("ticket", json!("$input")),
                ("binding", json!("ticket_labels")),
            ],
            "confirm",
        )
        .approval(
            "confirm",
            "$steps.classify.output",
            "supervisor",
            86_400,
            ApprovalRoutes {
                approved: "record".into(),
                rejected: "returned".into(),
                expired: "overdue".into(),
            },
        )
        .step(
            "record",
            "core.command@1.0.0",
            [
                ("command", json!("record_category")),
                ("ticket", json!("$input")),
                ("category", json!("$steps.classify.output.category")),
            ],
            "done",
        )
        .end("returned", "revision_requested")
        .end("overdue", "escalation_required")
        .end("done", "recorded")
        .finish(ir, &catalog)
        .expect("Rust builder triage flow should compile cleanly")
}

#[test]
fn yaml_and_rust_builder_emit_identical_plans_and_hashes() {
    let ir = support_triage_core_ir();
    let yaml_plan = triage_yaml_plan(&ir);
    let rust_plan = triage_rust_plan(&ir);

    assert_eq!(yaml_plan, rust_plan);
    assert_eq!(yaml_plan.content_hash, rust_plan.content_hash);
    assert_eq!(
        yaml_plan.to_canonical_json_pretty(),
        rust_plan.to_canonical_json_pretty()
    );

    let mermaid = to_mermaid(&yaml_plan);
    assert!(mermaid.starts_with("flowchart TD\n"));
    assert!(mermaid.contains("classify --> confirm"));
    assert!(mermaid.contains("confirm -->|\"approved\"| record"));

    let lock = falak_flow::lock::render(
        std::slice::from_ref(&yaml_plan),
        &ir,
        "1.1.1",
        &[FlowSourceFile {
            path: "flows/triage.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
        }],
    );
    assert!(lock.contains("flow_lock_version = 1"));
    assert_eq!(
        falak_flow::lock::recorded_core_ir_hash(&lock),
        Some(ir.content_hash.as_str())
    );
    assert!(lock.contains(&format!(
        "\"triage\" = \"rev=1;sha256:{}\"",
        yaml_plan.content_hash
    )));

    let oapi = falak_flow::generate_openapi("support-triage", std::slice::from_ref(&yaml_plan));
    assert!(oapi["paths"].get("/flow/v1/plans/{name}/runs").is_some());
    let ts = falak_flow::generate_typescript("support-triage", std::slice::from_ref(&yaml_plan));
    assert!(ts.contains("export class FlowClient"));
    assert!(ts.contains("export type FlowName = \"triage\";"));
}

#[test]
fn triage_approved_path_and_duplicate_or_stale_guards() {
    let ir = support_triage_core_ir();
    let plan = triage_yaml_plan(&ir);
    let input: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/apps/support_triage/fixtures/ticket.json"
    ))
    .unwrap();
    let mut state = RunState::new(&plan, "run-1", input, 1);

    // Start run
    apply(&plan, &mut state, Event::Start, 1_000).unwrap();
    assert_eq!(state.status, RunStatus::Running);
    assert_eq!(state.steps["classify"].status, StepStatus::Ready);

    // Claim classify
    let cmds = apply(
        &plan,
        &mut state,
        Event::Claim {
            step_id: "classify".into(),
            worker_id: "w1".into(),
            lease_ms: 10_000,
        },
        1_100,
    )
    .unwrap();
    let fence1 = match &cmds[0] {
        TransitionCommand::DispatchAction {
            fencing_token,
            uses,
            ..
        } => {
            assert_eq!(uses, "ai.classify@1.0.0");
            *fencing_token
        }
        other => panic!("unexpected command: {other:?}"),
    };

    // Complete classify -> opens approval wait
    let label_output =
        json!({ "category": "billing", "confidence_bps": 9200, "source_revision": 1 });
    let cmds = apply(
        &plan,
        &mut state,
        Event::Complete {
            step_id: "classify".into(),
            fencing_token: fence1,
            output: label_output.clone(),
        },
        1_500,
    )
    .unwrap();
    assert_eq!(state.status, RunStatus::Waiting);
    let (wait_id, subject_digest) = match &cmds[0] {
        TransitionCommand::AwaitApproval {
            wait_id,
            role,
            subject_digest,
            ..
        } => {
            assert_eq!(role, "supervisor");
            assert_eq!(*subject_digest, compute_subject_digest(&label_output, 1));
            (wait_id.clone(), subject_digest.clone())
        }
        other => panic!("unexpected command: {other:?}"),
    };

    // Stale revision must be rejected
    let stale_err = apply(
        &plan,
        &mut state,
        Event::ResolveWait {
            wait_id: wait_id.clone(),
            decision: WaitDecision::Approve,
            expected_subject_digest: subject_digest.clone(),
            expected_revision: 2,
            actor: "sup-1".into(),
        },
        2_000,
    )
    .unwrap_err();
    assert!(matches!(stale_err, TransitionError::StaleSubject { .. }));

    // Valid approval
    apply(
        &plan,
        &mut state,
        Event::ResolveWait {
            wait_id: wait_id.clone(),
            decision: WaitDecision::Approve,
            expected_subject_digest: subject_digest.clone(),
            expected_revision: 1,
            actor: "sup-1".into(),
        },
        2_100,
    )
    .unwrap();
    assert_eq!(state.waits[&wait_id].status, WaitStatus::Approved);
    assert_eq!(state.steps["record"].status, StepStatus::Ready);

    // Duplicate click must conflict
    let dup_err = apply(
        &plan,
        &mut state,
        Event::ResolveWait {
            wait_id,
            decision: WaitDecision::Approve,
            expected_subject_digest: subject_digest,
            expected_revision: 1,
            actor: "sup-1".into(),
        },
        2_150,
    )
    .unwrap_err();
    assert!(matches!(dup_err, TransitionError::WaitConflict(_)));

    // Claim and complete record command
    let cmds = apply(
        &plan,
        &mut state,
        Event::Claim {
            step_id: "record".into(),
            worker_id: "w1".into(),
            lease_ms: 10_000,
        },
        2_200,
    )
    .unwrap();
    let (fence2, record_input) = match &cmds[0] {
        TransitionCommand::DispatchAction {
            fencing_token,
            input,
            ..
        } => (*fencing_token, input.clone()),
        other => panic!("unexpected command: {other:?}"),
    };
    assert_eq!(record_input["command"], "record_category");
    assert_eq!(record_input["category"], "billing");

    let cmds = apply(
        &plan,
        &mut state,
        Event::Complete {
            step_id: "record".into(),
            fencing_token: fence2,
            output: json!({ "command": "record_category", "applied": true }),
        },
        2_300,
    )
    .unwrap();
    assert_eq!(state.status, RunStatus::Succeeded);
    assert_eq!(state.outcome.as_deref(), Some("recorded"));
    assert!(matches!(
        &cmds[0],
        TransitionCommand::RunCompleted {
            status: RunStatus::Succeeded,
            outcome: Some(o),
        } if o == "recorded"
    ));
}

#[test]
fn triage_rejected_and_expired_timeout_race() {
    let ir = support_triage_core_ir();
    let plan = triage_yaml_plan(&ir);
    let input = json!({ "id": "t1", "revision": 1 });

    // Rejected path
    let mut s_rej = RunState::new(&plan, "run-rej", input.clone(), 1);
    apply(&plan, &mut s_rej, Event::Start, 0).unwrap();
    let c = apply(
        &plan,
        &mut s_rej,
        Event::Claim {
            step_id: "classify".into(),
            worker_id: "w".into(),
            lease_ms: 5_000,
        },
        10,
    )
    .unwrap();
    let f = match &c[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    let c = apply(
        &plan,
        &mut s_rej,
        Event::Complete {
            step_id: "classify".into(),
            fencing_token: f,
            output: json!({ "category": "bug" }),
        },
        20,
    )
    .unwrap();
    let (wid, dig) = match &c[0] {
        TransitionCommand::AwaitApproval {
            wait_id,
            subject_digest,
            ..
        } => (wait_id.clone(), subject_digest.clone()),
        _ => panic!(),
    };
    apply(
        &plan,
        &mut s_rej,
        Event::ResolveWait {
            wait_id: wid,
            decision: WaitDecision::Reject,
            expected_subject_digest: dig,
            expected_revision: 1,
            actor: "sup".into(),
        },
        30,
    )
    .unwrap();
    assert_eq!(s_rej.outcome.as_deref(), Some("revision_requested"));

    // Timeout wins race against late approval
    let mut s_exp = RunState::new(&plan, "run-exp", input, 1);
    apply(&plan, &mut s_exp, Event::Start, 0).unwrap();
    let c = apply(
        &plan,
        &mut s_exp,
        Event::Claim {
            step_id: "classify".into(),
            worker_id: "w".into(),
            lease_ms: 5_000,
        },
        10,
    )
    .unwrap();
    let f = match &c[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    let c = apply(
        &plan,
        &mut s_exp,
        Event::Complete {
            step_id: "classify".into(),
            fencing_token: f,
            output: json!({ "category": "bug" }),
        },
        20,
    )
    .unwrap();
    let (wid, dig, deadline) = match &c[0] {
        TransitionCommand::AwaitApproval {
            wait_id,
            subject_digest,
            deadline_ms,
            ..
        } => (wait_id.clone(), subject_digest.clone(), *deadline_ms),
        _ => panic!(),
    };
    apply(&plan, &mut s_exp, Event::Tick, deadline).unwrap();
    assert_eq!(s_exp.outcome.as_deref(), Some("escalation_required"));
    assert_eq!(s_exp.waits[&wid].status, WaitStatus::Expired);
    let err = apply(
        &plan,
        &mut s_exp,
        Event::ResolveWait {
            wait_id: wid,
            decision: WaitDecision::Approve,
            expected_subject_digest: dig,
            expected_revision: 1,
            actor: "sup".into(),
        },
        deadline + 1,
    )
    .unwrap_err();
    assert!(matches!(err, TransitionError::WaitConflict(_)));
}

#[test]
fn stale_worker_retries_uncertain_fork_join_and_cancel() {
    let ir = support_triage_core_ir();
    let catalog = OperationCatalog::with_builtins();

    // Retry + stale fence + uncertain
    let retry_plan = FlowBuilder::manual("retry_demo", 1, "payload")
        .step_with_retry(
            "classify",
            "ai.classify@1.0.0",
            [("binding", json!("b"))],
            "done",
            Some(RetryPolicy {
                max_attempts: 2,
                initial_backoff_ms: 500,
                max_backoff_ms: 2_000,
            }),
            None,
        )
        .end("done", "ok")
        .finish(&ir, &catalog)
        .unwrap();

    let mut s = RunState::new(&retry_plan, "r1", json!({}), 1);
    apply(&retry_plan, &mut s, Event::Start, 0).unwrap();
    let c1 = apply(
        &retry_plan,
        &mut s,
        Event::Claim {
            step_id: "classify".into(),
            worker_id: "w1".into(),
            lease_ms: 100,
        },
        10,
    )
    .unwrap();
    let f1 = match &c1[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    // Lease expires at 110 -> tick requeues
    apply(&retry_plan, &mut s, Event::Tick, 120).unwrap();
    assert_eq!(s.steps["classify"].status, StepStatus::Ready);
    // Worker w2 reclaims with higher fence
    let c2 = apply(
        &retry_plan,
        &mut s,
        Event::Claim {
            step_id: "classify".into(),
            worker_id: "w2".into(),
            lease_ms: 1000,
        },
        130,
    )
    .unwrap();
    let f2 = match &c2[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    assert!(f2 > f1);
    // Stale worker w1 fails to commit
    assert!(matches!(
        apply(
            &retry_plan,
            &mut s,
            Event::Complete {
                step_id: "classify".into(),
                fencing_token: f1,
                output: json!({ "category": "old" }),
            },
            140,
        ),
        Err(TransitionError::StaleFence { .. })
    ));
    // Uncertain outcome parks run in NeedsAttention
    let u = apply(
        &retry_plan,
        &mut s,
        Event::Fail {
            step_id: "classify".into(),
            fencing_token: f2,
            error: StepError::new(ErrorClass::UncertainOutcome, "net_drop", "lost ack"),
        },
        150,
    )
    .unwrap();
    assert_eq!(s.status, RunStatus::NeedsAttention);
    assert_eq!(s.steps["classify"].status, StepStatus::Uncertain);
    assert!(matches!(
        &u[0],
        TransitionCommand::NeedsReconciliation { .. }
    ));

    // Fork / Join releases successor exactly once
    let fj_plan = FlowBuilder::manual("fj_demo", 1, "doc")
        .fork("split", vec!["tech".into(), "comm".into()], "barrier")
        .step(
            "tech",
            "ai.classify@1.0.0",
            [("binding", json!("tech"))],
            "barrier",
        )
        .step(
            "comm",
            "ai.classify@1.0.0",
            [("binding", json!("comm"))],
            "barrier",
        )
        .join("barrier", vec!["tech".into(), "comm".into()], "done")
        .end("done", "complete")
        .finish(&ir, &catalog)
        .unwrap();

    let mut fj = RunState::new(&fj_plan, "fj-1", json!({}), 1);
    apply(&fj_plan, &mut fj, Event::Start, 0).unwrap();
    assert_eq!(fj.steps["tech"].status, StepStatus::Ready);
    assert_eq!(fj.steps["comm"].status, StepStatus::Ready);
    assert_eq!(fj.steps["done"].status, StepStatus::Blocked);

    let ct = apply(
        &fj_plan,
        &mut fj,
        Event::Claim {
            step_id: "tech".into(),
            worker_id: "w".into(),
            lease_ms: 1000,
        },
        1,
    )
    .unwrap();
    let ft = match &ct[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    apply(
        &fj_plan,
        &mut fj,
        Event::Complete {
            step_id: "tech".into(),
            fencing_token: ft,
            output: json!({ "category": "pass" }),
        },
        2,
    )
    .unwrap();
    // Only one branch done -> still blocked
    assert_eq!(fj.status, RunStatus::Running);
    assert_eq!(fj.outcome, None);

    let cc = apply(
        &fj_plan,
        &mut fj,
        Event::Claim {
            step_id: "comm".into(),
            worker_id: "w".into(),
            lease_ms: 1000,
        },
        3,
    )
    .unwrap();
    let fc = match &cc[0] {
        TransitionCommand::DispatchAction { fencing_token, .. } => *fencing_token,
        _ => panic!(),
    };
    apply(
        &fj_plan,
        &mut fj,
        Event::Complete {
            step_id: "comm".into(),
            fencing_token: fc,
            output: json!({ "category": "pass" }),
        },
        4,
    )
    .unwrap();
    assert_eq!(fj.status, RunStatus::Succeeded);
    assert_eq!(fj.outcome.as_deref(), Some("complete"));

    // Cancellation stops scheduling
    let mut canc = RunState::new(&fj_plan, "fj-2", json!({}), 1);
    apply(&fj_plan, &mut canc, Event::Start, 0).unwrap();
    apply(
        &fj_plan,
        &mut canc,
        Event::Cancel {
            actor: "admin".into(),
            reason: "withdrawn".into(),
        },
        1,
    )
    .unwrap();
    assert_eq!(canc.status, RunStatus::Cancelled);
    assert!(
        apply(
            &fj_plan,
            &mut canc,
            Event::Claim {
                step_id: "tech".into(),
                worker_id: "w".into(),
                lease_ms: 1000,
            },
            2,
        )
        .is_err()
    );
}

#[test]
fn validation_rejects_invalid_graphs_and_d1_only_apps() {
    let ir = support_triage_core_ir();
    let catalog = OperationCatalog::with_builtins();

    let diag_codes = |yaml: &str, target_ir: &Ir| -> BTreeSet<&'static str> {
        let (_, diags) = compile_sources(
            &[FlowSourceFile {
                path: "flows/bad.yaml".into(),
                text: yaml.into(),
            }],
            target_ir,
            &catalog,
        );
        diags.into_iter().map(|d| d.code).collect()
    };

    // Unknown operation
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: a
steps:
  a: { uses: missing.op@9.9.9, next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("unknown_operation"), "{codes:?}");

    // Unknown command
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: a
steps:
  a: { uses: core.command@1.0.0, with: { command: no_such_cmd }, next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("unknown_command"), "{codes:?}");

    // Cycle + no terminal path
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: a
steps:
  a: { uses: ai.classify@1.0.0, with: { binding: x }, next: b }
  b: { uses: ai.classify@1.0.0, with: { binding: x }, next: a }
"#,
        &ir,
    );
    assert!(codes.contains("flow_cycle"), "{codes:?}");

    // Unreachable step
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: end_ok
steps:
  orphan: { uses: ai.classify@1.0.0, with: { binding: x }, next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("unreachable_step"), "{codes:?}");

    // Unknown step target
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: a
steps:
  a: { uses: ai.classify@1.0.0, with: { binding: x }, next: ghost }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("unknown_step"), "{codes:?}");

    // Invalid forward selector
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: a
steps:
  a: { uses: ai.classify@1.0.0, with: { ref: "$steps.b.output.category" }, next: b }
  b: { uses: ai.classify@1.0.0, with: { binding: x }, next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("invalid_selector"), "{codes:?}");

    // D1-only app rejected
    let mut d1_ir = ir.clone();
    d1_ir.app.drivers = vec!["d1".into()];
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: end_ok
steps:
  end_ok: { kind: end, outcome: ok }
"#,
        &d1_ir,
    );
    assert!(codes.contains("unsupported_driver"), "{codes:?}");
}

#[test]
fn rejects_invalid_fork_join_topologies() {
    let ir = support_triage_core_ir();
    let diag_codes = |yaml: &str, ir: &Ir| -> std::collections::BTreeSet<String> {
        let (_, diags) = compile_sources(
            &[FlowSourceFile {
                path: "flows/bad.yaml".into(),
                text: yaml.into(),
            }],
            ir,
            &OperationCatalog::with_builtins(),
        );
        diags.into_iter().map(|d| d.code.to_string()).collect()
    };

    // (a) Cross-branch shared step before join
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: f
steps:
  f: { kind: fork, branches: [a, b], join: j }
  a: { uses: ai.classify@1.0.0, with: { binding: x }, next: shared }
  b: { uses: ai.classify@1.0.0, with: { binding: x }, next: shared }
  shared: { uses: ai.classify@1.0.0, with: { binding: x }, next: j }
  j: { kind: join, branches: [a, b], next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("invalid_fork_join"), "{codes:?}");

    // (b) Branch with no path to join
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: f
steps:
  f: { kind: fork, branches: [a, b], join: j }
  a: { uses: ai.classify@1.0.0, with: { binding: x }, next: j }
  b: { uses: ai.classify@1.0.0, with: { binding: x }, next: early_end }
  early_end: { kind: end, outcome: escaped }
  j: { kind: join, branches: [a, b], next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("invalid_fork_join"), "{codes:?}");

    // (c) Orphan join with no fork
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: j
steps:
  j: { kind: join, branches: [a, b], next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("invalid_fork_join"), "{codes:?}");

    // (d) Branch escaping to `end` while another path reaches join
    let codes = diag_codes(
        r#"
flow_version: 1
name: bad
revision: 1
trigger: { kind: manual, input: x }
start: f
steps:
  f: { kind: fork, branches: [a, b], join: j }
  a: { uses: ai.classify@1.0.0, with: { binding: x }, next: j }
  b:
    kind: switch
    value: "$input.mode"
    cases:
      - { equals: join_it, next: j }
    default: early_end
  early_end: { kind: end, outcome: escaped }
  j: { kind: join, branches: [a, b], next: end_ok }
  end_ok: { kind: end, outcome: ok }
"#,
        &ir,
    );
    assert!(codes.contains("invalid_fork_join"), "{codes:?}");
}
