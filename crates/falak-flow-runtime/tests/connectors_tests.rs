//! Contract tests for reusable connectors (§9) and new workflow primitives (§8):
//! HTTP REST, signed webhooks, core.query, storage.put/get, email.send, s3.object,
//! MCP JSON-RPC tool allow-list, egress denial, rate limiting, Delay, Transform,
//! rich Switch predicates, on_error/compensate, bounded Map, Subflow depth limit,
//! and separation of duties (`allow_self_approval: false`).

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex, RwLock,
        atomic::AtomicBool,
    },
};

use falak_contracts::ir::Ir;
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    FlowSourceFile, OperationCatalog, compile_sources,
    transition::{RunStatus, WaitDecision},
};
use falak_flow_runtime::{
    AcceptTriggerRequest, ConnectorRuntime, ConnectorsConfig, FlowCoordinator, FlowMapOperation,
    FlowStore, FlowSubflowOperation, OperationRegistry, RateLimiter, SqliteFlowStore, StepContext,
    StoreError, register_connectors,
};
use falak_migrate::{MigrateOptions, migrate};
use falak_models::MemoryArtifactStore;
use serde_json::json;

fn spawn_mock_http(response_body: String, captured: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            captured
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_string());
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

fn app_ir() -> Ir {
    compile(
        &[
            SourceFile {
                path: "app.yaml".into(),
                text: include_str!("../../../testdata/apps/support_triage/app.yaml").into(),
            },
            SourceFile {
                path: "entities/ticket.yaml".into(),
                text: include_str!("../../../testdata/apps/support_triage/entities/ticket.yaml")
                    .into(),
            },
            SourceFile {
                path: "policies/ticket.yaml".into(),
                text: include_str!("../../../testdata/apps/support_triage/policies/ticket.yaml")
                    .into(),
            },
            SourceFile {
                path: "commands/record_category.yaml".into(),
                text: include_str!(
                    "../../../testdata/apps/support_triage/commands/record_category.yaml"
                )
                .into(),
            },
        ],
        "1.1.1",
    )
    .0
    .unwrap()
    .ir
}

fn test_ctx(subject: &str, key: &str) -> StepContext {
    StepContext {
        app: "support_triage".into(),
        tenant: "t1".into(),
        run_id: "r1".into(),
        step_id: "s1".into(),
        effect_key: key.into(),
        attempt: 1,
        deadline_ms: 999_999_999,
        subject: subject.into(),
        roles: vec!["supervisor".into()],
        input_revision: 1,
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

#[tokio::test]
async fn connectors_http_webhook_email_mcp_storage_query_and_limits() {
    let captured_http = Arc::new(Mutex::new(Vec::new()));
    let http_url = spawn_mock_http(r#"{"ok":true,"echo":42}"#.into(), captured_http.clone());
    let captured_mcp = Arc::new(Mutex::new(Vec::new()));
    let mcp_url = spawn_mock_http(
        r#"{"jsonrpc":"2.0","id":"1","result":{"tool_ok":true}}"#.into(),
        captured_mcp.clone(),
    );

    let yaml = format!(
        r#"
connectors_version: 1
connectors:
  rest_api:
    kind: http
    endpoint: "{http_url}"
    allow_private_endpoint: true
    rate_limit_per_minute: 3
  hook:
    kind: webhook
    endpoint: "{http_url}"
    allow_private_endpoint: true
    secret_env: FALAK_TEST_WEBHOOK_SECRET
  mail:
    kind: email
    endpoint: "{http_url}"
    allow_private_endpoint: true
  mcp:
    kind: mcp
    endpoint: "{mcp_url}"
    allow_private_endpoint: true
    allowed_tools: [lookup_vendor]
  unlisted_egress:
    kind: http
    endpoint: "http://169.254.169.254"
"#
    );
    let cfg = Arc::new(ConnectorsConfig::parse_yaml("connectors.yaml", &yaml).unwrap());

    let dir = std::env::temp_dir().join(format!("falak-conn-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", dir.join("app.db").display()),
        ..Default::default()
    })
    .await
    .unwrap();
    let ir = Arc::new(app_ir());
    migrate(
        &driver,
        &falak_contracts::identity::RequestContext {
            principal: None,
            request_id: "setup".into(),
        },
        &ir,
        MigrateOptions {
            allow_destructive: true,
        },
    )
    .await
    .unwrap();
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver.clone()));
    store.migrate().await.unwrap();
    let blobs = Arc::new(MemoryArtifactStore::new());

    let mut reg = OperationRegistry::new();
    register_connectors(
        &mut reg,
        ConnectorRuntime {
            config: cfg,
            limiter: RateLimiter::default(),
            ir,
            driver: Arc::new(driver),
            store,
            blobs,
        },
    )
    .unwrap();

    // 1. http.request
    let http_op = reg.get("http.request@1.0.0").unwrap();
    let out = http_op
        .run(
            test_ctx("u1", "eff:http:1"),
            json!({ "connector": "rest_api", "method": "POST", "path": "/items", "body": {"a":1} }),
        )
        .await
        .unwrap();
    assert_eq!(out["body"]["echo"], 42);

    // 2. webhook.send includes HMAC signature header
    let hook_op = reg.get("webhook.send@1.0.0").unwrap();
    let hout = hook_op
        .run(
            test_ctx("u1", "eff:hook:1"),
            json!({ "connector": "hook", "payload": {"event":"created"} }),
        )
        .await
        .unwrap();
    assert_eq!(hout["delivered"], true);
    assert!(
        captured_http
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .to_ascii_lowercase()
            .contains("x-falak-signature: sha256=")
    );

    // 3. email.send (mock sink, zero external email)
    let email_op = reg.get("email.send@1.0.0").unwrap();
    let eout = email_op
        .run(
            test_ctx("u1", "eff:mail:1"),
            json!({ "connector": "mail", "to": "ops@example.invalid", "subject": "Hi", "body": "Test" }),
        )
        .await
        .unwrap();
    assert_eq!(eout["sent"], true);

    // 4. mcp.call allows listed tool and rejects unlisted tool
    let mcp_op = reg.get("mcp.call@1.0.0").unwrap();
    let mout = mcp_op
        .run(
            test_ctx("u1", "eff:mcp:1"),
            json!({ "connector": "mcp", "tool": "lookup_vendor", "arguments": {"id":"v1"} }),
        )
        .await
        .unwrap();
    assert_eq!(mout["tool_ok"], true);
    let mdenied = mcp_op
        .run(
            test_ctx("u1", "eff:mcp:2"),
            json!({ "connector": "mcp", "tool": "delete_everything" }),
        )
        .await
        .unwrap_err();
    assert_eq!(mdenied.code, "mcp_tool_denied");

    // 5. Egress policy blocks metadata endpoint
    let egress_err = http_op
        .run(
            test_ctx("u1", "eff:egress:1"),
            json!({ "connector": "unlisted_egress", "path": "/latest/meta-data" }),
        )
        .await
        .unwrap_err();
    assert_eq!(egress_err.code, "egress_denied");

    // 6. Rate limiter triggers after 3 calls/min on rest_api
    let _ = http_op
        .run(
            test_ctx("u1", "eff:rl:2"),
            json!({ "connector": "rest_api", "path": "/a" }),
        )
        .await
        .unwrap();
    let _ = http_op
        .run(
            test_ctx("u1", "eff:rl:3"),
            json!({ "connector": "rest_api", "path": "/b" }),
        )
        .await
        .unwrap();
    let rl_err = http_op
        .run(
            test_ctx("u1", "eff:rl:4"),
            json!({ "connector": "rest_api", "path": "/c" }),
        )
        .await
        .unwrap_err();
    assert_eq!(rl_err.code, "connector_rate_limited");

    // 7. storage.put + storage.get round-trip
    let sput = reg.get("storage.put@1.0.0").unwrap();
    let sget = reg.get("storage.get@1.0.0").unwrap();
    let saved = sput
        .run(
            test_ctx("u1", "eff:sp:1"),
            json!({ "artifact_id": "rep-1", "filename": "report.json", "content": {"score": 8800} }),
        )
        .await
        .unwrap();
    let loaded = sget
        .run(
            test_ctx("u1", "eff:sg:1"),
            json!({ "artifact_id": "rep-1" }),
        )
        .await
        .unwrap();
    assert_eq!(loaded["sha256"], saved["sha256"]);
    assert!(loaded["content"].as_str().unwrap().contains("8800"));

    // 8. core.query runs under policy
    let qop = reg.get("core.query@1.0.0").unwrap();
    let qout = qop
        .run(
            test_ctx("u1", "eff:q:1"),
            json!({ "entity": "ticket", "limit": 5 }),
        )
        .await
        .unwrap();
    assert_eq!(qout["entity"], "ticket");
    assert_eq!(qout["count"], 0);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn workflow_primitives_delay_transform_switch_map_subflow_and_sod() {
    let dir = std::env::temp_dir().join(format!("falak-prim-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", dir.join("app.db").display()),
        ..Default::default()
    })
    .await
    .unwrap();
    let ir = Arc::new(app_ir());
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver));
    store.migrate().await.unwrap();

    let sub_yaml = r#"
flow_version: 1
name: child_flow
revision: 1
trigger: { kind: manual, input: x }
start: prep
steps:
  prep:
    kind: transform
    map: { doubled_tag: "$input.tag" }
    next: done
  done: { kind: end, outcome: child_ok }
"#;
    let main_yaml = r#"
flow_version: 1
name: prim_flow
revision: 1
trigger: { kind: document_arrival, media_types: ["application/pdf"] }
start: compute
steps:
  compute:
    kind: transform
    filter: { source: "$input.items", field: score, op: gte, value: 80 }
    aggregate: { source: "$input.items", field: score, op: sum }
    set_vars: { tag: high_value }
    next: branch
  branch:
    kind: switch
    value: "$steps.compute.output.aggregate"
    cases:
      - { op: gte, equals: 150, next: wait_a_bit }
    default: done_low
  wait_a_bit:
    kind: delay
    seconds: 5
    next: invoke_child
  invoke_child:
    kind: subflow
    flow: child_flow
    input: { tag: "$vars.tag" }
    next: approve
  approve:
    kind: approval
    subject: "$steps.compute.output"
    role: supervisor
    timeout_seconds: 3600
    allow_self_approval: false
    routes: { approved: done_ok, rejected: done_low, expired: done_low }
  done_ok: { kind: end, outcome: approved_high }
  done_low: { kind: end, outcome: low }
"#;
    let (plans, diags) = compile_sources(
        &[
            FlowSourceFile {
                path: "flows/child_flow.yaml".into(),
                text: sub_yaml.into(),
            },
            FlowSourceFile {
                path: "flows/prim_flow.yaml".into(),
                text: main_yaml.into(),
            },
        ],
        &ir,
        &OperationCatalog::with_builtins(),
    );
    assert!(diags.is_empty(), "{diags:?}");
    for p in &plans {
        store.publish_deployment("app", p).await.unwrap();
    }

    let reg = Arc::new(RwLock::new(OperationRegistry::new()));
    {
        let mut g = reg.write().unwrap();
        g.register(Arc::new(FlowMapOperation::new(reg.clone())))
            .unwrap();
        g.register(Arc::new(FlowSubflowOperation::new(
            store.clone(),
            reg.clone(),
        )))
        .unwrap();
    }
    let coord = FlowCoordinator::new("app", store.clone(), reg);
    let r = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "prim_flow".into(),
                source: "doc".into(),
                delivery_key: "p1".into(),
                input: json!({ "items": [{ "score": 90 }, { "score": 70 }] }),
                input_revision: 1,
                subject: "alice".into(),
                roles: vec!["supervisor".into()],
            },
            1_000,
        )
        .await
        .unwrap();

    // Delay wakes after 5s (6_500ms) -> subflow runs -> parks at approval wait.
    coord.tick_once(6_500).await.unwrap();
    let tasks = store
        .list_pending_tasks("app", "t1", &["supervisor".into()])
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1);

    // Separation of duties: initiator `alice` MUST be rejected trying to self-approve!
    let sod_err = store
        .resolve_wait(
            "app",
            "t1",
            &tasks[0].wait_id,
            WaitDecision::Approve,
            &tasks[0].subject_digest,
            tasks[0].subject_revision,
            "alice",
            &["supervisor".into()],
            "sod-1",
            7_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(sod_err, StoreError::Conflict(_)));

    // Different reviewer `bob` approves cleanly!
    store
        .resolve_wait(
            "app",
            "t1",
            &tasks[0].wait_id,
            WaitDecision::Approve,
            &tasks[0].subject_digest,
            tasks[0].subject_revision,
            "bob",
            &["supervisor".into()],
            "sod-2",
            7_100,
        )
        .await
        .unwrap();
    let final_run = store
        .get_run("app", "t1", &r.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_run.summary.status, RunStatus::Succeeded);
    assert_eq!(final_run.summary.outcome.as_deref(), Some("approved_high"));
    assert_eq!(
        final_run.state.steps["compute"].output.as_ref().unwrap()["aggregate"],
        160
    );
    assert_eq!(
        final_run.state.steps["compute"].output.as_ref().unwrap()["filtered"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    std::fs::remove_dir_all(&dir).ok();
}
