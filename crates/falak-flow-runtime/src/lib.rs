//! Native durable execution runtime for Falak Flow.
//!
//! Provides SQLite and PostgreSQL [`FlowStore`] adapters, an object-safe
//! [`OperationRegistry`], policy-checked Core command and Office Compute adapters,
//! UTC cron/event triggers, the [`FlowCoordinator`] loop, and the `/flow/v1` router.

pub mod adapters;
pub mod api;
pub mod approval;
pub mod connectors;
pub mod effects;
pub mod registry;
pub mod replay;
pub mod scheduler;
pub mod sdk;
pub mod store;
pub mod triggers;
pub mod wasm_boundary;

#[cfg(feature = "postgres")]
pub use adapters::PostgresFlowStore;
#[cfg(feature = "sqlite")]
pub use adapters::SqliteFlowStore;
pub use adapters::{CoreCommandOperation, OfficeComputeBridge, OfficeJobOperation};
pub use api::{FlowApiState, flow_router, redact_json, redact_json_str};
pub use approval::{DecisionRequest, DecisionResult, PendingTask};
pub use connectors::{
    ConnectorConfig, ConnectorRuntime, ConnectorsConfig, FlowMapOperation, FlowSubflowOperation,
    RateLimiter, register_connectors,
};
pub use effects::{EffectRecord, EffectStatus, ReconciliationOutcome, logical_effect_key};
pub use registry::{
    AiTaskOperation, ClassifyOperation, DocumentExtractOperation, FixtureExtractOperation,
    Operation, OperationRegistry, Registered, StepContext, StepFuture, register_ai_operations,
};
pub use replay::{ReplayMismatch, ReplayReport, replay_historical_run};
pub use scheduler::{FlowCoordinator, SchedulerConfig, SchedulerDiagnosticsSnapshot};
pub use sdk::{DescriptorBuilder, TypedOpAdapter, TypedOperation};
pub use store::{
    AcceptTriggerRequest, AcceptTriggerResult, ArtifactMeta, AtomicCommandOutcome, AuditEventView,
    ClaimedStep, DeploymentSummary, FlowStore, MetricsSnapshot, ModelCallRecord, RunDetail,
    RunSummary, StoreBudgetLedger, StoreError, StoreModelCallSink,
};
pub use triggers::{CronExpr, poll_outbox_events};
pub use wasm_boundary::{
    DisabledWasmHost, SandboxedOperationHost, WasmOperationManifest, WasmResourceLimits,
    validate_wasm_manifest,
};
