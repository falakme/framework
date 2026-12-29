//! Portable Falak Flow compiler, graph renderer, lockfile renderer and pure state machine.
//!
//! Performs no I/O, depends on no async runtime or database driver, and builds for
//! `wasm32-unknown-unknown`.

pub mod builder;
pub mod catalog;
pub mod errors;
pub mod graph;
pub mod lock;
pub mod openapi;
pub mod plan;
pub mod transition;
pub mod typescript;
pub mod validate;
pub mod yaml;

pub use builder::FlowBuilder;
pub use catalog::OperationCatalog;
pub use errors::{ErrorClass, StepError};
pub use graph::to_mermaid;
pub use lock::FLOW_LOCK_VERSION;
pub use openapi::generate_openapi;
pub use plan::{
    AggregateSpec, ApprovalRoutes, DataClassification, Descriptor, EffectClass, FLOW_VERSION,
    FilterSpec, FlowPlan, FlowStep, HOST_API_VERSION, MAX_MAP_ITEMS, MAX_OUTPUT_BYTES, MAX_STEPS,
    MAX_SUBFLOW_DEPTH, ResolvedOperation, RetryPolicy, StepKind, SwitchCase, Trigger,
};
pub use transition::{Event, RunState, RunStatus, StepStatus, TransitionCommand, WaitDecision};
pub use typescript::generate_typescript;
pub use validate::{compile_flow, compile_sources};
pub use yaml::{FlowAst, FlowSourceFile, parse_flow_file};
