//! Typed Rust authoring builder compiling through the exact same pipeline as `flows/*.yaml`.

use std::collections::BTreeMap;

use falak_contracts::ir::Ir;
use falak_core::diagnostics::{Diagnostic, Position};
use serde_json::Value as JsonValue;

use crate::{
    catalog::OperationCatalog,
    plan::{
        ApprovalRoutes, FLOW_VERSION, FlowPlan, FlowStep, RetryPolicy, StepKind, SwitchCase,
        Trigger,
    },
    validate::compile_flow,
    yaml::{FlowAst, FlowPositions},
};

/// Code-first Rust builder for a [`FlowPlan`].
#[derive(Debug, Clone)]
pub struct FlowBuilder {
    name: String,
    revision: u32,
    trigger: Trigger,
    start: Option<String>,
    steps: BTreeMap<String, FlowStep>,
}

impl FlowBuilder {
    pub fn manual(name: impl Into<String>, revision: u32, input: impl Into<String>) -> Self {
        Self::with_trigger(
            name,
            revision,
            Trigger::Manual {
                input: input.into(),
            },
        )
    }

    pub fn event(name: impl Into<String>, revision: u32, event: impl Into<String>) -> Self {
        Self::with_trigger(
            name,
            revision,
            Trigger::Event {
                event: event.into(),
            },
        )
    }

    pub fn schedule(name: impl Into<String>, revision: u32, cron: impl Into<String>) -> Self {
        Self::with_trigger(name, revision, Trigger::Schedule { cron: cron.into() })
    }

    pub fn webhook(name: impl Into<String>, revision: u32, binding: impl Into<String>) -> Self {
        Self::with_trigger(
            name,
            revision,
            Trigger::Webhook {
                binding: binding.into(),
            },
        )
    }

    pub fn with_trigger(name: impl Into<String>, revision: u32, trigger: Trigger) -> Self {
        Self {
            name: name.into(),
            revision,
            trigger,
            start: None,
            steps: BTreeMap::new(),
        }
    }

    /// Explicitly choose the start step (defaults to the first step added).
    pub fn start(mut self, step_id: impl Into<String>) -> Self {
        self.start = Some(step_id.into());
        self
    }

    fn insert_step(mut self, id: String, kind: StepKind) -> Self {
        if self.start.is_none() {
            self.start = Some(id.clone());
        }
        self.steps.insert(id.clone(), FlowStep { id, kind });
        self
    }

    /// Add an action step referencing a registered `name@version` operation.
    pub fn step(
        self,
        id: impl Into<String>,
        uses: impl Into<String>,
        with: impl IntoIterator<Item = (impl Into<String>, JsonValue)>,
        next: impl Into<String>,
    ) -> Self {
        let with_map = with
            .into_iter()
            .map(|(k, v)| (k.into(), v))
            .collect::<BTreeMap<_, _>>();
        self.insert_step(
            id.into(),
            StepKind::Action {
                uses: uses.into(),
                with: with_map,
                next: next.into(),
                retry: None,
                timeout_seconds: None,
                on_error: None,
                compensate: None,
            },
        )
    }

    /// Add an action step with explicit retry policy and optional timeout override.
    pub fn step_with_retry(
        self,
        id: impl Into<String>,
        uses: impl Into<String>,
        with: impl IntoIterator<Item = (impl Into<String>, JsonValue)>,
        next: impl Into<String>,
        retry: Option<RetryPolicy>,
        timeout_seconds: Option<u32>,
    ) -> Self {
        let with_map = with
            .into_iter()
            .map(|(k, v)| (k.into(), v))
            .collect::<BTreeMap<_, _>>();
        self.insert_step(
            id.into(),
            StepKind::Action {
                uses: uses.into(),
                with: with_map,
                next: next.into(),
                retry,
                timeout_seconds,
                on_error: None,
                compensate: None,
            },
        )
    }

    /// Add a human approval gate bound to a typed subject selector and reviewer role.
    pub fn approval(
        self,
        id: impl Into<String>,
        subject: impl Into<String>,
        role: impl Into<String>,
        timeout_seconds: u32,
        routes: ApprovalRoutes,
    ) -> Self {
        self.insert_step(
            id.into(),
            StepKind::Approval {
                subject: subject.into(),
                role: role.into(),
                timeout_seconds,
                routes,
                allow_self_approval: None,
            },
        )
    }

    /// Add a switch branching step.
    pub fn switch(
        self,
        id: impl Into<String>,
        value: impl Into<String>,
        cases: Vec<SwitchCase>,
        default: impl Into<String>,
    ) -> Self {
        self.insert_step(
            id.into(),
            StepKind::Switch {
                value: value.into(),
                cases,
                default: default.into(),
            },
        )
    }

    /// Add a fork step starting parallel branches.
    pub fn fork(
        self,
        id: impl Into<String>,
        branches: Vec<String>,
        join: impl Into<String>,
    ) -> Self {
        self.insert_step(
            id.into(),
            StepKind::Fork {
                branches,
                join: join.into(),
            },
        )
    }

    /// Add a join barrier waiting for all expected branches.
    pub fn join(
        self,
        id: impl Into<String>,
        branches: Vec<String>,
        next: impl Into<String>,
    ) -> Self {
        self.insert_step(
            id.into(),
            StepKind::Join {
                branches,
                next: next.into(),
            },
        )
    }

    /// Add a durable wait step with optional correlation key and deadline.
    pub fn wait(
        self,
        id: impl Into<String>,
        correlation_key: Option<String>,
        timeout_seconds: u32,
        on_signal: Option<String>,
        on_timeout: impl Into<String>,
    ) -> Self {
        self.insert_step(
            id.into(),
            StepKind::Wait {
                correlation_key,
                timeout_seconds,
                on_signal,
                on_timeout: on_timeout.into(),
            },
        )
    }

    /// Add a terminal `end` step with an outcome label.
    pub fn end(self, id: impl Into<String>, outcome: impl Into<String>) -> Self {
        self.insert_step(
            id.into(),
            StepKind::End {
                outcome: outcome.into(),
            },
        )
    }

    /// Validate and compile this flow into a canonical [`FlowPlan`].
    pub fn finish(self, ir: &Ir, catalog: &OperationCatalog) -> Result<FlowPlan, Vec<Diagnostic>> {
        let origin = Position { line: 1, column: 1 };
        let file = format!("builder:{}.rs", self.name);
        let mut step_positions = BTreeMap::new();
        for id in self.steps.keys() {
            step_positions.insert(id.clone(), origin);
        }
        let ast = FlowAst {
            flow_version: FLOW_VERSION,
            name: self.name,
            revision: self.revision,
            trigger: self.trigger,
            start: self.start.unwrap_or_default(),
            steps: self.steps,
            positions: FlowPositions {
                file,
                name: origin,
                trigger: origin,
                start: origin,
                steps: step_positions,
                ..FlowPositions::default()
            },
        };
        let (plan, diags) = compile_flow(&ast, ir, catalog);
        match plan {
            Some(p) => Ok(p),
            None => Err(diags),
        }
    }
}
