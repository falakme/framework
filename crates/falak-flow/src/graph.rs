//! Graph rendering helpers (Mermaid flowchart output).

use crate::plan::{FlowPlan, StepKind};

/// Render a compiled [`FlowPlan`] as a deterministic Mermaid `flowchart TD` diagram.
pub fn to_mermaid(plan: &FlowPlan) -> String {
    let mut out = String::new();
    out.push_str("flowchart TD\n");

    let start_label = format!("start: {}", plan.name);
    out.push_str(&format!("  __start([\"{}\"])\n", escape(&start_label)));

    for (id, step) in &plan.steps {
        let shape = match &step.kind {
            StepKind::Action { uses, .. } => {
                format!("  {id}[\"{}\"]\n", escape(&format!("{id}: {uses}")))
            }
            StepKind::Approval { role, .. } => {
                format!(
                    "  {id}{{\"{}\"}}\n",
                    escape(&format!("{id} (role: {role})"))
                )
            }
            StepKind::Switch { value, .. } => {
                format!("  {id}{{\"{}\"}}\n", escape(&format!("{id}: {value}")))
            }
            StepKind::Fork { .. } => {
                format!("  {id}[[\"{}\"]]\n", escape(&format!("{id} (fork)")))
            }
            StepKind::Join { .. } => {
                format!("  {id}[[\"{}\"]]\n", escape(&format!("{id} (join)")))
            }
            StepKind::Wait { .. } => {
                format!("  {id}[\"{}\"]\n", escape(&format!("{id} (wait)")))
            }
            StepKind::Delay { seconds, .. } => {
                format!(
                    "  {id}[\"{}\"]\n",
                    escape(&format!("{id} (delay {seconds}s)"))
                )
            }
            StepKind::Transform { .. } => {
                format!("  {id}[\"{}\"]\n", escape(&format!("{id} (transform)")))
            }
            StepKind::Map { uses, .. } => {
                format!("  {id}[[\"{}\"]]\n", escape(&format!("{id} (map: {uses})")))
            }
            StepKind::Subflow { flow, .. } => {
                format!(
                    "  {id}[[\"{}\"]]\n",
                    escape(&format!("{id} (subflow: {flow})"))
                )
            }
            StepKind::End { outcome } => {
                format!("  {id}([\"{}\"])\n", escape(&format!("{id}: {outcome}")))
            }
        };
        out.push_str(&shape);
    }

    out.push_str(&format!("  __start --> {}\n", plan.start));
    for (id, step) in &plan.steps {
        match &step.kind {
            StepKind::Action {
                next,
                on_error,
                compensate,
                ..
            } => {
                out.push_str(&format!("  {id} --> {next}\n"));
                if let Some(err_t) = on_error {
                    out.push_str(&format!("  {id} -->|\"on_error\"| {err_t}\n"));
                }
                if let Some(comp_t) = compensate {
                    out.push_str(&format!("  {id} -->|\"compensate\"| {comp_t}\n"));
                }
            }
            StepKind::Approval { routes, .. } => {
                out.push_str(&format!("  {id} -->|\"approved\"| {}\n", routes.approved));
                out.push_str(&format!("  {id} -->|\"rejected\"| {}\n", routes.rejected));
                out.push_str(&format!("  {id} -->|\"expired\"| {}\n", routes.expired));
            }
            StepKind::Switch { cases, default, .. } => {
                for c in cases {
                    let lbl = c.equals.to_string();
                    out.push_str(&format!("  {id} -->|\"{}\"| {}\n", escape(&lbl), c.next));
                }
                out.push_str(&format!("  {id} -->|\"default\"| {default}\n"));
            }
            StepKind::Fork { branches, .. } => {
                for b in branches {
                    out.push_str(&format!("  {id} --> {b}\n"));
                }
            }
            StepKind::Join { next, .. } => {
                out.push_str(&format!("  {id} --> {next}\n"));
            }
            StepKind::Wait {
                on_signal,
                on_timeout,
                ..
            } => {
                if let Some(sig) = on_signal {
                    out.push_str(&format!("  {id} -->|\"signal\"| {sig}\n"));
                }
                out.push_str(&format!("  {id} -->|\"timeout\"| {on_timeout}\n"));
            }
            StepKind::Delay { next, .. }
            | StepKind::Transform { next, .. }
            | StepKind::Map { next, .. }
            | StepKind::Subflow { next, .. } => {
                out.push_str(&format!("  {id} --> {next}\n"));
            }
            StepKind::End { .. } => {}
        }
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('"', "'")
}
