//! Shared validation compiling a [`FlowAst`] (from YAML or Rust builder) into a canonical [`FlowPlan`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use falak_contracts::ir::Ir;
use falak_core::diagnostics::{Diagnostic, Position, has_errors};
use serde_json::Value as JsonValue;

use crate::{
    catalog::OperationCatalog,
    plan::{
        FLOW_VERSION, FlowPlan, MAX_MAP_ITEMS, MAX_STEPS, ResolvedOperation, StepKind, Trigger,
    },
    yaml::{FlowAst, FlowSourceFile, parse_flow_file},
};

/// Compile all `flows/*.yaml` source files against a compiled Core [`Ir`] and [`OperationCatalog`].
pub fn compile_sources(
    files: &[FlowSourceFile],
    ir: &Ir,
    catalog: &OperationCatalog,
) -> (Vec<FlowPlan>, Vec<Diagnostic>) {
    let mut plans = Vec::new();
    let mut diags = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for file in files {
        let (ast, parse_diags) = parse_flow_file(file);
        diags.extend(parse_diags);
        let Some(ast) = ast else {
            continue;
        };
        if !seen_names.insert(ast.name.clone()) {
            diags.push(Diagnostic::error(
                "duplicate_flow",
                &file.path,
                ast.positions.name,
                format!("duplicate flow `{}`", ast.name),
            ));
            continue;
        }
        let (plan, val_diags) = compile_flow(&ast, ir, catalog);
        diags.extend(val_diags);
        if let Some(plan) = plan {
            plans.push(plan);
        }
    }

    plans.sort_by(|a, b| a.name.cmp(&b.name));
    if has_errors(&diags) {
        return (Vec::new(), diags);
    }
    (plans, diags)
}

/// Validate a [`FlowAst`] against Core IR and the operation catalog, emitting a hashed [`FlowPlan`].
pub fn compile_flow(
    ast: &FlowAst,
    ir: &Ir,
    catalog: &OperationCatalog,
) -> (Option<FlowPlan>, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let file = &ast.positions.file;

    // 1. Driver compatibility: Flow requires at least one native driver (sqlite or postgres).
    let has_native = ir
        .app
        .drivers
        .iter()
        .any(|d| d == "sqlite" || d == "postgres");
    if !has_native {
        diags.push(
            Diagnostic::error(
                "unsupported_driver",
                file,
                Position { line: 1, column: 1 },
                format!(
                    "flow `{}` requires a native driver (`sqlite` or `postgres`); app declares [{}]",
                    ast.name,
                    ir.app.drivers.join(", ")
                ),
            )
            .with_suggestion("add `sqlite` or `postgres` to `drivers` in `app.yaml`"),
        );
    }

    // 2. Flow version and revision check.
    if ast.flow_version != FLOW_VERSION {
        diags.push(Diagnostic::error(
            "unsupported_flow_version",
            file,
            Position { line: 1, column: 1 },
            format!(
                "flow_version {} is not supported (expected {FLOW_VERSION})",
                ast.flow_version
            ),
        ));
    }
    if ast.revision == 0 {
        diags.push(Diagnostic::error(
            "invalid_value",
            file,
            Position { line: 1, column: 1 },
            "flow revision must be >= 1",
        ));
    }

    // 3. Trigger cross-checks against Core IR.
    if let Trigger::Event { event } = &ast.trigger {
        let known_publish = ir.events.iter().any(|e| &e.name == event);
        let known_sub = ir.subscriptions.iter().any(|s| &s.event == event);
        if !known_publish && !known_sub {
            diags.push(
                Diagnostic::error(
                    "unknown_event",
                    file,
                    ast.positions.trigger,
                    format!("trigger references unknown event `{event}`"),
                )
                .with_suggestion(
                    "declare the event under `events/` or match a compiled event name",
                ),
            );
        }
    }

    if ast.steps.len() > MAX_STEPS {
        diags.push(Diagnostic::error(
            "too_many_steps",
            file,
            Position { line: 1, column: 1 },
            format!(
                "flow `{}` declares {} steps, exceeding MAX_STEPS ({MAX_STEPS})",
                ast.name,
                ast.steps.len()
            ),
        ));
    }

    // 4. Start step existence.
    if !ast.steps.contains_key(&ast.start) {
        diags.push(Diagnostic::error(
            "unknown_step",
            file,
            ast.positions.start,
            format!("start step `{}` does not exist in `steps`", ast.start),
        ));
    }

    // 5. Outgoing edges, operation resolution, timeouts, fork/join symmetry and Core IR refs.
    let mut operations: BTreeMap<String, ResolvedOperation> = BTreeMap::new();
    for (id, step) in &ast.steps {
        let step_pos = ast
            .positions
            .steps
            .get(id)
            .copied()
            .unwrap_or(Position { line: 1, column: 1 });

        for target in outgoing_edges(&step.kind) {
            if !ast.steps.contains_key(target) {
                diags.push(Diagnostic::error(
                    "unknown_step",
                    file,
                    step_pos,
                    format!("step `{id}` references unknown step `{target}`"),
                ));
            }
        }

        match &step.kind {
            StepKind::Action {
                uses,
                with,
                timeout_seconds,
                ..
            } => {
                let uses_pos = ast.positions.uses.get(id).copied().unwrap_or(step_pos);
                match catalog.get(uses) {
                    Some(desc) => {
                        if let Some(t) = timeout_seconds
                            && *t > desc.max_timeout_seconds
                        {
                            let t_pos = ast.positions.timeouts.get(id).copied().unwrap_or(step_pos);
                            diags.push(Diagnostic::error(
                                "out_of_range",
                                file,
                                t_pos,
                                format!(
                                    "step `{id}` timeout ({t}s) exceeds `{uses}` max_timeout_seconds ({}s)",
                                    desc.max_timeout_seconds
                                ),
                            ));
                        }
                        operations
                            .entry(desc.id())
                            .or_insert_with(|| ResolvedOperation::from(desc));
                    }
                    None => {
                        diags.push(
                            Diagnostic::error(
                                "unknown_operation",
                                file,
                                uses_pos,
                                format!("step `{id}` references unknown operation `{uses}`"),
                            )
                            .with_suggestion(format!(
                                "available operations: {}",
                                catalog.ids().join(", ")
                            )),
                        );
                    }
                }

                // Core IR cross-checks.
                if uses == "core.command@1.0.0" {
                    match with.get("command").and_then(JsonValue::as_str) {
                        Some(cmd) => {
                            if !ir.commands.iter().any(|c| c.name == cmd) {
                                let pos = ast
                                    .positions
                                    .with_entries
                                    .get(&(id.clone(), "command".into()))
                                    .copied()
                                    .unwrap_or(step_pos);
                                diags.push(
                                    Diagnostic::error(
                                        "unknown_command",
                                        file,
                                        pos,
                                        format!(
                                            "step `{id}` references unknown Core command `{cmd}`"
                                        ),
                                    )
                                    .with_suggestion("declare the command in `commands/`"),
                                );
                            }
                        }
                        None => {
                            diags.push(Diagnostic::error(
                                "missing_input",
                                file,
                                step_pos,
                                format!(
                                    "step `{id}` using `core.command@1.0.0` requires `with.command` as a string"
                                ),
                            ));
                        }
                    }
                }
                if uses == "documents.extract@1.0.0"
                    && let Some(job) = with.get("job").and_then(JsonValue::as_str)
                    && !ir.jobs.iter().any(|j| j.name == job)
                {
                    let pos = ast
                        .positions
                        .with_entries
                        .get(&(id.clone(), "job".into()))
                        .copied()
                        .unwrap_or(step_pos);
                    diags.push(Diagnostic::error(
                        "unknown_job",
                        file,
                        pos,
                        format!("step `{id}` references unknown Core job `{job}`"),
                    ));
                }
            }
            StepKind::Approval {
                timeout_seconds, ..
            }
            | StepKind::Wait {
                timeout_seconds, ..
            } => {
                if *timeout_seconds == 0 {
                    diags.push(Diagnostic::error(
                        "out_of_range",
                        file,
                        step_pos,
                        format!("step `{id}` timeout_seconds must be >= 1"),
                    ));
                }
            }
            StepKind::Fork { branches, join } => {
                if branches.len() < 2 {
                    diags.push(Diagnostic::error(
                        "invalid_fork_join",
                        file,
                        step_pos,
                        format!("fork step `{id}` must declare at least 2 branches"),
                    ));
                }
                if let Some(join_step) = ast.steps.get(join) {
                    match &join_step.kind {
                        StepKind::Join {
                            branches: join_branches,
                            ..
                        } => {
                            let fork_set: BTreeSet<&str> =
                                branches.iter().map(String::as_str).collect();
                            let join_set: BTreeSet<&str> =
                                join_branches.iter().map(String::as_str).collect();
                            if fork_set != join_set {
                                diags.push(Diagnostic::error(
                                    "invalid_fork_join",
                                    file,
                                    step_pos,
                                    format!(
                                        "fork `{id}` branches do not match join `{join}` branches"
                                    ),
                                ));
                            }
                        }
                        _ => {
                            diags.push(Diagnostic::error(
                                "invalid_fork_join",
                                file,
                                step_pos,
                                format!("fork `{id}` target `{join}` is not a `join` step"),
                            ));
                        }
                    }
                }
            }
            StepKind::Join { branches, .. } => {
                if branches.len() < 2 {
                    diags.push(Diagnostic::error(
                        "invalid_fork_join",
                        file,
                        step_pos,
                        format!("join step `{id}` must declare at least 2 branches"),
                    ));
                }
            }
            StepKind::Switch { cases, .. } => {
                if cases.is_empty() {
                    diags.push(Diagnostic::error(
                        "empty_list",
                        file,
                        step_pos,
                        format!("switch step `{id}` must have at least one case"),
                    ));
                }
            }
            StepKind::Delay { seconds, .. } => {
                if *seconds == 0 {
                    diags.push(Diagnostic::error(
                        "out_of_range",
                        file,
                        step_pos,
                        format!("delay step `{id}` seconds must be >= 1"),
                    ));
                }
            }
            StepKind::Map {
                uses, max_items, ..
            } => {
                if *max_items == 0 || *max_items > MAX_MAP_ITEMS {
                    diags.push(Diagnostic::error(
                        "out_of_range",
                        file,
                        step_pos,
                        format!(
                            "map step `{id}` max_items ({max_items}) must be between 1 and {MAX_MAP_ITEMS}"
                        ),
                    ));
                }
                if catalog.get(uses).is_none() {
                    diags.push(Diagnostic::error(
                        "unknown_operation",
                        file,
                        step_pos,
                        format!("map step `{id}` references unknown operation `{uses}`"),
                    ));
                } else if let Some(desc) = catalog.get(uses) {
                    operations
                        .entry(desc.id())
                        .or_insert_with(|| ResolvedOperation::from(desc));
                }
            }
            StepKind::Transform { .. } | StepKind::Subflow { .. } | StepKind::End { .. } => {}
        }
    }

    // 6. Reachability from `start`.
    if ast.steps.contains_key(&ast.start) {
        let reachable = compute_reachable(ast);
        for id in ast.steps.keys() {
            if !reachable.contains(id) {
                let pos = ast
                    .positions
                    .steps
                    .get(id)
                    .copied()
                    .unwrap_or(Position { line: 1, column: 1 });
                diags.push(Diagnostic::error(
                    "unreachable_step",
                    file,
                    pos,
                    format!("step `{id}` is not reachable from `{}`", ast.start),
                ));
            }
        }
    }

    // 7. Acyclicity (DFS 3-color cycle detection).
    if let Some(cycle_step) = find_cycle(ast) {
        let pos = ast
            .positions
            .steps
            .get(&cycle_step)
            .copied()
            .unwrap_or(Position { line: 1, column: 1 });
        diags.push(
            Diagnostic::error(
                "flow_cycle",
                file,
                pos,
                format!(
                    "flow `{}` contains an implicit cycle involving step `{cycle_step}`",
                    ast.name
                ),
            )
            .with_suggestion("implicit cycles are not supported in Flow v1 preview"),
        );
    }

    // 8. Every step must be able to reach an `end` step (reverse reachability).
    let can_end = compute_can_reach_end(ast);
    for id in ast.steps.keys() {
        if !can_end.contains(id) {
            let pos = ast
                .positions
                .steps
                .get(id)
                .copied()
                .unwrap_or(Position { line: 1, column: 1 });
            diags.push(Diagnostic::error(
                "no_terminal_path",
                file,
                pos,
                format!("step `{id}` has no path to an `end` step"),
            ));
        }
    }

    // 8b. Rigorous fork/join scope validation (multi-step, conditional, nested, disjointness).
    validate_fork_join_scopes(ast, file, &mut diags);

    // 9. Typed selector validation (syntax + strictly preceding step check).
    let ancestors = compute_ancestors(ast);
    for (id, step) in &ast.steps {
        let step_pos = ast
            .positions
            .steps
            .get(id)
            .copied()
            .unwrap_or(Position { line: 1, column: 1 });
        let step_ancestors = ancestors.get(id);
        match &step.kind {
            StepKind::Action { with, .. } => {
                for (k, v) in with {
                    let pos = ast
                        .positions
                        .with_entries
                        .get(&(id.clone(), k.clone()))
                        .copied()
                        .unwrap_or(step_pos);
                    validate_json_selectors(v, id, step_ancestors, ast, file, pos, &mut diags);
                }
            }
            StepKind::Approval { subject, .. } => {
                let pos = ast
                    .positions
                    .selectors
                    .get(&(id.clone(), "subject".into()))
                    .copied()
                    .unwrap_or(step_pos);
                validate_selector_str(subject, id, step_ancestors, ast, file, pos, &mut diags);
            }
            StepKind::Switch { value, .. } => {
                let pos = ast
                    .positions
                    .selectors
                    .get(&(id.clone(), "value".into()))
                    .copied()
                    .unwrap_or(step_pos);
                validate_selector_str(value, id, step_ancestors, ast, file, pos, &mut diags);
            }
            StepKind::Wait {
                correlation_key: Some(ck),
                ..
            } if ck.starts_with('$') => {
                let pos = ast
                    .positions
                    .selectors
                    .get(&(id.clone(), "correlation_key".into()))
                    .copied()
                    .unwrap_or(step_pos);
                validate_selector_str(ck, id, step_ancestors, ast, file, pos, &mut diags);
            }
            _ => {}
        }
    }

    if has_errors(&diags) {
        return (None, diags);
    }

    let mut plan = FlowPlan {
        flow_version: ast.flow_version,
        name: ast.name.clone(),
        revision: ast.revision,
        trigger: ast.trigger.clone(),
        start: ast.start.clone(),
        steps: ast.steps.clone(),
        operations,
        core_ir_hash: ir.content_hash.clone(),
        content_hash: String::new(),
    };
    plan.content_hash = plan.compute_hash();
    (Some(plan), diags)
}

fn validate_fork_join_scopes(ast: &FlowAst, file: &str, diags: &mut Vec<Diagnostic>) {
    // Map each join_id -> list of fork_ids pointing to it.
    let mut join_owners: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut forks: Vec<(&str, &[String], &str)> = Vec::new();
    for (id, step) in &ast.steps {
        if let StepKind::Fork { branches, join } = &step.kind {
            if ast
                .steps
                .get(join)
                .is_some_and(|s| matches!(s.kind, StepKind::Join { .. }))
            {
                join_owners
                    .entry(join.as_str())
                    .or_default()
                    .push(id.as_str());
                forks.push((id.as_str(), branches.as_slice(), join.as_str()));
            }
        }
    }

    // Every Join must be owned by exactly one Fork.
    for (id, step) in &ast.steps {
        if matches!(step.kind, StepKind::Join { .. }) {
            let pos = ast
                .positions
                .steps
                .get(id)
                .copied()
                .unwrap_or(Position { line: 1, column: 1 });
            match join_owners.get(id.as_str()).map(Vec::as_slice) {
                None | Some([]) => {
                    diags.push(Diagnostic::error(
                        "invalid_fork_join",
                        file,
                        pos,
                        format!("join step `{id}` has no matching `fork` step"),
                    ));
                }
                Some(owners) if owners.len() > 1 => {
                    diags.push(Diagnostic::error(
                        "invalid_fork_join",
                        file,
                        pos,
                        format!(
                            "join step `{id}` is targeted by multiple forks: {}",
                            owners.join(", ")
                        ),
                    ));
                }
                _ => {}
            }
        }
    }

    // For each valid (fork, join) pair, check every branch reaches `join`, does not exit
    // to `end` without joining, and branches are mutually disjoint before `join`.
    for (fork_id, branches, join_id) in forks {
        let fork_pos = ast
            .positions
            .steps
            .get(fork_id)
            .copied()
            .unwrap_or(Position { line: 1, column: 1 });
        let mut node_owner: BTreeMap<String, String> = BTreeMap::new();

        for branch_entry in branches {
            if !ast.steps.contains_key(branch_entry) {
                continue;
            }
            if branch_entry == join_id {
                diags.push(Diagnostic::error(
                    "invalid_fork_join",
                    file,
                    fork_pos,
                    format!(
                        "fork `{fork_id}` branch `{branch_entry}` points directly to join `{join_id}`"
                    ),
                ));
                continue;
            }

            let mut visited: BTreeSet<String> = BTreeSet::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            let mut reached_join = false;
            let mut escaped_to_end: Option<String> = None;
            visited.insert(branch_entry.clone());
            queue.push_back(branch_entry.clone());

            while let Some(cur) = queue.pop_front() {
                if let Some(prev_branch) = node_owner.get(&cur) {
                    if prev_branch != branch_entry {
                        diags.push(Diagnostic::error(
                            "invalid_fork_join",
                            file,
                            fork_pos,
                            format!(
                                "fork `{fork_id}` branches `{prev_branch}` and `{branch_entry}` share step `{cur}` before join `{join_id}`"
                            ),
                        ));
                    }
                } else {
                    node_owner.insert(cur.clone(), branch_entry.clone());
                }

                let Some(step) = ast.steps.get(&cur) else {
                    continue;
                };
                if matches!(step.kind, StepKind::End { .. }) {
                    escaped_to_end = Some(cur);
                    continue;
                }
                for next in outgoing_edges(&step.kind) {
                    if next == join_id {
                        reached_join = true;
                        continue;
                    }
                    if ast.steps.contains_key(next) && visited.insert(next.to_string()) {
                        queue.push_back(next.to_string());
                    }
                }
            }

            if !reached_join {
                diags.push(Diagnostic::error(
                    "invalid_fork_join",
                    file,
                    fork_pos,
                    format!(
                        "fork `{fork_id}` branch `{branch_entry}` has no path to join `{join_id}`"
                    ),
                ));
            } else if let Some(end_id) = escaped_to_end {
                diags.push(Diagnostic::error(
                    "invalid_fork_join",
                    file,
                    fork_pos,
                    format!(
                        "fork `{fork_id}` branch `{branch_entry}` can reach `end` step `{end_id}` without joining at `{join_id}`"
                    ),
                ));
            }
        }
    }
}

/// Outgoing control-flow target step IDs for a step.
pub(crate) fn outgoing_edges(kind: &StepKind) -> Vec<&str> {
    match kind {
        StepKind::Action {
            next,
            on_error,
            compensate,
            ..
        } => {
            let mut out = vec![next.as_str()];
            if let Some(e) = on_error {
                out.push(e.as_str());
            }
            if let Some(c) = compensate {
                out.push(c.as_str());
            }
            out
        }
        StepKind::Approval { routes, .. } => vec![
            routes.approved.as_str(),
            routes.rejected.as_str(),
            routes.expired.as_str(),
        ],
        StepKind::Switch { cases, default, .. } => {
            let mut out: Vec<&str> = cases.iter().map(|c| c.next.as_str()).collect();
            out.push(default.as_str());
            out
        }
        StepKind::Fork { branches, join } => {
            let mut out: Vec<&str> = branches.iter().map(String::as_str).collect();
            out.push(join.as_str());
            out
        }
        StepKind::Join { next, .. } => vec![next.as_str()],
        StepKind::Wait {
            on_signal,
            on_timeout,
            ..
        } => {
            let mut out = Vec::new();
            if let Some(s) = on_signal {
                out.push(s.as_str());
            }
            out.push(on_timeout.as_str());
            out
        }
        StepKind::Delay { next, .. }
        | StepKind::Transform { next, .. }
        | StepKind::Map { next, .. }
        | StepKind::Subflow { next, .. } => vec![next.as_str()],
        StepKind::End { .. } => Vec::new(),
    }
}

fn compute_reachable(ast: &FlowAst) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(ast.start.clone());
    queue.push_back(ast.start.clone());
    while let Some(cur) = queue.pop_front() {
        let Some(step) = ast.steps.get(&cur) else {
            continue;
        };
        for target in outgoing_edges(&step.kind) {
            if ast.steps.contains_key(target) && visited.insert(target.to_string()) {
                queue.push_back(target.to_string());
            }
        }
    }
    visited
}

fn find_cycle(ast: &FlowAst) -> Option<String> {
    // 0 = unvisited, 1 = visiting, 2 = done
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    fn dfs<'a>(
        node: &'a str,
        ast: &'a FlowAst,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> Option<String> {
        state.insert(node, 1);
        if let Some(step) = ast.steps.get(node) {
            for next in outgoing_edges(&step.kind) {
                if !ast.steps.contains_key(next) {
                    continue;
                }
                match state.get(next).copied().unwrap_or(0) {
                    1 => return Some(next.to_string()),
                    0 => {
                        if let Some(c) = dfs(next, ast, state) {
                            return Some(c);
                        }
                    }
                    _ => {}
                }
            }
        }
        state.insert(node, 2);
        None
    }
    for id in ast.steps.keys() {
        if state.get(id.as_str()).copied().unwrap_or(0) == 0
            && let Some(c) = dfs(id.as_str(), ast, &mut state)
        {
            return Some(c);
        }
    }
    None
}

fn compute_can_reach_end(ast: &FlowAst) -> BTreeSet<String> {
    let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut can_end = BTreeSet::new();
    let mut queue = VecDeque::new();
    for (id, step) in &ast.steps {
        if matches!(step.kind, StepKind::End { .. }) {
            can_end.insert(id.clone());
            queue.push_back(id.as_str());
        }
        for target in outgoing_edges(&step.kind) {
            if ast.steps.contains_key(target) {
                reverse.entry(target).or_default().push(id.as_str());
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(preds) = reverse.get(cur) {
            for pred in preds {
                if can_end.insert((*pred).to_string()) {
                    queue.push_back(*pred);
                }
            }
        }
    }
    can_end
}

fn compute_ancestors(ast: &FlowAst) -> BTreeMap<String, BTreeSet<String>> {
    let mut ancestors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for id in ast.steps.keys() {
        ancestors.insert(id.clone(), BTreeSet::new());
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (id, step) in &ast.steps {
            let mut my_set = ancestors.get(id).cloned().unwrap_or_default();
            my_set.insert(id.clone());
            for next in outgoing_edges(&step.kind) {
                if !ast.steps.contains_key(next) {
                    continue;
                }
                let entry = ancestors.entry(next.to_string()).or_default();
                for a in &my_set {
                    if a != next && entry.insert(a.clone()) {
                        changed = true;
                    }
                }
            }
        }
    }
    ancestors
}

fn validate_json_selectors(
    value: &JsonValue,
    step_id: &str,
    ancestors: Option<&BTreeSet<String>>,
    ast: &FlowAst,
    file: &str,
    pos: Position,
    diags: &mut Vec<Diagnostic>,
) {
    match value {
        JsonValue::String(s) if s.starts_with('$') => {
            validate_selector_str(s, step_id, ancestors, ast, file, pos, diags);
        }
        JsonValue::Array(items) => {
            for item in items {
                validate_json_selectors(item, step_id, ancestors, ast, file, pos, diags);
            }
        }
        JsonValue::Object(map) => {
            for v in map.values() {
                validate_json_selectors(v, step_id, ancestors, ast, file, pos, diags);
            }
        }
        _ => {}
    }
}

/// Parsed typed selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    Input { path: Vec<String> },
    StepOutput { step_id: String, path: Vec<String> },
    Var { path: Vec<String> },
}

/// Parse a `$input[...]`, `$vars[...]` or `$steps.<id>.output[...]` selector.
pub fn parse_selector(raw: &str) -> Result<Selector, String> {
    if raw == "$input" {
        return Ok(Selector::Input { path: Vec::new() });
    }
    if let Some(rest) = raw.strip_prefix("$input.") {
        let segs: Vec<String> = rest.split('.').map(str::to_string).collect();
        if segs.is_empty() || segs.iter().any(|s| !falak_core::reader::is_name(s)) {
            return Err(format!(
                "invalid selector `{raw}`: path segments must be valid names"
            ));
        }
        return Ok(Selector::Input { path: segs });
    }
    if let Some(rest) = raw.strip_prefix("$vars.") {
        let segs: Vec<String> = rest.split('.').map(str::to_string).collect();
        if segs.is_empty() || segs.iter().any(|s| !falak_core::reader::is_name(s)) {
            return Err(format!(
                "invalid selector `{raw}`: path segments must be valid names"
            ));
        }
        return Ok(Selector::Var { path: segs });
    }
    if let Some(rest) = raw.strip_prefix("$steps.") {
        let mut parts = rest.split('.');
        let Some(step_id) = parts.next() else {
            return Err(format!("invalid selector `{raw}`: missing step id"));
        };
        if !falak_core::reader::is_name(step_id) {
            return Err(format!(
                "invalid selector `{raw}`: invalid step id `{step_id}`"
            ));
        }
        if parts.next() != Some("output") {
            return Err(format!(
                "invalid selector `{raw}`: expected `$steps.{step_id}.output`"
            ));
        }
        let path: Vec<String> = parts.map(str::to_string).collect();
        if path.iter().any(|s| !falak_core::reader::is_name(s)) {
            return Err(format!(
                "invalid selector `{raw}`: path segments must be valid names"
            ));
        }
        return Ok(Selector::StepOutput {
            step_id: step_id.to_string(),
            path,
        });
    }
    Err(format!(
        "invalid selector `{raw}`: expected `$input` or `$steps.<id>.output`"
    ))
}

fn validate_selector_str(
    raw: &str,
    step_id: &str,
    ancestors: Option<&BTreeSet<String>>,
    ast: &FlowAst,
    file: &str,
    pos: Position,
    diags: &mut Vec<Diagnostic>,
) {
    match parse_selector(raw) {
        Ok(Selector::Input { .. }) | Ok(Selector::Var { .. }) => {}
        Ok(Selector::StepOutput {
            step_id: ref_step, ..
        }) => {
            if !ast.steps.contains_key(&ref_step) {
                diags.push(Diagnostic::error(
                    "invalid_selector",
                    file,
                    pos,
                    format!(
                        "step `{step_id}` selector `{raw}` references unknown step `{ref_step}`"
                    ),
                ));
            } else if ref_step == step_id {
                diags.push(Diagnostic::error(
                    "invalid_selector",
                    file,
                    pos,
                    format!("step `{step_id}` cannot reference its own output in `{raw}`"),
                ));
            } else if !ancestors.is_some_and(|a| a.contains(&ref_step)) {
                diags.push(Diagnostic::error(
                    "invalid_selector",
                    file,
                    pos,
                    format!(
                        "step `{step_id}` selector `{raw}` references step `{ref_step}` which does not strictly precede it"
                    ),
                ));
            }
        }
        Err(msg) => {
            diags.push(Diagnostic::error("invalid_selector", file, pos, msg));
        }
    }
}
