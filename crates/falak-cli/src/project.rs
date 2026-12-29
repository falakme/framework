//! Find an app's files on disk, compile them, and publish generations atomically.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use falak_core::{
    compile::{Compiled, compile},
    diagnostics::{Diagnostic, Severity, has_errors},
    load::SourceFile,
};

/// Version recorded in `falak.lock`.
pub const FRAMEWORK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Directories whose files are app sources. `workflows`, `events` and `jobs` are
/// reserved: they are read so the compiler can reject anything placed in them.
const SOURCE_DIRS: [&str; 7] = [
    "entities",
    "policies",
    "commands",
    "queries",
    "workflows",
    "events",
    "jobs",
];

/// Read every app source under `dir`. Paths are relative with forward slashes.
/// Hidden files (such as `.gitkeep`) are skipped.
pub fn read_sources(dir: &Path) -> Result<Vec<SourceFile>, String> {
    if !dir.is_dir() {
        return Err(format!("`{}` is not a directory", dir.display()));
    }
    let mut files = Vec::new();
    let app = dir.join("app.yaml");
    if app.is_file() {
        files.push(read_one(&app, "app.yaml".into())?);
    }
    for sub in SOURCE_DIRS {
        let path = dir.join(sub);
        if !path.is_dir() {
            continue;
        }
        let mut names: Vec<String> = fs::read_dir(&path)
            .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?
            .filter_map(Result::ok)
            .filter(|e| e.path().is_file())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        for name in names {
            files.push(read_one(&path.join(&name), format!("{sub}/{name}"))?);
        }
    }
    Ok(files)
}

fn read_one(path: &Path, relative: String) -> Result<SourceFile, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    Ok(SourceFile {
        path: relative,
        text,
    })
}

/// Result of compiling an app directory.
pub struct Outcome {
    pub compiled: Option<Compiled>,
    pub diagnostics: Vec<Diagnostic>,
    pub sources: usize,
}

pub fn compile_dir(dir: &Path) -> Result<Outcome, String> {
    let files = read_sources(dir)?;
    if files.is_empty() {
        return Err(format!(
            "no app found in `{}`: there is no app.yaml (run `falak init` to create one)",
            dir.display()
        ));
    }
    let (mut compiled, mut diagnostics) = compile(&files, FRAMEWORK_VERSION);
    // Event contracts must stay compatible with the last good build.
    if let Some(c) = &compiled
        && let Ok(text) = fs::read_to_string(out_dir(dir).join("ir.json"))
        && let Ok(old) = serde_json::from_str::<falak_contracts::ir::Ir>(&text)
    {
        for b in falak_core::compat::check(&old, &c.ir) {
            diagnostics.push(Diagnostic::error(
                "breaking_event_change",
                &format!("events/{}.yaml", b.event),
                falak_core::diagnostics::Position { line: 1, column: 1 },
                b.message,
            ));
        }
        if has_errors(&diagnostics) {
            compiled = None;
        }
    }
    Ok(Outcome {
        compiled,
        diagnostics,
        sources: files.len(),
    })
}

/// Print diagnostics to standard error. Returns `(errors, warnings)`.
pub fn print_diagnostics(diagnostics: &[Diagnostic]) -> (usize, usize) {
    let mut errors = 0;
    let mut warnings = 0;
    for d in diagnostics {
        match d.severity {
            Severity::Error => errors += 1,
            Severity::Warning => warnings += 1,
        }
        eprintln!("{d}");
    }
    (errors, warnings)
}

/// Directory where build output goes.
pub fn out_dir(dir: &Path) -> PathBuf {
    dir.join(".falak")
}

/// Create `.falak/` readable by the owner only: it holds the database, the signing keys and
/// the Office link. An existing directory is tightened too.
pub fn ensure_private_out_dir(dir: &Path) -> Result<PathBuf, String> {
    let out = out_dir(dir);
    fs::create_dir_all(&out).map_err(|e| format!("cannot create `{}`: {e}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&out, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot restrict `{}`: {e}", out.display()))?;
    }
    Ok(out)
}

/// Exclusive advisory file lock serializing concurrent builds in the same app directory.
struct BuildLock {
    path: PathBuf,
}

impl BuildLock {
    fn acquire(out: &Path) -> Result<Self, String> {
        let path = out.join(".build.lock");
        let deadline = SystemTime::now() + Duration::from_secs(30);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    let _ = f.sync_all();
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Recover stale lock left behind by a crashed process after 60s.
                    if let Ok(meta) = fs::metadata(&path)
                        && let Ok(modified) = meta.modified()
                        && modified.elapsed().unwrap_or_default() > Duration::from_secs(60)
                    {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if SystemTime::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for build lock `{}`",
                            path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot acquire build lock `{}`: {e}",
                        path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for BuildLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create `{}`: {e}", parent.display()))?;
    }
    let mut f =
        File::create(path).map_err(|e| format!("cannot write `{}`: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("cannot write `{}`: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("cannot sync `{}`: {e}", path.display()))?;
    Ok(())
}

fn atomic_copy_replace(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create `{}`: {e}", parent.display()))?;
    }
    let bytes =
        fs::read(src).map_err(|e| format!("cannot read staged `{}`: {e}", src.display()))?;
    let tmp = dst.with_file_name(format!(
        ".{}.tmp.{}",
        dst.file_name().and_then(|s| s.to_str()).unwrap_or("out"),
        std::process::id()
    ));
    write_synced(&tmp, &bytes)?;
    fs::rename(&tmp, dst).map_err(|e| format!("cannot activate `{}`: {e}", dst.display()))?;
    Ok(())
}

/// Compile Core (and Flow when enabled) in memory, stage all artifacts under a
/// content-addressed generation directory, fsync, atomically activate them, and
/// remove stale Flow artifacts when all workflows have been deleted.
pub fn build_all(
    dir: &Path,
    write_openapi: bool,
    write_ts: bool,
    ts_out: Option<&Path>,
) -> Result<Option<(Compiled, usize)>, String> {
    let out = ensure_private_out_dir(dir)?;
    let _lock = BuildLock::acquire(&out)?;

    // 1. Validate Core in memory before touching any existing artifact.
    let outcome = compile_dir(dir)?;
    let (errors, warnings) = print_diagnostics(&outcome.diagnostics);
    let Some(compiled) = outcome.compiled else {
        eprintln!("build failed: {errors} error(s), {warnings} warning(s)");
        return Ok(None);
    };
    debug_assert!(!has_errors(&outcome.diagnostics));

    // 2. Validate Flow in memory (when enabled or reject if flows exist without feature).
    #[cfg(feature = "flow")]
    let staged_flows = if crate::flow::has_flow_sources(dir)? {
        let (plans, sources, diags) = crate::flow::compile_dir(dir, &compiled.ir)?;
        let (fe, fw) = print_diagnostics(&diags);
        if fe > 0 || has_errors(&diags) {
            eprintln!("build failed: {fe} error(s), {fw} warning(s)");
            return Ok(None);
        }
        Some((plans, sources))
    } else {
        None
    };

    #[cfg(not(feature = "flow"))]
    if crate::flow::has_flow_sources(dir)? {
        let (_, _) = crate::flow::check_flows(dir, &compiled.ir)?;
    }

    // 3. Compute deterministic generation id and stage everything under `.falak/generations/<gen_id>/`.
    #[cfg(feature = "flow")]
    let flow_hashes: String = staged_flows
        .as_ref()
        .map(|(plans, _)| {
            plans
                .iter()
                .map(|p| p.content_hash.as_str())
                .collect::<Vec<_>>()
                .join(":")
        })
        .unwrap_or_default();
    #[cfg(not(feature = "flow"))]
    let flow_hashes = String::new();

    let gen_id = falak_core::build::sha256_hex(
        format!("{}:{flow_hashes}", compiled.ir.content_hash).as_bytes(),
    );
    let gen_short = &gen_id[..16];
    let gens_root = out.join("generations");
    let gen_dir = gens_root.join(gen_short);
    let gen_staging = gens_root.join(format!(".{gen_short}.staging.{}", std::process::id()));
    if gen_staging.exists() {
        fs::remove_dir_all(&gen_staging)
            .map_err(|e| format!("cannot clear `{}`: {e}", gen_staging.display()))?;
    }
    fs::create_dir_all(&gen_staging)
        .map_err(|e| format!("cannot create `{}`: {e}", gen_staging.display()))?;

    let ir_json = serde_json::to_string_pretty(&compiled.ir)
        .map_err(|e| format!("cannot serialize the IR: {e}"))?;
    write_synced(&gen_staging.join("falak.lock"), compiled.lock.as_bytes())?;
    write_synced(&gen_staging.join("ir.json"), ir_json.as_bytes())?;

    if write_openapi {
        let doc = falak_core::openapi::generate(&compiled.ir);
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|e| format!("cannot render the OpenAPI document: {e}"))?;
        write_synced(&gen_staging.join("openapi.json"), text.as_bytes())?;
    }
    if write_ts {
        let ts = falak_core::typescript::generate(&compiled.ir);
        write_synced(&gen_staging.join("client.ts"), ts.as_bytes())?;
    }

    #[cfg(feature = "flow")]
    let flow_count = if let Some((plans, sources)) = &staged_flows {
        let flows_staging = gen_staging.join("flows");
        fs::create_dir_all(&flows_staging)
            .map_err(|e| format!("cannot create `{}`: {e}", flows_staging.display()))?;
        for plan in plans {
            let json = plan.to_canonical_json_pretty();
            write_synced(
                &flows_staging.join(format!("{}.json", plan.name)),
                json.as_bytes(),
            )?;
        }
        let lock = falak_flow::lock::render(plans, &compiled.ir, FRAMEWORK_VERSION, sources);
        if falak_flow::lock::recorded_core_ir_hash(&lock) != Some(compiled.ir.content_hash.as_str())
        {
            let _ = fs::remove_dir_all(&gen_staging);
            return Err("internal: Flow lock Core IR digest mismatch".into());
        }
        write_synced(&gen_staging.join("falak-flow.lock"), lock.as_bytes())?;
        if write_openapi {
            let doc = falak_flow::generate_openapi(&compiled.ir.app.name, plans);
            let text = serde_json::to_string_pretty(&doc)
                .map_err(|e| format!("cannot serialize Flow OpenAPI: {e}"))?;
            write_synced(&gen_staging.join("flow-openapi.json"), text.as_bytes())?;
        }
        if write_ts {
            let ts = falak_flow::generate_typescript(&compiled.ir.app.name, plans);
            write_synced(&gen_staging.join("flow-client.ts"), ts.as_bytes())?;
        }
        plans.len()
    } else {
        0
    };
    #[cfg(not(feature = "flow"))]
    let flow_count = 0_usize;

    // 4. Publish the generation snapshot directory (replacing an earlier snapshot
    //    that may have been built with a different subset of optional outputs such as
    //    `falak build` followed by `falak sync` or `falak openapi`).
    if gen_dir.exists() {
        let old_gen = gens_root.join(format!(".old.{gen_short}.{}", std::process::id()));
        if old_gen.exists() {
            let _ = fs::remove_dir_all(&old_gen);
        }
        fs::rename(&gen_dir, &old_gen)
            .map_err(|e| format!("cannot rotate generation `{}`: {e}", gen_dir.display()))?;
        if let Err(e) = fs::rename(&gen_staging, &gen_dir) {
            let _ = fs::rename(&old_gen, &gen_dir);
            return Err(format!(
                "cannot finalize generation `{}`: {e}",
                gen_dir.display()
            ));
        }
        let _ = fs::remove_dir_all(&old_gen);
    } else {
        fs::rename(&gen_staging, &gen_dir)
            .map_err(|e| format!("cannot finalize generation `{}`: {e}", gen_dir.display()))?;
    }

    // 5. Atomically activate Core outputs from the verified generation.
    atomic_copy_replace(&gen_dir.join("falak.lock"), &dir.join("falak.lock"))?;
    atomic_copy_replace(&gen_dir.join("ir.json"), &out.join("ir.json"))?;
    if write_openapi {
        atomic_copy_replace(&gen_dir.join("openapi.json"), &out.join("openapi.json"))?;
    }
    if write_ts {
        let target_ts = ts_out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| out.join("client.ts"));
        atomic_copy_replace(&gen_dir.join("client.ts"), &target_ts)?;
    }

    // 6. Atomically activate Flow outputs, or remove stale Flow outputs when no flows remain.
    if flow_count > 0 {
        let active_flows = out.join("flows");
        let tmp_flows = out.join(format!(".flows.tmp.{}", std::process::id()));
        let prev_flows = out.join(format!(".flows.prev.{}", std::process::id()));
        if tmp_flows.exists() {
            let _ = fs::remove_dir_all(&tmp_flows);
        }
        fs::create_dir_all(&tmp_flows)
            .map_err(|e| format!("cannot create `{}`: {e}", tmp_flows.display()))?;
        for entry in fs::read_dir(gen_dir.join("flows"))
            .map_err(|e| format!("cannot read staged flows: {e}"))?
            .filter_map(Result::ok)
        {
            let target = tmp_flows.join(entry.file_name());
            let bytes = fs::read(entry.path()).map_err(|e| {
                format!("cannot read staged flow `{}`: {e}", entry.path().display())
            })?;
            write_synced(&target, &bytes)?;
        }
        if active_flows.exists() {
            if prev_flows.exists() {
                let _ = fs::remove_dir_all(&prev_flows);
            }
            fs::rename(&active_flows, &prev_flows)
                .map_err(|e| format!("cannot rotate previous flows: {e}"))?;
        }
        if let Err(e) = fs::rename(&tmp_flows, &active_flows) {
            if prev_flows.exists() {
                let _ = fs::rename(&prev_flows, &active_flows);
            }
            return Err(format!("cannot activate flows directory: {e}"));
        }
        if prev_flows.exists() {
            let _ = fs::remove_dir_all(&prev_flows);
        }
        atomic_copy_replace(
            &gen_dir.join("falak-flow.lock"),
            &dir.join("falak-flow.lock"),
        )?;
        if write_openapi {
            atomic_copy_replace(
                &gen_dir.join("flow-openapi.json"),
                &out.join("flow-openapi.json"),
            )?;
        }
        if write_ts {
            atomic_copy_replace(&gen_dir.join("flow-client.ts"), &out.join("flow-client.ts"))?;
        }
    } else {
        // Clean up stale Flow artifacts when the last workflow is deleted or renamed away.
        for stale_file in ["flow-openapi.json", "flow-client.ts"] {
            let p = out.join(stale_file);
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
        }
        let stale_lock = dir.join("falak-flow.lock");
        if stale_lock.exists() {
            let _ = fs::remove_file(&stale_lock);
        }
        let stale_flows = out.join("flows");
        if stale_flows.exists() {
            let _ = fs::remove_dir_all(&stale_flows);
        }
    }

    // 7. Record active generation pointer.
    write_synced(&out.join("current"), format!("{gen_short}\n").as_bytes())?;

    Ok(Some((compiled, flow_count)))
}

/// Compile and write `falak.lock` and `.falak/ir.json`. Returns the compiled app.
pub fn build(dir: &Path) -> Result<Option<Compiled>, String> {
    Ok(build_all(dir, false, false, None)?.map(|(c, _)| c))
}
