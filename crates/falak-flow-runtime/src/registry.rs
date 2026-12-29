//! Operation trait, execution context, registry and built-in Flow operations.

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
};

use falak_flow::{
    Descriptor, ErrorClass, OperationCatalog, StepError, catalog::builtins as builtin_descriptors,
};
use falak_models::{
    ArtifactBlobStore, CallContext, DocumentPipeline, DocumentRef, FixtureDocumentExtractor,
    InferenceRequest, ModelGateway, ScanStatus,
};
use serde_json::{Value as JsonValue, json};

use crate::store::FlowStore;

/// Future returned by an [`Operation`].
pub type StepFuture<'a> = Pin<Box<dyn Future<Output = Result<JsonValue, StepError>> + Send + 'a>>;

/// Scoped execution context supplied to each Flow operation invocation.
#[derive(Clone)]
pub struct StepContext {
    pub app: String,
    pub tenant: String,
    pub run_id: String,
    pub step_id: String,
    pub effect_key: String,
    pub attempt: u32,
    pub deadline_ms: i64,
    pub subject: String,
    pub roles: Vec<String>,
    pub input_revision: u64,
    pub cancelled: Arc<AtomicBool>,
}

/// Object-safe runtime operation trait registered in [`OperationRegistry`].
pub trait Operation: Send + Sync {
    fn descriptor(&self) -> &Descriptor;
    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a>;
}

pub type Registered = Arc<dyn Operation>;

/// Registry of versioned runtime operations. Rejects duplicate `name@version` pairs.
#[derive(Default)]
pub struct OperationRegistry {
    ops: BTreeMap<String, Registered>,
}

impl OperationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, op: Registered) -> Result<(), String> {
        let id = op.descriptor().id();
        if self.ops.contains_key(&id) {
            return Err(format!("duplicate operation registration `{id}`"));
        }
        self.ops.insert(id, op);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<Registered> {
        self.ops.get(id).cloned()
    }

    pub fn catalog(&self) -> OperationCatalog {
        let mut catalog = OperationCatalog::new();
        for op in self.ops.values() {
            let _ = catalog.register(op.descriptor().clone());
        }
        catalog
    }
}

/// Built-in `ai.classify@1.0.0` operation backed by [`ModelGateway`].
pub struct ClassifyOperation {
    inner: AiTaskOperation,
}

impl ClassifyOperation {
    pub fn new(gateway: Arc<ModelGateway>) -> Self {
        Self {
            inner: AiTaskOperation::new(
                "ai.classify@1.0.0",
                "Classify the supplied input into a structured JSON object.",
                vec!["category".into()],
                gateway,
            ),
        }
    }
}

impl Operation for ClassifyOperation {
    fn descriptor(&self) -> &Descriptor {
        self.inner.descriptor()
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        self.inner.run(ctx, input)
    }
}

/// Shared runtime adapter backing all 8 `ai.*@1.0.0` operations through one [`ModelGateway`].
pub struct AiTaskOperation {
    descriptor: Descriptor,
    system_prompt: String,
    required_output_fields: Vec<String>,
    gateway: Arc<ModelGateway>,
}

impl AiTaskOperation {
    pub fn new(
        op_id: &str,
        system_prompt: impl Into<String>,
        required_output_fields: Vec<String>,
        gateway: Arc<ModelGateway>,
    ) -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == op_id)
            .unwrap_or_else(|| panic!("built-in operation `{op_id}` exists"));
        Self {
            descriptor,
            system_prompt: system_prompt.into(),
            required_output_fields,
            gateway,
        }
    }
}

impl Operation for AiTaskOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let Some(binding) = input
            .get("binding")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
        else {
            return Box::pin(async move {
                Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "missing_binding",
                    "`binding` field is required for AI operations",
                ))
            });
        };
        let payload = input
            .get("input")
            .or_else(|| input.get("ticket"))
            .or_else(|| input.get("content"))
            .cloned()
            .unwrap_or(input);
        let prompt_revision = self
            .gateway
            .binding(&binding)
            .map_or_else(|| "v1".into(), |b| b.prompt_revision.clone());
        let system_prompt = self.system_prompt.clone();
        let required_output_fields = self.required_output_fields.clone();
        let classification = self.descriptor.classification;
        let max_output_tokens = self
            .gateway
            .binding(&binding)
            .map_or(256, |b| b.max_output_tokens);
        let timeout_ms = self
            .gateway
            .binding(&binding)
            .and_then(|b| b.timeout_ms)
            .unwrap_or(30_000);
        let req = InferenceRequest {
            binding,
            prompt_revision,
            system_prompt,
            input: payload,
            required_output_fields,
            classification,
            max_output_tokens,
            timeout_ms,
            request_key: ctx.effect_key.clone(),
        };
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        let scope = format!("app:{}", ctx.app);
        let call_ctx = CallContext {
            app: ctx.app.clone(),
            tenant: ctx.tenant.clone(),
            workflow: String::new(),
            run_id: ctx.run_id.clone(),
            step_id: ctx.step_id.clone(),
            ..Default::default()
        }
        .with_now_ms(now_ms);
        Box::pin(async move {
            let resp = self
                .gateway
                .call_with_context(&scope, &call_ctx, &req)
                .await
                .map_err(|e| e.to_step_error())?;
            Ok(resp.output)
        })
    }
}

/// Register all 8 built-in AI operations backed by a shared [`ModelGateway`].
pub fn register_ai_operations(
    reg: &mut OperationRegistry,
    gateway: Arc<ModelGateway>,
) -> Result<(), String> {
    let specs: &[(&str, &str, &[&str])] = &[
        (
            "ai.classify@1.0.0",
            "Classify the supplied input into a structured JSON object.",
            &["category"],
        ),
        (
            "ai.extract@1.0.0",
            "Extract structured fields from the supplied content into JSON.",
            &[],
        ),
        (
            "ai.generate@1.0.0",
            "Generate a structured JSON response based on the supplied prompt and context.",
            &[],
        ),
        (
            "ai.summarize@1.0.0",
            "Summarize the supplied input into a concise JSON summary.",
            &[],
        ),
        (
            "ai.embed@1.0.0",
            "Return vector embeddings as JSON for the supplied text.",
            &[],
        ),
        (
            "ai.compare@1.0.0",
            "Compare the supplied candidates and return structured findings as JSON.",
            &[],
        ),
        (
            "ai.route@1.0.0",
            "Determine the appropriate routing target and rationale as JSON.",
            &[],
        ),
        (
            "ai.validate@1.0.0",
            "Validate the supplied input against the specified criteria and return JSON.",
            &[],
        ),
    ];
    for (op_id, prompt, required) in specs {
        let req_fields = required.iter().map(|s| (*s).to_string()).collect();
        reg.register(Arc::new(AiTaskOperation::new(
            op_id,
            *prompt,
            req_fields,
            gateway.clone(),
        )))?;
    }
    Ok(())
}

/// Real `documents.extract@1.0.0` operation using [`DocumentPipeline`],
/// [`ArtifactBlobStore`], and durable [`FlowStore`] artifact metadata.
pub struct DocumentExtractOperation {
    descriptor: Descriptor,
    pipeline: Arc<DocumentPipeline>,
    blobs: Arc<dyn ArtifactBlobStore>,
    store: Arc<dyn FlowStore>,
}

impl DocumentExtractOperation {
    pub fn new(
        pipeline: Arc<DocumentPipeline>,
        blobs: Arc<dyn ArtifactBlobStore>,
        store: Arc<dyn FlowStore>,
    ) -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == "documents.extract@1.0.0")
            .expect("built-in documents.extract@1.0.0 exists");
        Self {
            descriptor,
            pipeline,
            blobs,
            store,
        }
    }
}

impl Operation for DocumentExtractOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            let artifact_id = input
                .get("artifact_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_artifact_id",
                        "`artifact_id` is required for documents.extract@1.0.0",
                    )
                })?
                .to_string();
            let version = input.get("version").and_then(JsonValue::as_u64);

            let meta = self
                .store
                .get_artifact(&ctx.app, &ctx.tenant, &artifact_id, version)
                .await
                .map_err(|e| {
                    StepError::new(ErrorClass::Temporary, "artifact_store_error", e.to_string())
                })?
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::MissingDependency,
                        "artifact_not_found",
                        format!(
                            "artifact `{artifact_id}` not found for tenant `{}`",
                            ctx.tenant
                        ),
                    )
                })?;

            let scan_status = match meta.scan_status.as_str() {
                "clean" => ScanStatus::Clean,
                "pending" => ScanStatus::Pending,
                "quarantined" => ScanStatus::Quarantined,
                _ => ScanStatus::Failed,
            };
            let doc = DocumentRef {
                artifact_id: meta.artifact_id,
                version: meta.version,
                sha256: meta.sha256,
                media_type: meta.media_type,
                scan_status,
            };
            let bytes = self.blobs.get_bytes(&meta.storage_key).map_err(|e| {
                StepError::new(ErrorClass::MissingDependency, "artifact_blob_missing", e)
            })?;
            let result = self
                .pipeline
                .extract_bytes(&doc, &bytes)
                .map_err(|m| StepError::new(ErrorClass::InvalidInput, "document_blocked", m))?;
            serde_json::to_value(result).map_err(|e| {
                StepError::new(ErrorClass::InvalidInput, "serialize_error", e.to_string())
            })
        })
    }
}

/// Built-in `documents.extract@1.0.0` operation using the offline fixture extractor.
/// Reserved exclusively for development, demos and automated tests.
pub struct FixtureExtractOperation {
    descriptor: Descriptor,
    extractor: FixtureDocumentExtractor,
}

impl FixtureExtractOperation {
    pub fn new() -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == "documents.extract@1.0.0")
            .expect("built-in documents.extract@1.0.0 exists");
        Self {
            descriptor,
            extractor: FixtureDocumentExtractor,
        }
    }
}

impl Default for FixtureExtractOperation {
    fn default() -> Self {
        Self::new()
    }
}

impl Operation for FixtureExtractOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            let artifact_id = input
                .get("artifact_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("fixture-doc")
                .to_string();
            let scan_status = match input
                .get("scan_status")
                .and_then(JsonValue::as_str)
                .unwrap_or("clean")
            {
                "clean" => ScanStatus::Clean,
                "pending" => ScanStatus::Pending,
                "quarantined" => ScanStatus::Quarantined,
                _ => ScanStatus::Failed,
            };
            let doc = DocumentRef {
                artifact_id: artifact_id.clone(),
                version: ctx.input_revision,
                sha256: input
                    .get("sha256")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("fixture-sha256")
                    .to_string(),
                media_type: "application/pdf".into(),
                scan_status,
            };
            let mut pages = BTreeMap::new();
            if let Some(obj) = input.get("pages").and_then(JsonValue::as_object) {
                for (k, v) in obj {
                    if let (Ok(num), Some(text)) = (k.parse::<u32>(), v.as_str()) {
                        pages.insert(num, text.to_string());
                    }
                }
            } else {
                pages.insert(1, "Fixture extracted document text.".into());
            }
            let result = self
                .extractor
                .extract(&doc, &pages)
                .map_err(|m| StepError::new(ErrorClass::InvalidInput, "document_blocked", m))?;
            Ok(json!({
                "artifact_id": result.artifact_id,
                "document_sha256": result.document_sha256,
                "extractor_revision": result.extractor_revision,
                "pages": result.pages,
                "unreadable_pages": result.unreadable_pages,
                "spans": result.spans,
            }))
        })
    }
}
