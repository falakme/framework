//! Operation trait, execution context, registry and built-in Flow operations.

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
};

use falak_flow::{
    DataClassification, Descriptor, ErrorClass, OperationCatalog, StepError,
    catalog::builtins as builtin_descriptors,
};
use falak_models::{
    DocumentRef, FixtureDocumentExtractor, InferenceRequest, ModelGateway, ScanStatus,
};
use serde_json::{Value as JsonValue, json};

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
    descriptor: Descriptor,
    gateway: Arc<ModelGateway>,
}

impl ClassifyOperation {
    pub fn new(gateway: Arc<ModelGateway>) -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == "ai.classify@1.0.0")
            .expect("built-in ai.classify@1.0.0 exists");
        Self {
            descriptor,
            gateway,
        }
    }
}

impl Operation for ClassifyOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let binding = input
            .get("binding")
            .and_then(JsonValue::as_str)
            .unwrap_or("ticket_labels")
            .to_string();
        let req = InferenceRequest {
            binding: binding.clone(),
            prompt_revision: self
                .gateway
                .binding(&binding)
                .map_or_else(|| "v1".into(), |b| b.prompt_revision.clone()),
            system_prompt: "Classify the supplied input into a structured JSON object.".into(),
            input: input.get("ticket").cloned().unwrap_or(input),
            required_output_fields: vec!["category".into()],
            classification: DataClassification::Confidential,
            max_output_tokens: 256,
            timeout_ms: 15_000,
            request_key: ctx.effect_key.clone(),
        };
        let scope = format!("app:{}", ctx.app);
        Box::pin(async move {
            let resp = self
                .gateway
                .call(&scope, &req)
                .await
                .map_err(|e| e.to_step_error())?;
            Ok(resp.output)
        })
    }
}

/// Built-in `documents.extract@1.0.0` operation using the offline fixture extractor.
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
