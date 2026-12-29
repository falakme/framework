//! Typed Operation SDK for registering custom Falak Flow capabilities
//! without editing the compiler or scheduler (§4).

use std::{future::Future, marker::PhantomData, pin::Pin, sync::atomic::Ordering};

use falak_flow::{
    DataClassification, Descriptor, EffectClass, ErrorClass, HOST_API_VERSION, RetryPolicy,
    StepError,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value as JsonValue, json};

use crate::registry::{Operation, StepContext, StepFuture};

/// Ergonomic builder for validated [`Descriptor`] metadata.
#[derive(Debug, Clone)]
pub struct DescriptorBuilder {
    desc: Descriptor,
}

impl DescriptorBuilder {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            desc: Descriptor {
                name: name.into(),
                version: version.into(),
                description: String::new(),
                capabilities: Vec::new(),
                effect_class: EffectClass::Pure,
                classification: DataClassification::Internal,
                default_timeout_seconds: 30,
                max_timeout_seconds: 300,
                host_api: HOST_API_VERSION.into(),
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
                config_schema: json!({ "type": "object", "additionalProperties": false }),
                required_permissions: Vec::new(),
                default_retry: None,
                cost_unit: None,
                idempotent: false,
                examples: Vec::new(),
            },
        }
    }

    pub fn description(mut self, text: impl Into<String>) -> Self {
        self.desc.description = text.into();
        self
    }

    pub fn capability(mut self, cap: impl Into<String>) -> Self {
        self.desc.capabilities.push(cap.into());
        self
    }

    pub fn permission(mut self, perm: impl Into<String>) -> Self {
        self.desc.required_permissions.push(perm.into());
        self
    }

    pub fn effect_class(mut self, class: EffectClass) -> Self {
        self.desc.effect_class = class;
        self
    }

    pub fn classification(mut self, class: DataClassification) -> Self {
        self.desc.classification = class;
        self
    }

    pub fn timeouts(mut self, default_seconds: u32, max_seconds: u32) -> Self {
        self.desc.default_timeout_seconds = default_seconds;
        self.desc.max_timeout_seconds = max_seconds;
        self
    }

    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.desc.default_retry = Some(policy);
        self
    }

    pub fn cost_unit(mut self, unit: impl Into<String>) -> Self {
        self.desc.cost_unit = Some(unit.into());
        self
    }

    pub fn idempotent(mut self, flag: bool) -> Self {
        self.desc.idempotent = flag;
        self
    }

    pub fn input_schema(mut self, schema: JsonValue) -> Self {
        self.desc.input_schema = schema;
        self
    }

    pub fn output_schema(mut self, schema: JsonValue) -> Self {
        self.desc.output_schema = schema;
        self
    }

    pub fn config_schema(mut self, schema: JsonValue) -> Self {
        self.desc.config_schema = schema;
        self
    }

    pub fn example(mut self, sample: JsonValue) -> Self {
        self.desc.examples.push(sample);
        self
    }

    pub fn build(self) -> Descriptor {
        self.desc
    }
}

/// Strongly typed Flow operation trait. Wrap with [`TypedOpAdapter`] to register
/// into [`crate::OperationRegistry`].
pub trait TypedOperation<I, O>: Send + Sync
where
    I: DeserializeOwned + Send + 'static,
    O: Serialize + Send + 'static,
{
    fn descriptor(&self) -> &Descriptor;

    fn execute<'a>(
        &'a self,
        ctx: StepContext,
        input: I,
    ) -> Pin<Box<dyn Future<Output = Result<O, StepError>> + Send + 'a>>;
}

/// Adapts a [`TypedOperation`] into the object-safe [`Operation`] trait,
/// validating deserialization and cooperative cancellation automatically.
pub struct TypedOpAdapter<T, I, O> {
    inner: T,
    _marker: PhantomData<fn(I) -> O>,
}

impl<T, I, O> TypedOpAdapter<T, I, O>
where
    T: TypedOperation<I, O> + 'static,
    I: DeserializeOwned + Send + 'static,
    O: Serialize + Send + 'static,
{
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            _marker: PhantomData,
        }
    }
}

impl<T, I, O> Operation for TypedOpAdapter<T, I, O>
where
    T: TypedOperation<I, O> + 'static,
    I: DeserializeOwned + Send + 'static,
    O: Serialize + Send + 'static,
{
    fn descriptor(&self) -> &Descriptor {
        self.inner.descriptor()
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            if ctx.cancelled.load(Ordering::SeqCst) {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "cancelled",
                    "step execution cancelled before dispatch",
                ));
            }
            let typed_input: I = serde_json::from_value(input).map_err(|e| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "input_schema_mismatch",
                    format!(
                        "invalid input for operation `{}`: {e}",
                        self.inner.descriptor().id()
                    ),
                )
            })?;
            let output = self.inner.execute(ctx, typed_input).await?;
            serde_json::to_value(output).map_err(|e| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "output_serialize_error",
                    format!(
                        "failed to serialize output for `{}`: {e}",
                        self.inner.descriptor().id()
                    ),
                )
            })
        })
    }
}
