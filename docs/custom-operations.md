# Custom Operations SDK

Extend Falak OS with domain-specific capabilities without modifying the compiler, scheduler, or model gateway.

## SDK building blocks (`falak-flow-runtime`)

- `DescriptorBuilder` — constructs versioned `Descriptor` metadata (name, semver, effect class, data classification, permissions, retries, cost unit, idempotency, examples).
- `TypedOperation<I, O>` — trait for typed async operations taking `StepContext` and deserialized input `I`.
- `TypedOpAdapter<T, I, O>` — bridges any `TypedOperation` into the object-safe `OperationRegistry`.

## Working example

See [`crates/falak-flow-runtime/examples/custom_operation.rs`](../crates/falak-flow-runtime/examples/custom_operation.rs) and run it:

```sh
cargo run --locked -p falak-flow-runtime --example custom_operation
```

```rust
use falak_flow::{DataClassification, Descriptor, EffectClass, StepError};
use falak_flow_runtime::{DescriptorBuilder, StepContext, TypedOpAdapter, TypedOperation};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct ScoreIn { commercial: i64, technical: i64 }

#[derive(Serialize)]
struct ScoreOut { weighted_score_bps: i64 }

struct WeightedScoreOp { desc: Descriptor }

impl TypedOperation<ScoreIn, ScoreOut> for WeightedScoreOp {
    fn descriptor(&self) -> &Descriptor { &self.desc }
    async fn execute(&self, _ctx: StepContext, input: ScoreIn) -> Result<ScoreOut, StepError> {
        let bps = (input.commercial * 4_000 + input.technical * 6_000) / 100;
        Ok(ScoreOut { weighted_score_bps: bps })
    }
}

// Register into OperationCatalog (compile) and OperationRegistry (runtime):
let desc = DescriptorBuilder::new("scoring.weighted_eval", "1.0.0")
    .effect_class(EffectClass::Pure)
    .classification(DataClassification::Internal)
    .idempotent(true)
    .description("Deterministic integer basis-point scoring.")
    .build();
let op = std::sync::Arc::new(TypedOpAdapter::new(WeightedScoreOp { desc }));
```

## Optional WebAssembly boundary (Roadmap / Boundary defined)

`falak_flow_runtime::wasm_boundary` defines `WasmOperationManifest`, `WasmResourceLimits`, `validate_wasm_manifest`, `SandboxedOperationHost`, and `DisabledWasmHost`. Unsafe dynamic library loading (`dlopen`) is prohibited; Wasmtime is **not** a mandatory dependency.
