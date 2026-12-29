//! Optional future sandboxed WebAssembly operation extension boundary (§4).
//!
//! Defines the manifest, resource limits, and host trait required for executing
//! untrusted third-party operations in a future Wasm sandbox (e.g. Wasmtime)
//! without pulling a Wasm engine into the default binary or allowing unsafe
//! native dynamic library loading.

use std::{future::Future, pin::Pin};

use falak_flow::{Descriptor, ErrorClass, StepError};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::registry::StepContext;

/// Hard sandbox resource ceilings enforced on a WebAssembly operation module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmResourceLimits {
    pub max_memory_bytes: u64,
    pub max_fuel: u64,
    pub max_timeout_ms: u64,
    pub max_output_bytes: u64,
    pub allowed_host_capabilities: Vec<String>,
}

impl Default for WasmResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024, // 64 MiB
            max_fuel: 50_000_000,
            max_timeout_ms: 10_000,
            max_output_bytes: 256 * 1024,
            allowed_host_capabilities: Vec::new(),
        }
    }
}

/// Content-addressed manifest for a sandboxed WebAssembly operation plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmOperationManifest {
    pub descriptor: Descriptor,
    pub module_sha256: String,
    pub abi_version: String,
    pub limits: WasmResourceLimits,
}

/// Validate a Wasm operation manifest before loading into a sandbox host.
pub fn validate_wasm_manifest(manifest: &WasmOperationManifest) -> Result<(), String> {
    if manifest.module_sha256.len() != 64
        || !manifest
            .module_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("module_sha256 must be a 64-character hex SHA-256 digest".into());
    }
    if manifest.abi_version != "1" {
        return Err(format!(
            "unsupported Wasm operation ABI version `{}` (expected `1`)",
            manifest.abi_version
        ));
    }
    if manifest.limits.max_memory_bytes == 0 || manifest.limits.max_memory_bytes > 512 * 1024 * 1024
    {
        return Err("max_memory_bytes must be between 1 and 536870912 (512 MiB)".into());
    }
    if manifest.limits.max_fuel == 0 {
        return Err("max_fuel must be greater than zero".into());
    }
    if manifest.limits.max_timeout_ms == 0 || manifest.limits.max_timeout_ms > 300_000 {
        return Err("max_timeout_ms must be between 1 and 300000".into());
    }
    for cap in &manifest.descriptor.capabilities {
        if !manifest.limits.allowed_host_capabilities.contains(cap) {
            return Err(format!(
                "operation `{}` declares capability `{cap}` not granted in limits.allowed_host_capabilities",
                manifest.descriptor.id()
            ));
        }
    }
    Ok(())
}

/// Extension trait implemented by an optional sandboxed Wasm host engine.
///
/// The default runtime ships without a Wasm engine so Core and native Flow
/// builds remain small and dependency-light.
pub trait SandboxedOperationHost: Send + Sync {
    fn invoke<'a>(
        &'a self,
        manifest: &'a WasmOperationManifest,
        ctx: StepContext,
        input: JsonValue,
    ) -> Pin<Box<dyn Future<Output = Result<JsonValue, StepError>> + Send + 'a>>;
}

/// Null host returned when no sandboxed Wasm runtime is configured.
pub struct DisabledWasmHost;

impl SandboxedOperationHost for DisabledWasmHost {
    fn invoke<'a>(
        &'a self,
        manifest: &'a WasmOperationManifest,
        _ctx: StepContext,
        _input: JsonValue,
    ) -> Pin<Box<dyn Future<Output = Result<JsonValue, StepError>> + Send + 'a>> {
        let id = manifest.descriptor.id();
        Box::pin(async move {
            Err(StepError::new(
                ErrorClass::MissingDependency,
                "wasm_runtime_disabled",
                format!(
                    "sandboxed WebAssembly operation `{id}` cannot execute because no Wasm host engine is configured"
                ),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::DescriptorBuilder;

    #[test]
    fn manifest_validation_enforces_digest_abi_and_capabilities() {
        let desc = DescriptorBuilder::new("ext.transform", "1.0.0")
            .description("Sample Wasm op")
            .capability("net.none")
            .build();
        let bad = WasmOperationManifest {
            descriptor: desc.clone(),
            module_sha256: "not-a-hash".into(),
            abi_version: "1".into(),
            limits: WasmResourceLimits::default(),
        };
        assert!(validate_wasm_manifest(&bad).is_err());

        let missing_cap = WasmOperationManifest {
            descriptor: desc.clone(),
            module_sha256: "a".repeat(64),
            abi_version: "1".into(),
            limits: WasmResourceLimits::default(),
        };
        assert!(validate_wasm_manifest(&missing_cap).is_err());

        let valid = WasmOperationManifest {
            descriptor: desc,
            module_sha256: "b".repeat(64),
            abi_version: "1".into(),
            limits: WasmResourceLimits {
                allowed_host_capabilities: vec!["net.none".into()],
                ..Default::default()
            },
        };
        assert!(validate_wasm_manifest(&valid).is_ok());
    }
}
