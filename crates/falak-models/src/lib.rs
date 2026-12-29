//! Outbound model gateway, offline fixtures, egress-checked HTTP provider,
//! atomic budget accounting and document evidence verification.

pub mod config;
pub mod documents;
pub mod fixture;
pub mod gateway;
pub mod http;
pub mod provider;

pub use config::{BudgetPolicy, ModelsConfig, ProviderConfig, ProviderKind};
pub use documents::{
    ArtifactBlobStore, BoundingBox, Citation, DefaultIntegrityScanner, DocumentLimits,
    DocumentPipeline, DocumentRef, DocumentSection, ExtractedSpan, ExtractedTable,
    ExtractionResult, FixtureDocumentExtractor, LocalArtifactStore, MalwareScanner,
    MemoryArtifactStore, OcrAdapter, ScanStatus, verify_citation,
};
pub use fixture::{FixtureProvider, RecordedCall, ReplayLog, ReplayPlayer, input_digest};
pub use gateway::{
    BudgetLedger, CallContext, InMemoryBudgetLedger, ModelCallLogEntry, ModelCallSink, ModelGateway,
};
pub use http::{HttpModelProvider, PrivateTransportPolicy};
pub use provider::{
    InferenceRequest, InferenceResponse, ModelBinding, ModelError, ModelFuture, ModelProvider,
    UsageReport,
};
