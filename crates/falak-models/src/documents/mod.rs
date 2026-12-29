//! Real modular document intelligence pipeline (§6).
//!
//! Supports PDF, DOCX, XLSX, CSV, JSON, and plain text without sending documents
//! to external AI providers. Enforces file-size, decompression-bomb, and page limits,
//! fail-closed malware/integrity scanning, optional OCR for unreadable pages, and
//! exact citation provenance back to the source artifact SHA-256.
//!
//! [`FixtureDocumentExtractor`] is retained exclusively for development, demos and tests.

pub mod ooxml;
pub mod pdf;
pub mod tabular;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use falak_flow::plan::sha256_hex;
use serde::{Deserialize, Serialize};

/// Malware / integrity scan status for an uploaded document artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Clean,
    Pending,
    Quarantined,
    Failed,
}

/// Immutable reference to a versioned document stored outside the run queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentRef {
    pub artifact_id: String,
    pub version: u64,
    pub sha256: String,
    pub media_type: String,
    pub scan_status: ScanStatus,
}

/// Integer bounding box (milli-units, no floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub x: i64,
    pub y: i64,
    pub w: i64,
    pub h: i64,
}

/// Extracted text span anchored to a page and character offset range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedSpan {
    pub page: u32,
    pub start_offset: usize,
    pub end_offset: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbox: Option<BoundingBox>,
}

/// Structured table extracted from DOCX, XLSX, CSV or JSON documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedTable {
    pub page: u32,
    pub name: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Named section reference within an extracted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentSection {
    pub page: u32,
    pub title: String,
    pub start_offset: usize,
    pub end_offset: usize,
}

/// Complete extraction result with page provenance, tables, sections and unreadable-page flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub artifact_id: String,
    pub document_sha256: String,
    pub extractor_revision: String,
    pub pages: u32,
    #[serde(default)]
    pub unreadable_pages: Vec<u32>,
    #[serde(default)]
    pub page_texts: BTreeMap<u32, String>,
    pub spans: Vec<ExtractedSpan>,
    #[serde(default)]
    pub tables: Vec<ExtractedTable>,
    #[serde(default)]
    pub sections: Vec<DocumentSection>,
}

/// Citation pointing to an exact quote on an extracted page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Citation {
    pub page: u32,
    pub start_offset: usize,
    pub end_offset: usize,
    pub quote: String,
}

/// Verify that `citation` matches the saved extracted text on its cited page exactly.
pub fn verify_citation(extraction: &ExtractionResult, citation: &Citation) -> Result<(), String> {
    if extraction.unreadable_pages.contains(&citation.page) {
        return Err(format!(
            "page {} is marked unreadable and cannot support a citation",
            citation.page
        ));
    }
    let page_text = extraction
        .page_texts
        .get(&citation.page)
        .ok_or_else(|| format!("page {} does not exist in extraction", citation.page))?;
    if citation.start_offset > citation.end_offset || citation.end_offset > page_text.len() {
        return Err(format!(
            "citation offset range {}..{} is out of bounds for page {} (len {})",
            citation.start_offset,
            citation.end_offset,
            citation.page,
            page_text.len()
        ));
    }
    let slice = page_text
        .get(citation.start_offset..citation.end_offset)
        .ok_or_else(|| "citation offsets do not align to UTF-8 boundaries".to_string())?;
    if slice != citation.quote {
        return Err(format!(
            "citation quote mismatch on page {}: expected exact span `{slice}`, got `{}`",
            citation.page, citation.quote
        ));
    }
    Ok(())
}

/// Safety and processing ceilings applied to every document extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentLimits {
    pub max_file_bytes: usize,
    pub max_uncompressed_bytes: usize,
    pub max_zip_entries: usize,
    pub max_pages: usize,
    pub max_compression_ratio: usize,
}

impl Default for DocumentLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 25 * 1024 * 1024,         // 25 MiB
            max_uncompressed_bytes: 64 * 1024 * 1024, // 64 MiB
            max_zip_entries: 1_024,
            max_pages: 500,
            max_compression_ratio: 100,
        }
    }
}

/// Optional OCR adapter invoked only for unreadable/blank pages.
pub trait OcrAdapter: Send + Sync {
    fn ocr_page(
        &self,
        media_type: &str,
        page: u32,
        raw_bytes: &[u8],
    ) -> Result<Option<String>, String>;
}

/// Fail-closed malware and content-integrity scanner interface.
pub trait MalwareScanner: Send + Sync {
    fn scan(&self, bytes: &[u8], declared_media_type: &str) -> ScanStatus;
}

/// Built-in integrity scanner: checks magic bytes via [`falak_storage::sniff`] for
/// binary formats and quarantines the EICAR test signature.
#[derive(Debug, Default, Clone)]
pub struct DefaultIntegrityScanner;

const EICAR_SIGNATURE: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

impl MalwareScanner for DefaultIntegrityScanner {
    fn scan(&self, bytes: &[u8], declared_media_type: &str) -> ScanStatus {
        if bytes
            .windows(EICAR_SIGNATURE.len())
            .any(|w| w == EICAR_SIGNATURE)
        {
            return ScanStatus::Quarantined;
        }
        let mt = declared_media_type.to_ascii_lowercase();
        if mt == "application/pdf" {
            if !bytes.starts_with(b"%PDF-") {
                return ScanStatus::Quarantined;
            }
            if let Some(sniffed) = falak_storage::sniff(bytes)
                && sniffed != "application/pdf"
            {
                return ScanStatus::Quarantined;
            }
        } else if (mt.contains("wordprocessingml")
            || mt.contains("spreadsheetml")
            || mt == "application/zip")
            && !bytes.starts_with(b"PK\x03\x04")
            && !bytes.starts_with(b"PK\x05\x06")
        {
            return ScanStatus::Quarantined;
        }
        ScanStatus::Clean
    }
}

/// Byte-level artifact storage abstraction backing document pipelines.
pub trait ArtifactBlobStore: Send + Sync {
    fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<String, String>;
    fn get_bytes(&self, key: &str) -> Result<Vec<u8>, String>;
    fn delete(&self, key: &str) -> Result<(), String>;
}

/// Safe local filesystem artifact store scoped under a configured root directory.
#[derive(Debug, Clone)]
pub struct LocalArtifactStore {
    root: PathBuf,
}

impl LocalArtifactStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf, String> {
        if key.is_empty() || key.starts_with('/') || key.contains('\\') || key.contains('\0') {
            return Err(format!("invalid artifact storage key `{key}`"));
        }
        for seg in key.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(format!("path traversal rejected in artifact key `{key}`"));
            }
        }
        Ok(self.root.join(key))
    }

    pub fn build_key(tenant: &str, artifact_id: &str, version: u64) -> String {
        let t = if tenant.is_empty() { "shared" } else { tenant };
        format!("{t}/{artifact_id}/v{version}")
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl ArtifactBlobStore for LocalArtifactStore {
    fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<String, String> {
        let path = self.resolve_key(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create artifact dir `{}`: {e}", parent.display()))?;
        }
        fs::write(&path, bytes)
            .map_err(|e| format!("cannot write artifact `{}`: {e}", path.display()))?;
        Ok(sha256_hex(bytes))
    }

    fn get_bytes(&self, key: &str) -> Result<Vec<u8>, String> {
        let path = self.resolve_key(key)?;
        fs::read(&path).map_err(|e| format!("cannot read artifact `{}`: {e}", path.display()))
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let path = self.resolve_key(key)?;
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("cannot delete artifact `{}`: {e}", path.display()))?;
        }
        Ok(())
    }
}

/// In-memory artifact store for tests and embedded previews.
#[derive(Debug, Default, Clone)]
pub struct MemoryArtifactStore {
    blobs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl MemoryArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactBlobStore for MemoryArtifactStore {
    fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<String, String> {
        let hash = sha256_hex(bytes);
        self.blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string(), bytes.to_vec());
        Ok(hash)
    }

    fn get_bytes(&self, key: &str) -> Result<Vec<u8>, String> {
        self.blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
            .ok_or_else(|| format!("artifact `{key}` not found"))
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        self.blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        Ok(())
    }
}

/// Modular local document extraction pipeline for PDF, DOCX, XLSX, CSV, JSON and text.
pub struct DocumentPipeline {
    limits: DocumentLimits,
    scanner: Arc<dyn MalwareScanner>,
    ocr: Option<Arc<dyn OcrAdapter>>,
}

impl Default for DocumentPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl DocumentPipeline {
    pub fn new() -> Self {
        Self {
            limits: DocumentLimits::default(),
            scanner: Arc::new(DefaultIntegrityScanner),
            ocr: None,
        }
    }

    pub fn with_limits(mut self, limits: DocumentLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_scanner(mut self, scanner: Arc<dyn MalwareScanner>) -> Self {
        self.scanner = scanner;
        self
    }

    pub fn with_ocr(mut self, ocr: Arc<dyn OcrAdapter>) -> Self {
        self.ocr = Some(ocr);
        self
    }

    /// Scan, verify limits, and extract structured content from raw document bytes.
    pub fn extract_bytes(
        &self,
        doc: &DocumentRef,
        bytes: &[u8],
    ) -> Result<ExtractionResult, String> {
        if bytes.len() > self.limits.max_file_bytes {
            return Err(format!(
                "document `{}` size ({} bytes) exceeds limit ({} bytes)",
                doc.artifact_id,
                bytes.len(),
                self.limits.max_file_bytes
            ));
        }

        // Fail-closed scan gate: both declared metadata AND live scanner must report Clean.
        if doc.scan_status != ScanStatus::Clean {
            return Err(format!(
                "document `{}` is blocked: scan status is {:?} (must be Clean)",
                doc.artifact_id, doc.scan_status
            ));
        }
        let live_status = self.scanner.scan(bytes, &doc.media_type);
        if live_status != ScanStatus::Clean {
            return Err(format!(
                "document `{}` quarantined by integrity scanner: {live_status:?}",
                doc.artifact_id
            ));
        }

        let actual_sha = sha256_hex(bytes);
        if !doc.sha256.is_empty() && doc.sha256 != actual_sha {
            return Err(format!(
                "document `{}` SHA-256 mismatch: expected {}, got {actual_sha}",
                doc.artifact_id, doc.sha256
            ));
        }

        let mt = doc.media_type.to_ascii_lowercase();
        let mut result = match mt.as_str() {
            "application/pdf" => {
                pdf::extract_pdf(&doc.artifact_id, &actual_sha, bytes, &self.limits)?
            }
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document" | "docx" => {
                ooxml::extract_docx(&doc.artifact_id, &actual_sha, bytes, &self.limits)?
            }
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" | "xlsx" => {
                ooxml::extract_xlsx(&doc.artifact_id, &actual_sha, bytes, &self.limits)?
            }
            "text/csv" | "application/csv" | "csv" => {
                tabular::extract_csv(&doc.artifact_id, &actual_sha, bytes)?
            }
            "application/json" | "json" => {
                tabular::extract_json(&doc.artifact_id, &actual_sha, bytes)?
            }
            "text/plain" | "text/markdown" | "txt" | "md" => {
                tabular::extract_plain_text(&doc.artifact_id, &actual_sha, bytes, &self.limits)?
            }
            other => {
                return Err(format!(
                    "unsupported document media type `{other}` for artifact `{}`",
                    doc.artifact_id
                ));
            }
        };

        // Run optional OCR adapter strictly on unreadable pages.
        if let Some(ocr) = &self.ocr
            && !result.unreadable_pages.is_empty()
        {
            let pending = std::mem::take(&mut result.unreadable_pages);
            for page in pending {
                match ocr.ocr_page(&doc.media_type, page, bytes)? {
                    Some(text) if !text.trim().is_empty() => {
                        result.spans.push(ExtractedSpan {
                            page,
                            start_offset: 0,
                            end_offset: text.len(),
                            text: text.clone(),
                            bbox: None,
                        });
                        result.page_texts.insert(page, text);
                    }
                    _ => {
                        result.unreadable_pages.push(page);
                    }
                }
            }
        }

        Ok(result)
    }
}

/// Helper to build spans from `page_texts` consistently across extractors.
pub(crate) fn build_page_spans(
    page_texts: &BTreeMap<u32, String>,
) -> (Vec<ExtractedSpan>, Vec<u32>) {
    let mut spans = Vec::new();
    let mut unreadable = Vec::new();
    for (page, text) in page_texts {
        if text.trim().is_empty() {
            unreadable.push(*page);
        } else {
            spans.push(ExtractedSpan {
                page: *page,
                start_offset: 0,
                end_offset: text.len(),
                text: text.clone(),
                bbox: None,
            });
        }
    }
    (spans, unreadable)
}

/// Deterministic offline extractor reserved exclusively for development, demos and tests.
#[derive(Debug, Clone, Default)]
pub struct FixtureDocumentExtractor;

impl FixtureDocumentExtractor {
    pub fn extract(
        &self,
        doc: &DocumentRef,
        pages: &BTreeMap<u32, String>,
    ) -> Result<ExtractionResult, String> {
        if doc.scan_status != ScanStatus::Clean {
            return Err(format!(
                "document `{}` is blocked: scan status is {:?} (must be Clean)",
                doc.artifact_id, doc.scan_status
            ));
        }
        let mut spans = Vec::new();
        let mut unreadable_pages = Vec::new();
        for (page, text) in pages {
            if text.trim().is_empty() {
                unreadable_pages.push(*page);
                continue;
            }
            spans.push(ExtractedSpan {
                page: *page,
                start_offset: 0,
                end_offset: text.len(),
                text: text.clone(),
                bbox: Some(BoundingBox {
                    x: 0,
                    y: 0,
                    w: 1000,
                    h: 1414,
                }),
            });
        }
        Ok(ExtractionResult {
            artifact_id: doc.artifact_id.clone(),
            document_sha256: doc.sha256.clone(),
            extractor_revision: "fixture-1.0.0".into(),
            pages: pages.len() as u32,
            unreadable_pages,
            page_texts: pages.clone(),
            spans,
            tables: Vec::new(),
            sections: Vec::new(),
        })
    }
}
