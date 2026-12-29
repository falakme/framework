//! Document artifact references, fixture extraction and exact citation verification.

use std::collections::BTreeMap;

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

/// Complete extraction result with page provenance and unreadable-page flags.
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

/// Deterministic offline extractor for synthetic fixtures and procurement tests.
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
        })
    }
}
