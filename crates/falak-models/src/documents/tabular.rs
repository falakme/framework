//! RFC 4180 CSV, JSON and plain-text document extractors.

use std::collections::BTreeMap;

use serde_json::Value as JsonValue;

use super::{DocumentLimits, ExtractedTable, ExtractionResult, build_page_spans};

/// Parse RFC 4180 CSV into a structured table and searchable text page.
pub fn extract_csv(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
) -> Result<ExtractionResult, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("CSV artifact `{artifact_id}` is not valid UTF-8"))?;
    let mut rows = parse_rfc4180(text)?;
    let mut page_texts = BTreeMap::new();
    page_texts.insert(1, text.to_string());
    let (spans, unreadable_pages) = build_page_spans(&page_texts);
    let mut tables = Vec::new();
    if !rows.is_empty() {
        let headers = rows.remove(0);
        tables.push(ExtractedTable {
            page: 1,
            name: "csv".into(),
            headers,
            rows,
        });
    }
    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "csv-1.0.0".into(),
        pages: 1,
        unreadable_pages,
        page_texts,
        spans,
        tables,
        sections: Vec::new(),
    })
}

fn parse_rfc4180(input: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => field.push(other),
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted field in CSV".into());
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// Extract structured text and table (when top-level array of objects) from JSON.
pub fn extract_json(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
) -> Result<ExtractionResult, String> {
    let val: JsonValue = serde_json::from_slice(bytes)
        .map_err(|e| format!("JSON artifact `{artifact_id}` is invalid: {e}"))?;
    let mut tables = Vec::new();
    if let Some(arr) = val.as_array()
        && let Some(first) = arr.first().and_then(JsonValue::as_object)
    {
        let headers: Vec<String> = first.keys().cloned().collect();
        let mut rows = Vec::new();
        for item in arr {
            if let Some(obj) = item.as_object() {
                rows.push(
                    headers
                        .iter()
                        .map(|h| match obj.get(h) {
                            Some(JsonValue::String(s)) => s.clone(),
                            Some(JsonValue::Null) | None => String::new(),
                            Some(other) => other.to_string(),
                        })
                        .collect(),
                );
            }
        }
        tables.push(ExtractedTable {
            page: 1,
            name: "json_rows".into(),
            headers,
            rows,
        });
    }
    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
    let mut page_texts = BTreeMap::new();
    page_texts.insert(1, pretty);
    let (spans, unreadable_pages) = build_page_spans(&page_texts);
    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "json-1.0.0".into(),
        pages: 1,
        unreadable_pages,
        page_texts,
        spans,
        tables,
        sections: Vec::new(),
    })
}

/// Extract UTF-8 plain text, splitting on form-feed (`\x0c`) page boundaries.
pub fn extract_plain_text(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
    limits: &DocumentLimits,
) -> Result<ExtractionResult, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("text artifact `{artifact_id}` is not valid UTF-8"))?;
    let mut page_texts = BTreeMap::new();
    for (idx, part) in text.split('\x0c').enumerate() {
        let page = (idx + 1) as u32;
        if page as usize > limits.max_pages {
            return Err(format!(
                "text artifact `{artifact_id}` exceeds max_pages ({})",
                limits.max_pages
            ));
        }
        page_texts.insert(page, part.to_string());
    }
    let (spans, unreadable_pages) = build_page_spans(&page_texts);
    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "text-1.0.0".into(),
        pages: page_texts.len() as u32,
        unreadable_pages,
        page_texts,
        spans,
        tables: Vec::new(),
        sections: Vec::new(),
    })
}
