//! Safe pure-Rust ZIP reader and OOXML extractors (DOCX and XLSX) with strict
//! decompression-bomb, entry-count and path-traversal enforcement.

use std::{collections::BTreeMap, io::Read};

use flate2::read::DeflateDecoder;

use super::{DocumentLimits, ExtractedTable, ExtractionResult, build_page_spans};

/// Read all entries from a ZIP archive safely (Stored=0 and Deflate=8).
pub fn read_zip_entries(
    bytes: &[u8],
    limits: &DocumentLimits,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut entries = BTreeMap::new();
    let mut pos: usize = 0;
    let mut total_uncompressed: usize = 0;

    while pos + 30 <= bytes.len() {
        let sig = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        if sig == 0x0201_4b50 || sig == 0x0605_4b50 {
            break; // Reached central directory or EOCD.
        }
        if sig != 0x0403_4b50 {
            return Err("invalid ZIP local file header signature".into());
        }
        if entries.len() >= limits.max_zip_entries {
            return Err(format!(
                "ZIP archive exceeds max_zip_entries ({})",
                limits.max_zip_entries
            ));
        }

        let method = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            bytes[pos + 18],
            bytes[pos + 19],
            bytes[pos + 20],
            bytes[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;

        let name_start = pos + 30;
        let data_start = name_start
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| "ZIP header length overflow".to_string())?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| "ZIP data length overflow".to_string())?;
        if data_end > bytes.len() {
            return Err("ZIP entry extends past end of archive".into());
        }

        let name = std::str::from_utf8(&bytes[name_start..name_start + name_len])
            .map_err(|_| "ZIP entry name is not valid UTF-8".to_string())?;
        if name.starts_with('/') || name.contains("..") || name.contains('\\') {
            return Err(format!("ZIP entry `{name}` rejected (path traversal)"));
        }

        let comp_slice = &bytes[data_start..data_end];
        let remaining = limits
            .max_uncompressed_bytes
            .saturating_sub(total_uncompressed);
        let decoded = match method {
            0 => {
                if comp_slice.len() > remaining {
                    return Err(format!(
                        "ZIP exceeded max_uncompressed_bytes ({})",
                        limits.max_uncompressed_bytes
                    ));
                }
                comp_slice.to_vec()
            }
            8 => {
                let mut out = Vec::new();
                let mut dec =
                    DeflateDecoder::new(comp_slice).take((remaining as u64).saturating_add(1));
                dec.read_to_end(&mut out)
                    .map_err(|e| format!("ZIP deflate error in `{name}`: {e}"))?;
                if out.len() > remaining {
                    return Err(format!(
                        "ZIP exceeded max_uncompressed_bytes ({})",
                        limits.max_uncompressed_bytes
                    ));
                }
                if !comp_slice.is_empty()
                    && out.len() / comp_slice.len() > limits.max_compression_ratio
                {
                    return Err(format!(
                        "ZIP entry `{name}` exceeded max_compression_ratio ({})",
                        limits.max_compression_ratio
                    ));
                }
                out
            }
            other => {
                return Err(format!(
                    "unsupported ZIP compression method {other} for `{name}`"
                ));
            }
        };

        total_uncompressed = total_uncompressed.saturating_add(decoded.len());
        entries.insert(name.to_string(), decoded);
        pos = data_end;
    }

    Ok(entries)
}

/// Extract paragraphs and tables from a DOCX (`word/document.xml`).
pub fn extract_docx(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
    limits: &DocumentLimits,
) -> Result<ExtractionResult, String> {
    let entries = read_zip_entries(bytes, limits)?;
    let xml_bytes = entries
        .get("word/document.xml")
        .ok_or_else(|| format!("DOCX `{artifact_id}` missing `word/document.xml`"))?;
    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|_| format!("DOCX `{artifact_id}` document.xml is not valid UTF-8"))?;

    let mut paragraphs = Vec::new();
    for p_block in iter_xml_elements(xml, "w:p") {
        let mut line = String::new();
        for t in iter_xml_elements(p_block, "w:t") {
            line.push_str(&unescape_xml(t));
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            paragraphs.push(trimmed.to_string());
        }
    }

    let mut tables = Vec::new();
    for (idx, tbl_block) in iter_xml_elements(xml, "w:tbl").enumerate() {
        let mut rows = Vec::new();
        for tr_block in iter_xml_elements(tbl_block, "w:tr") {
            let mut row = Vec::new();
            for tc_block in iter_xml_elements(tr_block, "w:tc") {
                let mut cell = String::new();
                for t in iter_xml_elements(tc_block, "w:t") {
                    if !cell.is_empty() {
                        cell.push(' ');
                    }
                    cell.push_str(&unescape_xml(t));
                }
                row.push(cell.trim().to_string());
            }
            if !row.is_empty() {
                rows.push(row);
            }
        }
        if !rows.is_empty() {
            let headers = rows.remove(0);
            tables.push(ExtractedTable {
                page: 1,
                name: format!("table_{}", idx + 1),
                headers,
                rows,
            });
        }
    }

    let mut page_texts = BTreeMap::new();
    page_texts.insert(1, paragraphs.join("\n"));
    let (spans, unreadable_pages) = build_page_spans(&page_texts);

    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "docx-1.0.0".into(),
        pages: 1,
        unreadable_pages,
        page_texts,
        spans,
        tables,
        sections: Vec::new(),
    })
}

/// Extract shared strings and worksheets as structured tables from an XLSX archive.
pub fn extract_xlsx(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
    limits: &DocumentLimits,
) -> Result<ExtractionResult, String> {
    let entries = read_zip_entries(bytes, limits)?;
    let shared_strings: Vec<String> = match entries.get("xl/sharedStrings.xml") {
        Some(raw) => {
            let xml = std::str::from_utf8(raw)
                .map_err(|_| format!("XLSX `{artifact_id}` sharedStrings.xml is not UTF-8"))?;
            iter_xml_elements(xml, "si")
                .map(|si| {
                    iter_xml_elements(si, "t")
                        .map(unescape_xml)
                        .collect::<Vec<_>>()
                        .join("")
                })
                .collect()
        }
        None => Vec::new(),
    };

    let mut sheet_names: Vec<String> = entries
        .keys()
        .filter(|k| k.starts_with("xl/worksheets/sheet") && k.ends_with(".xml"))
        .cloned()
        .collect();
    sheet_names.sort();
    if sheet_names.is_empty() {
        return Err(format!(
            "XLSX `{artifact_id}` contains no worksheet XML files"
        ));
    }

    let mut page_texts = BTreeMap::new();
    let mut tables = Vec::new();
    for (idx, sheet_key) in sheet_names.iter().enumerate() {
        let page = (idx + 1) as u32;
        if page as usize > limits.max_pages {
            return Err(format!(
                "XLSX `{artifact_id}` exceeds max_pages ({})",
                limits.max_pages
            ));
        }
        let xml = std::str::from_utf8(&entries[sheet_key])
            .map_err(|_| format!("XLSX `{artifact_id}` worksheet `{sheet_key}` is not UTF-8"))?;
        let mut rows: Vec<Vec<String>> = Vec::new();
        for row_xml in iter_xml_elements(xml, "row") {
            let mut row = Vec::new();
            let mut scan = row_xml;
            while let Some(c_start) = scan.find("<c") {
                let after = &scan[c_start + 2..];
                if !after.starts_with([' ', '>']) {
                    scan = after;
                    continue;
                }
                let Some(gt) = after.find('>') else { break };
                let attrs = &after[..gt];
                let body_start = &after[gt + 1..];
                let Some(c_end) = body_start.find("</c>") else {
                    break;
                };
                let body = &body_start[..c_end];
                scan = &body_start[c_end + 4..];

                let val = if attrs.contains("t=\"s\"") {
                    iter_xml_elements(body, "v")
                        .next()
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .and_then(|i| shared_strings.get(i).cloned())
                        .unwrap_or_default()
                } else if attrs.contains("t=\"inlineStr\"") {
                    iter_xml_elements(body, "t")
                        .map(unescape_xml)
                        .collect::<Vec<_>>()
                        .join("")
                } else {
                    iter_xml_elements(body, "v")
                        .next()
                        .map(unescape_xml)
                        .unwrap_or_default()
                };
                row.push(val);
            }
            if !row.is_empty() {
                rows.push(row);
            }
        }

        let summary_text = rows
            .iter()
            .map(|r| r.join(", "))
            .collect::<Vec<_>>()
            .join("\n");
        page_texts.insert(page, summary_text);

        if !rows.is_empty() {
            let headers = rows.remove(0);
            tables.push(ExtractedTable {
                page,
                name: format!("sheet_{page}"),
                headers,
                rows,
            });
        }
    }

    let (spans, unreadable_pages) = build_page_spans(&page_texts);
    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "xlsx-1.0.0".into(),
        pages: page_texts.len() as u32,
        unreadable_pages,
        page_texts,
        spans,
        tables,
        sections: Vec::new(),
    })
}

/// Iterate inner contents of simple non-nested `<tag ...>...</tag>` elements.
fn iter_xml_elements<'a>(xml: &'a str, tag: &'a str) -> impl Iterator<Item = &'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    std::iter::from_fn(move || {
        loop {
            let start = rest.find(&open)?;
            let after_name = &rest[start + open.len()..];
            if !after_name.starts_with([' ', '>', '/']) {
                rest = after_name;
                continue;
            }
            let gt = after_name.find('>')?;
            if after_name[..gt].ends_with('/') {
                rest = &after_name[gt + 1..];
                return Some("");
            }
            let inner = &after_name[gt + 1..];
            let end = inner.find(&close)?;
            rest = &inner[end + close.len()..];
            return Some(&inner[..end]);
        }
    })
}

pub fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}
