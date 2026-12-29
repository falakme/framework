//! Pure-Rust PDF text extractor supporting uncompressed and FlateDecode streams,
//! literal/hex PDF strings, `Tj`/`TJ` operators, and encrypted-PDF detection.

use std::{collections::BTreeMap, io::Read};

use flate2::read::ZlibDecoder;

use super::{DocumentLimits, ExtractionResult, build_page_spans};

pub fn extract_pdf(
    artifact_id: &str,
    sha256: &str,
    bytes: &[u8],
    limits: &DocumentLimits,
) -> Result<ExtractionResult, String> {
    if !bytes.starts_with(b"%PDF-") {
        return Err(format!(
            "artifact `{artifact_id}` is not a valid PDF header"
        ));
    }
    if contains_subslice(bytes, b"/Encrypt") {
        return Err(format!(
            "PDF artifact `{artifact_id}` is encrypted and cannot be extracted without decryption"
        ));
    }

    let mut page_texts: BTreeMap<u32, String> = BTreeMap::new();
    let mut page_num: u32 = 0;
    let mut total_uncompressed: usize = 0;
    let mut pos: usize = 0;

    while let Some(rel_stream) = find_subslice(&bytes[pos..], b"stream") {
        let stream_kw = pos + rel_stream;
        // Skip false matches like `endstream`.
        if stream_kw >= 3 && &bytes[stream_kw - 3..stream_kw] == b"end" {
            pos = stream_kw + 6;
            continue;
        }
        let header_start = stream_kw.saturating_sub(256);
        let dict_slice = &bytes[header_start..stream_kw];
        let is_flate = contains_subslice(dict_slice, b"/FlateDecode");

        let mut data_start = stream_kw + 6;
        if bytes.get(data_start) == Some(&b'\r') && bytes.get(data_start + 1) == Some(&b'\n') {
            data_start += 2;
        } else if bytes.get(data_start) == Some(&b'\n') || bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        } else {
            pos = stream_kw + 6;
            continue;
        }

        let Some(rel_end) = find_subslice(&bytes[data_start..], b"endstream") else {
            break;
        };
        let mut data_end = data_start + rel_end;
        while data_end > data_start && matches!(bytes[data_end - 1], b'\n' | b'\r') {
            data_end -= 1;
        }
        let raw_stream = &bytes[data_start..data_end];
        pos = data_start + rel_end + 9;

        let decoded = if is_flate {
            let cap = limits
                .max_uncompressed_bytes
                .saturating_sub(total_uncompressed);
            let mut out = Vec::new();
            let mut decoder = ZlibDecoder::new(raw_stream).take((cap as u64).saturating_add(1));
            decoder
                .read_to_end(&mut out)
                .map_err(|e| format!("PDF FlateDecode error in `{artifact_id}`: {e}"))?;
            if out.len() > cap {
                return Err(format!(
                    "PDF `{artifact_id}` decompressed stream exceeded max_uncompressed_bytes ({})",
                    limits.max_uncompressed_bytes
                ));
            }
            if !raw_stream.is_empty() && out.len() / raw_stream.len() > limits.max_compression_ratio
            {
                return Err(format!(
                    "PDF `{artifact_id}` stream exceeded max_compression_ratio ({})",
                    limits.max_compression_ratio
                ));
            }
            out
        } else {
            raw_stream.to_vec()
        };
        total_uncompressed = total_uncompressed.saturating_add(decoded.len());
        if total_uncompressed > limits.max_uncompressed_bytes {
            return Err(format!(
                "PDF `{artifact_id}` exceeded max_uncompressed_bytes ({})",
                limits.max_uncompressed_bytes
            ));
        }

        if contains_subslice(&decoded, b"BT") && contains_subslice(&decoded, b"ET") {
            page_num += 1;
            if page_num as usize > limits.max_pages {
                return Err(format!(
                    "PDF `{artifact_id}` exceeds max_pages ({})",
                    limits.max_pages
                ));
            }
            let text = extract_text_operators(&decoded);
            page_texts.insert(page_num, text);
        }
    }

    // If the PDF declares `/Type /Page` objects but contains no BT/ET streams (e.g. scanned/blank PDF),
    // still expose those pages as unreadable so an optional OCR adapter can process them.
    if page_texts.is_empty() {
        let declared_pages = count_page_objects(bytes).max(1).min(limits.max_pages);
        for p in 1..=declared_pages {
            page_texts.insert(p as u32, String::new());
        }
    }

    let (spans, unreadable_pages) = build_page_spans(&page_texts);
    Ok(ExtractionResult {
        artifact_id: artifact_id.to_string(),
        document_sha256: sha256.to_string(),
        extractor_revision: "pdf-1.0.0".into(),
        pages: page_texts.len() as u32,
        unreadable_pages,
        page_texts,
        spans,
        tables: Vec::new(),
        sections: Vec::new(),
    })
}

fn count_page_objects(bytes: &[u8]) -> usize {
    let mut count = 0_usize;
    let mut pos = 0_usize;
    while let Some(rel) = find_subslice(&bytes[pos..], b"/Type") {
        let at = pos + rel + 5;
        let rest = &bytes[at..bytes.len().min(at + 16)];
        let trimmed = rest
            .iter()
            .skip_while(|b| b.is_ascii_whitespace())
            .copied()
            .collect::<Vec<_>>();
        if trimmed.starts_with(b"/Page") && !trimmed.starts_with(b"/Pages") {
            count += 1;
        }
        pos = at;
    }
    count
}

fn extract_text_operators(stream: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0_usize;
    let mut in_bt = false;

    while i < stream.len() {
        if !in_bt {
            if stream[i..].starts_with(b"BT")
                && (i == 0 || stream[i - 1].is_ascii_whitespace())
                && stream.get(i + 2).is_none_or(|b| b.is_ascii_whitespace())
            {
                in_bt = true;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        if stream[i..].starts_with(b"ET")
            && (i == 0 || stream[i - 1].is_ascii_whitespace())
            && stream.get(i + 2).is_none_or(|b| b.is_ascii_whitespace())
        {
            in_bt = false;
            i += 2;
            continue;
        }

        match stream[i] {
            b'(' => {
                let (s, next) = parse_literal_string(stream, i);
                if !s.is_empty() {
                    if !out.is_empty() && !out.ends_with(' ') && !out.ends_with('\n') {
                        out.push(' ');
                    }
                    out.push_str(&s);
                }
                i = next;
            }
            b'<' if stream.get(i + 1) != Some(&b'<') => {
                let (s, next) = parse_hex_string(stream, i);
                if !s.is_empty() {
                    if !out.is_empty() && !out.ends_with(' ') && !out.ends_with('\n') {
                        out.push(' ');
                    }
                    out.push_str(&s);
                }
                i = next;
            }
            b'T' => {
                if matches!(stream.get(i + 1), Some(b'*')) {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out.trim().to_string()
}

fn parse_literal_string(bytes: &[u8], start: usize) -> (String, usize) {
    let mut i = start + 1;
    let mut depth = 1_usize;
    let mut out = String::new();
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if let Some(&esc) = bytes.get(i) {
                    match esc {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'(' => out.push('('),
                        b')' => out.push(')'),
                        b'\\' => out.push('\\'),
                        other => out.push(other as char),
                    }
                    i += 1;
                }
            }
            b'(' => {
                depth += 1;
                out.push('(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    out.push(')');
                }
                i += 1;
            }
            other => {
                out.push(other as char);
                i += 1;
            }
        }
    }
    (out, i)
}

fn parse_hex_string(bytes: &[u8], start: usize) -> (String, usize) {
    let mut i = start + 1;
    let mut hex_buf = Vec::new();
    while i < bytes.len() && bytes[i] != b'>' {
        if !bytes[i].is_ascii_whitespace() {
            hex_buf.push(bytes[i]);
        }
        i += 1;
    }
    if i < bytes.len() {
        i += 1;
    }
    if hex_buf.len() % 2 == 1 {
        hex_buf.push(b'0');
    }
    let mut raw = Vec::with_capacity(hex_buf.len() / 2);
    for pair in hex_buf.chunks_exact(2) {
        if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
            raw.push((hi << 4) | lo);
        }
    }
    (String::from_utf8_lossy(&raw).to_string(), i)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}
