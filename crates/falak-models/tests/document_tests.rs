//! Real document intelligence pipeline tests (§6):
//! PDF (uncompressed, FlateDecode, encrypted, blank+OCR), DOCX, XLSX, CSV, JSON,
//! plain text, EICAR/quarantine refusal, decompression-bomb refusal, and citations.

use std::{io::Write, sync::Arc};

use falak_flow::plan::sha256_hex;
use falak_models::{
    Citation, DocumentLimits, DocumentPipeline, DocumentRef, OcrAdapter, ScanStatus,
    verify_citation,
};
use flate2::{
    Compression,
    write::{DeflateEncoder, ZlibEncoder},
};

fn build_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, deflate) in files {
        let (method, payload): (u16, Vec<u8>) = if *deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            (8, enc.finish().unwrap())
        } else {
            (0, data.to_vec())
        };
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes()); // local header sig
        out.extend_from_slice(&20_u16.to_le_bytes()); // version
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes()); // mod time/date
        out.extend_from_slice(&0_u32.to_le_bytes()); // crc32 (unused by reader)
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&payload);
    }
    // End of central directory marker so reader stops cleanly.
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 18]);
    out
}

fn doc_ref(id: &str, media_type: &str, bytes: &[u8]) -> DocumentRef {
    DocumentRef {
        artifact_id: id.into(),
        version: 1,
        sha256: sha256_hex(bytes),
        media_type: media_type.into(),
        scan_status: ScanStatus::Clean,
    }
}

struct MockOcr;
impl OcrAdapter for MockOcr {
    fn ocr_page(
        &self,
        _media_type: &str,
        page: u32,
        _raw_bytes: &[u8],
    ) -> Result<Option<String>, String> {
        Ok(Some(format!("OCR recovered text for page {page}")))
    }
}

#[test]
fn extracts_pdf_uncompressed_flate_encrypted_and_blank_with_ocr() {
    let pipeline = DocumentPipeline::new();

    // 1. Uncompressed PDF
    let raw_pdf = b"%PDF-1.4\n1 0 obj\n<< /Length 44 >>\nstream\nBT /F1 12 Tf (Total price USD 1,250,000) Tj ET\nendstream\nendobj\n%%EOF";
    let res = pipeline
        .extract_bytes(&doc_ref("pdf-raw", "application/pdf", raw_pdf), raw_pdf)
        .unwrap();
    assert_eq!(res.pages, 1);
    assert!(res.page_texts[&1].contains("USD 1,250,000"));
    verify_citation(
        &res,
        &Citation {
            page: 1,
            start_offset: 12,
            end_offset: 25,
            quote: "USD 1,250,000".into(),
        },
    )
    .unwrap();

    // 2. FlateDecode PDF
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(b"BT [(Bid) -10 (Proposal) -10 <414243>] TJ ET")
        .unwrap();
    let compressed = z.finish().unwrap();
    let mut flate_pdf = Vec::new();
    flate_pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
    flate_pdf.extend_from_slice(&compressed);
    flate_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
    let fres = pipeline
        .extract_bytes(
            &doc_ref("pdf-flate", "application/pdf", &flate_pdf),
            &flate_pdf,
        )
        .unwrap();
    assert!(
        fres.page_texts[&1].contains("Bid Proposal ABC"),
        "{}",
        fres.page_texts[&1]
    );

    // 3. Encrypted PDF rejected explicitly
    let enc_pdf = b"%PDF-1.4\n1 0 obj\n<< /Encrypt 2 0 R >>\nendobj\n%%EOF";
    let err = pipeline
        .extract_bytes(&doc_ref("pdf-enc", "application/pdf", enc_pdf), enc_pdf)
        .unwrap_err();
    assert!(err.contains("encrypted"), "{err}");

    // 4. Blank/scanned PDF marks page unreadable, and OCR adapter recovers it
    let blank_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n%%EOF";
    let bare = pipeline
        .extract_bytes(
            &doc_ref("pdf-blank", "application/pdf", blank_pdf),
            blank_pdf,
        )
        .unwrap();
    assert_eq!(bare.unreadable_pages, vec![1]);

    let ocr_pipe = DocumentPipeline::new().with_ocr(Arc::new(MockOcr));
    let ocred = ocr_pipe
        .extract_bytes(
            &doc_ref("pdf-blank", "application/pdf", blank_pdf),
            blank_pdf,
        )
        .unwrap();
    assert!(ocred.unreadable_pages.is_empty());
    assert!(ocred.page_texts[&1].contains("OCR recovered text for page 1"));
}

#[test]
fn extracts_docx_xlsx_csv_json_and_plain_text() {
    let pipeline = DocumentPipeline::new();

    // DOCX with paragraphs + table
    let docx_xml = br#"<?xml version="1.0"?><w:document><w:body>
      <w:p><w:r><w:t>Bidder Alpha &amp; Co.</w:t></w:r></w:p>
      <w:tbl>
        <w:tr><w:tc><w:p><w:r><w:t>Item</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Price</w:t></w:r></w:p></w:tc></w:tr>
        <w:tr><w:tc><w:p><w:r><w:t>Servers</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>50000</w:t></w:r></w:p></w:tc></w:tr>
      </w:tbl>
    </w:body></w:document>"#;
    let docx = build_zip(&[("word/document.xml", docx_xml, true)]);
    let dres = pipeline
        .extract_bytes(
            &doc_ref(
                "d1",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                &docx,
            ),
            &docx,
        )
        .unwrap();
    assert!(dres.page_texts[&1].contains("Bidder Alpha & Co."));
    assert_eq!(dres.tables.len(), 1);
    assert_eq!(dres.tables[0].headers, vec!["Item", "Price"]);
    assert_eq!(dres.tables[0].rows[0], vec!["Servers", "50000"]);

    // XLSX with sharedStrings + worksheet table
    let sst = br#"<sst><si><t>Vendor</t></si><si><t>Score</t></si><si><t>Acme</t></si></sst>"#;
    let sheet = br#"<worksheet><sheetData>
      <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
      <row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>9200</v></c></row>
    </sheetData></worksheet>"#;
    let xlsx = build_zip(&[
        ("xl/sharedStrings.xml", sst, true),
        ("xl/worksheets/sheet1.xml", sheet, false),
    ]);
    let xres = pipeline
        .extract_bytes(
            &doc_ref(
                "x1",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                &xlsx,
            ),
            &xlsx,
        )
        .unwrap();
    assert_eq!(xres.tables.len(), 1);
    assert_eq!(xres.tables[0].headers, vec!["Vendor", "Score"]);
    assert_eq!(xres.tables[0].rows[0], vec!["Acme", "9200"]);

    // RFC 4180 CSV with quoted comma and escaped quote
    let csv = b"vendor,note,amount\r\n\"Acme, Inc.\",\"Said \"\"ok\"\"\",1200\r\n";
    let cres = pipeline
        .extract_bytes(&doc_ref("c1", "text/csv", csv), csv)
        .unwrap();
    assert_eq!(
        cres.tables[0].rows[0],
        vec!["Acme, Inc.", "Said \"ok\"", "1200"]
    );

    // JSON array of objects
    let json_bytes = br#"[{"bidder":"Alpha","bps":8400},{"bidder":"Beta","bps":7900}]"#;
    let jres = pipeline
        .extract_bytes(&doc_ref("j1", "application/json", json_bytes), json_bytes)
        .unwrap();
    assert_eq!(jres.tables[0].rows.len(), 2);

    // Plain text with form-feed pagination
    let txt = b"Page one\x0cPage two";
    let tres = pipeline
        .extract_bytes(&doc_ref("t1", "text/plain", txt), txt)
        .unwrap();
    assert_eq!(tres.pages, 2);
    assert_eq!(tres.page_texts[&2], "Page two");
}

#[test]
fn quarantines_eicar_and_rejects_decompression_bomb() {
    let pipeline = DocumentPipeline::new();
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let err = pipeline
        .extract_bytes(&doc_ref("bad-eicar", "text/plain", eicar), eicar)
        .unwrap_err();
    assert!(err.contains("quarantined"), "{err}");

    // Highly compressible payload triggering max_compression_ratio cap
    let zeros = vec![b'A'; 50_000];
    let bomb = build_zip(&[("word/document.xml", &zeros, true)]);
    let tight = DocumentPipeline::new().with_limits(DocumentLimits {
        max_compression_ratio: 5,
        ..Default::default()
    });
    let berr = tight
        .extract_bytes(
            &doc_ref(
                "bomb",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                &bomb,
            ),
            &bomb,
        )
        .unwrap_err();
    assert!(berr.contains("max_compression_ratio"), "{berr}");
}
