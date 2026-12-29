# Document Processing Pipeline

`falak_models::DocumentPipeline` extracts structured text, sections, tables, and page-level provenance citations without sending entire raw documents to an external AI provider.

## Supported formats

| Format | Notes |
| --- | --- |
| PDF | Pure-Rust parser supporting uncompressed and `FlateDecode` streams, `/Encrypt` rejection, literal/hex strings, `Tj`/`TJ`, blank-page OCR handoff |
| DOCX | Pure-Rust bounded ZIP reader extracting `word/document.xml` paragraphs and tables |
| XLSX | Extracts `xl/sharedStrings.xml` and `xl/worksheets/sheet*.xml` tables |
| CSV | RFC 4180 parser |
| JSON | Structured validation and serialization |
| Plain text | Form-feed (`\x0c`) page splitting |

## Security & resource controls

- `DocumentLimits`: caps file size, ZIP entry count, decompressed size, and decompression ratio (blocks zip bombs).
- `DefaultIntegrityScanner`: magic-byte sniffing via `falak_storage::sniff` plus EICAR signature quarantine.
- Fail-closed scan enforcement: `pending`, `quarantined`, and `failed` documents are rejected before extraction.
- Encrypted PDFs (`/Encrypt`) and unsupported formats return explicit errors.
- Optional `OcrAdapter` trait allows plugging in local/remote OCR for unreadable pages.

## Storage & provenance

- Artifacts live in `ArtifactBlobStore` (`LocalArtifactStore` at `.falak/artifacts/` or `MemoryArtifactStore` in tests) with versioned metadata in `falak_flow_artifacts`.
- Every extracted span retains `artifact_id`, `document_sha256`, `page`, and `extractor_revision` for evidence-based citations (`verify_citation`).
- `FixtureDocumentExtractor` is strictly reserved for dev, demos, and automated tests.
