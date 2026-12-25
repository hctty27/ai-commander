# Private PDF-layout development fixtures (synthetic only)

These test-only files were generated in an isolated workspace. No personal documents,
real customer data, credentials, system fonts, or external CMaps were used.
The embedded TrueType glyph outlines are synthetic geometric shapes, generated using
the recorded scripts; the independent producer is PyMuPDF 1.26.6, not Word or WPS.

- `eligible/`: eight prior synthetic PDF files (six documents in the proven typed-IR
  scope, two intentionally outside it).
- `corpus/`: 165 deterministic small PDF controls, including exact synthetic benchmark
  PDF and malformed/partial transport, fonts, and lexical controls.
- `negative/`: nine changes of the independent synthetic producer, verifying that no
  partially completed IR may be published.
- `typed-ir-original.json`: actual frozen @opendocsg/pdf2md 0.3.6 parse result
  (DesktopCommanderMCP frozen f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4),
  normalized only by first-used font identity numbering; JSON is test evidence,
  not an intermediate type used by the reader.
- `transport-manifest.json`: independent Python zlib strict completion expectations.
- `lexer-manifest.json`: finite lexical acceptance expectations. Valid PDF NUL/FF
  before/among operators may remain unsupported where locked lopdf drops operations;
  no attempt is made to repair the legacy parser.
- The generator scripts and original oracle helper reproduce the isolated scratch
  experiments. Their relative paths reflect the original scratch layout
  (`probe/`, `independent/`, `transforms/`, `shared-legacy/`, `pdf2md/`).
  Do not run them as part of normal unit tests, or overwrite the checked fixture files.
  Font/document producer timestamps can change regenerated PDF bytes.

Run the private test gate with Rust 1.91.1 and the existing locked project:

```sh
cargo test --locked --no-default-features --features device-runtime --lib pdf_layout_dev -- --test-threads=1
```

The experimental module is compiled only for Linux device-runtime unit tests. The
production worker, public tool API, existing default runtime, dependency manifests
and default read behavior are unchanged. This is not production PDF-layout support.
The next gate is a typed implementation of all frozen transform stages. A separate
worker integration/security/resource proof is still required before enabling any
production code. The proof is for the pinned Rust/flate2 backend/lopdf contracts
only; future changes must be revalidated. MIT notices are retained in
`src/pdf_layout_dev/` for both behavior references.
