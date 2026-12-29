# Word DOCX UTF-8 BOM and ECMAScript whitespace parity
The reference is the actual DesktopCommanderMCP v0.3.9 source commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. Build its pinned npm lock
(`npm ci --ignore-scripts --no-audit --no-fund`, then TypeScript) and run
`node tests/upstream_docx_whitespace_reference.mjs /path/to/frozen-upstream /tmp/reference.json`.
The committed synthetic JSON is its actual PizZip handler read, getInfo, and editRange
output. No user documents or external resources are involved.

A valid UTF-8-BOM-bearing XML declaration in word/document.xml caused the exact
sixth integration `ade331fcdc203f3464ca774827f7c3b8e53a4c88` to indent raw XML
an extra two spaces, error on the default outline ("invalid DOCX body"), and fail
an original copied multiline XML edit. With a separate non-BOM package, the
original recognizes FEFF as ECMAScript whitespace but NEL (U+0085) as text,
whereas Rust's Unicode whitespace classification reverses these two. This
changes paragraph preview, table edges, header/footer text and compacting an
edited line. The verified static sixth baseline exercised all ten differential
assertions through the actual isolated Rust relay/agent and original synthetic
fixture; the baseline byte/mode and raw metadata checks passed.

The candidate uses the existing ECMAScript whitespace predicate only in the
DOCX read/edit presentation/compaction methods. For outline slicing, one
leading BOM is stripped from the already validated XML *view* to match
Quick-XML's byte positions; the original string is retained for raw size and
metadata. This does not modify the shared XML slicer, XML validator, archive
checks/limits, document-worker restrictions, Windows authorization, or existing
atomic publication behavior. An edited selected XML part is compacted as in the
original; unrelated members remain byte-exact. Interior FEFF/NEL in actual XML
text is not removed merely because it is hidden by the outline trim. DOCX
creation's separate heading regex/whitespace branch and other document formats
are outside this scoped correction.

Run `python3 tests/docx_whitespace_parity.py candidate` with built debug binaries.
The optional `AIC_DOCX_BIN` directory selects separately checksum-verified
baseline/candidate relay and agent; `baseline` mode asserts the observed former
mismatches instead of claiming alignment. No production deployment, full native
Windows document-worker support, exact binary ZIP layout, or arbitrary XML
compatibility is claimed.

## Actual verification
The focused run [51621203386](https://github.com/hctty27/ai-commander/actions/runs/51621203386)
on `68d032583c4db9e75b4aa7f50d0869e7e8267200` passed rustfmt, the pinned
Rust 1.91.1 locked build, the actual frozen original handler (byte-identical
reference JSON), and 16/16 real native agent/relay MCP assertions. The latter
include both BOM and non-BOM outline, exact raw output, original multiline
edit, preservation of NEL, exact other ZIP members, unchanged mode, metadata,
post-edit outline, invalid XML/count/missing/unsafe ZIP/extra BOM refusal and
no temporary stages. Artifact `17782456562` SHA256
`69d62fa36bba06a820d0c2e88b2ffd037a82af325cf2e666ca2049413b1925f0`
contains the synthetic original JSON and candidate logs.
