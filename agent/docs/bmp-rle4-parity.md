# Bounded BI_RLE4 BMP image parity

Reference: actual DesktopCommanderMCP v0.3.9 frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, compiled with its locked npm
dependencies. Native baseline: eleventh staging
`c4f3443c02808aef6177dbbeecead543fffcc026`, CI 51657314056, static
agent artifact 17796637975 archive SHA-256
`c4ca8bef889bad8d5e78c0686b9b0cb252826995e52931dd54c213642aa7887d`
and server 17796702820
`7c7404cbbb12126f96e67c85fe1617f9b1419533a1463bd6c7e8bed453a5d962`.
Both archives and inner executable manifests were verified.

Actual original filesystem write/read operations accepted twelve synthetic
valid BI_RLE4 files exactly as supplied and refused append without changing
bytes. Real eleventh native MCP baseline rejected all sixteen valid write,
rewrite, empty and exact axis/pixel limit cases; 54 PASS lines also proved
unchanged malformed/unsupported inputs, file permissions, path/mode guards
and no staged leftovers. Original is a raw image handler, not evidence
that malformed bytes should be accepted.

## Supported subset and exact pixel semantics

[Microsoft BI_RLE4 compression](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmf/73b57f24-6d78-4eeb-9c06-8f892d88f1ab)
defines alternating high/low encoded indexes, packed literal indexes, word
alignment and EOL/EOB/delta. The locked image-rs 0.25.9 source
(verified crate SHA-256 `e6506c6c10786659413faa717ceebcb8f70731c0a60cbae39795fdf114519c1a`)
consumes only the exact number of requested nibbles, fills skipped pixels
black, may pad missing palette entries, and can stop at the final EOL
without consuming EOB. The separate RLE4 preflight requires ordinary
40-byte BITMAPINFOHEADER bottom-up 4-bit BI_RLE4, exact file/data size,
palette offset/count (at most 16), valid important color count, zero
RGBQUAD reserved bytes, all actually used indexes and run extents bounded,
exact packed literal length and required word alignment, delta coordinates
strictly in bounds, EOL within declared rows, one EOB exactly at EOF.

An odd literal's final unused low nibble, a single-pixel encoded run's
unused low nibble, and the exactly required alignment byte are not color
indexes. RLE4 specifies alignment, unlike RLE8's explicit zero-padding
requirement. Actual locked decoder and independent Pillow both verified
the nonzero required alignment and unused nibble cases against exact
known RGB values. There is no arbitrary trailing data acceptance. Sparse
skips are supported only with black palette index zero to ensure
unambiguous default RGB, as in prior RLE8. Fully covered nonblack zero
palette is valid. Sparse nonblack, alternative headers, palette gaps,
bitfields and other unsupported compressed layouts remain explicit
refusals. No new dependencies, format conversion, Windows worker support
or relaxation of 700,000 byte/4096 axis/2M pixel/32MiB allocation caps
and existing isolated worker bounds. Parent publishes only exact input.

Twelve explicit known rasters, including alternating odd/even, literal
nibble boundaries, default palette, delta and sparse/EOB, independently
matched the actual locked decoder byte-for-byte. Pillow confirmed eight
and refused four sparse/EOB cases, so those remaining cases use known
specification-derived expected RGB compared with actual locked decoding.
Boundary full raster fixtures check every red pixel at 4096x1 and
2000x1000. Local pinned Rust1.91.1 full module tests accepted all fourteen
RLE4 pixel cases, all eleven prior RLE8 pixel cases unchanged, and rejected
all thirty-two malformed/unsupported RLE4 cases with precise errors.

RLE8 implementation and prior unit tests are byte-for-byte unchanged.
The previous RLE8 native suite's valid RLE4 blanket-refusal fixture is
replaced with an actual malformed RLE4 encoded row-overrun refusal:
coverage of invalid compression remains, with valid RLE4 now separately
verified rather than expected to fail.

Reproduce:
* `python3 tests/bmp_rle4_parity.py fixture /tmp/bmp-rle4.json`
* `node tests/upstream_bmp_rle4_reference.mjs frozen-upstream tests/bmp_rle4_fixture.json`
* `cargo +1.91.1 test --locked --lib image_write::rle -- --nocapture`
* `python3 tests/bmp_rle4_parity.py candidate` and existing RLE8/raster
  real native MCP fixtures.

## Actual validated staging evidence

Exact test-only candidate `452475ba41a7613318d03aefc28d75479adcdd31`,
[CI 51661992188](https://github.com/hctty27/ai-commander/actions/runs/51661992188),
job 159693239142 completed successfully. The generated fixture exactly
matched the committed fixture; frozen original compiled and pinned Rust
1.91.1 formatting/locked build passed.

331 PASS lines: twelve actual original write/read/append-refusal fixtures,
fourteen exact locked RLE4 RGB checks (including both exact resource bounds),
eleven existing exact RLE8 RGB checks, eighty-six real native RLE4 MCP
assertions (16 exact writes, 16 exact modes, 16 raw readbacks, 35
malformed/mode/type refusals unchanged, two path/symlink refusals, one
no-staging check), seventy-five real native RLE8 regression assertions and
133 existing raster regression assertions. Artifact 17799046828 GitHub
archive SHA-256 `133e16ae9825c66c10eb36446cd65634b6f1f34c4ea06fa6b803221c2334dcf2`.
No production release, new dependencies or Windows worker change.
