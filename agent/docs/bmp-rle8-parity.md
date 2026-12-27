# Bounded BI_RLE8 BMP image write parity

Reference: actual DesktopCommanderMCP v0.3.9, frozen source commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, original locked npm dependencies.
Baseline: tenth staging `8fa4d2c038022a4fe1cd900d375033a7494723f7`,
CI 51654250645, actual static agent artifact 17795003519
(archive SHA-256 `6e6c4a86f52980aba28abfe4d21cff52ec4849f1bb75ea285a9b8decc9def0ae`)
and server 17795492601
(`3545b1f499b4afae49c86d7640ee0d050db9fb818c96b61f6b1e409931a453a2`)
with verified archive and inner executable manifests.

## Observed original/native difference

The actual original filesystem `writeFile/readFile` accepted nine valid
synthetic BI_RLE8 BMPs with exact raw base64/truncated-free file contents,
including encoded, absolute, horizontal/vertical delta, EOL or early EOB,
complete nonblack palette-zero, default 256-color palette, and maximum
255-byte runs. Original image append refused without mutation.
The tenth real isolated native relay/agent MCP refused all 13 valid
create/rewrite/empty/limit-bound cases because its BMP framing check rejected
all compression types. The baseline regression recorded 49 PASS lines
including unchanged invalid files and permissions, unsupported modes, path
boundaries and no staging leftovers.

Original is a raw byte handler, not a raster validator: never copy its
acceptance of arbitrary image-labeled bytes. The [Microsoft BI_RLE8
compression specification](https://learn.microsoft.com/en-us/windows/win32/gdi/bitmap-compression)
defines encoded and absolute commands, EOL/delta/EOB, and zero padding
for odd absolute runs. The actual locked image-rs 0.25.9 decoder
(archive SHA-256 `e6506c6c10786659413faa717ceebcb8f70731c0a60cbae39795fdf114519c1a`)
can clamp overlong encoded runs, pad absent palette entries and stop after
the last EOL without consuming EOB. Therefore its decode result alone is
not proof of complete stream validity.

## Scoped correction

Only ordinary 40-byte BITMAPINFOHEADER, bottom-up 8-bit BI_RLE8 is enabled.
Retain the existing BMP exact file length/reserved bytes, dimensions,
planes/depth and worker bounds. Require exact compressed size and palette
offset, declared/default colors (at most 256), valid important color count,
zero RGBQUAD reserved bytes. Validate every encoded/absolute index and
run against actual palette and row, odd absolute zero padding, finite
monotone cursor, delta coordinates, EOL row bounds, one actual EOB exactly
at EOF. No bytes beyond EOB, no ignored missing EOB, no expansion into a
second raster. Then the existing locked image decoder still decodes the
entire bounded output. The parent publishes the exact supplied bytes,
with its existing atomic, permission, type, path and explicit mode checks.

The decoder fills omitted pixels with RGB black; sparse RLE8 is supported
only when palette index zero is black (unambiguous default). Fully specified
pixels can use a nonblack index zero. Sparse nonblack palettes remain an
explicit unsupported valid variant, as do non-standard gaps, alternative
compressed DIBs, RLE4 and bitfields. No broader codec, metadata, worker or
Windows support, and no changes to uncompressed BMP.

Known-pixel fixture tests assert actual decoded dimensions and every RGB
byte for all nine fixtures. Independent Pillow 13 verified five of these
exactly; Pillow rejected the other four sparse/EOB cases rather than
furnishing pixels, so those use the specification-derived explicit
expected raster compared against actual locked decoding. Also decode both
full 4096x1 axis bound and 2000x1000 exact 2,000,000-pixel bound, checking
every red pixel. The full module compiled in a pinned Rust 1.91.1 local
probe and accepted those eleven positive pixel checks, with all thirty
malformed/unsupported inputs refused. Existing limits (700,000 compressed
bytes, 4,096 axis and 2,000,000 pixels, 32 MiB decoder allocation; isolated
worker CPU/wall/address-space constraints unchanged) remain.

Reproduce:
* `python3 tests/bmp_rle8_parity.py fixture /tmp/bmp-rle8.json` (synthetic
  fixture generator; exact committed fixture retained).
* `node tests/upstream_bmp_rle8_reference.mjs frozen-upstream tests/bmp_rle8_fixture.json`
* `cargo +1.91.1 test --locked --lib image_write::rle8_tests -- --nocapture`
* `python3 tests/bmp_rle8_parity.py candidate` (real isolated relay and
  agent MCP, exact bytes/permissions, entire worker validation, refusal).

## Actual validated preview evidence

Exact test-only candidate `229f7ab55b1a88c5a522b9c3c6b5143ba5fa1082`,
[CI 51656927440](https://github.com/hctty27/ai-commander/actions/runs/51656927440),
job 159676484736 succeeded. The generated fixture exactly matched the committed
fixture; actual frozen original compiled, Rust 1.91.1 formatting and locked
build passed. 228 PASS lines: nine actual original write/read/append-refusal
fixtures, eleven locked exact RGB checks (including both exact resource
bounds), seventy-five actual native MCP assertions (13 exact supplied byte
writes +13 mode checks +13 exact BMP readbacks, 33 malformed/mode/existing
type refusals unchanged, two path/symlink refusals and one no-stage check),
and 133 existing PNG/JPEG/GIF/WebP/static BMP raster regression assertions.
No source or dependency changes outside the image validator and synthetic
test/docs. GitHub evidence archive 17796837143 reported SHA-256
`f5f742dd4a9cb70364a0967c4002629a17b349fbbf32ab8884e4189e126e0c72`.
This is a verified independent staging candidate, not a deployment/release.
