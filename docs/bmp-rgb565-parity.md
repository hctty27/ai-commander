# Standard 16-bit RGB565 BI_BITFIELDS BMP parity

Reference: actual DesktopCommanderMCP v0.3.9 frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, compiled with its locked npm
dependencies. Native baseline: twelfth staging
`67415078daee51fd22aca9e72fd64d4e41287f9c`, CI 51662476375, static agent
artifact 17799391516 archive SHA-256
`5c3b4ce5a92915a044ce54dceffccb5725b0001f79ad7dcd90dc78c8981be5e0`
and server 17799231794
`23a43ae8f1abc2966ba9878bf138ea395fba070749add00c5a624071108f2cac`.
The archive and inner executable checksums were verified before real MCP
baseline tests.

## Actual original/native gap

Real original filesystem `writeFile/readFile` accepted seven valid synthetic
standard RGB565 files and retained the exact supplied bytes: odd/even rows,
both bottom-up and top-down orientation, explicit and zero uncompressed image
size, required nonzero scanline padding, and nontrivial color levels. Image
append was refused without mutation. Native baseline's framing check
refused every compression value other than the earlier RLE4/RLE8 paths and
BI_RGB, hence all twelve valid RGB565 cases refused, including exhaustive
packed-word, axis and near-byte bound fixtures. Baseline recorded 46 PASS
lines including unchanged 28 malformed/unsupported inputs, file/mode/type
and path refusals, and no staging leftovers. The original raw image handler
does not validate a raster, so permissive arbitrary byte behavior is not
copied.

## Scope and exact pixel oracle

The [Microsoft BITMAPINFOHEADER documentation](https://learn.microsoft.com/windows/win32/api/wingdi/ns-wingdi-bitmapinfoheader)
describes 16-bit BI_BITFIELDS RGB565, three explicit masks, uncompressed RGB
image size and DWORD-aligned row stride. The candidate supports exactly
40-byte BITMAPINFOHEADER, 16-bit BI_BITFIELDS, standard red/green/blue masks
F800/07E0/001F at the exact pixel offset 66, no alpha, palette, optional gap,
alternate masks or alternate headers. These disjoint masks are contiguous
and cover all sixteen bits, so every packed word has a defined RGB value.
Positive and negative heights preserve the established image dimensions
bounds. Checked row width/stride/payload computation requires precisely the
expected remaining bytes; nonzero declared image size must match the
payload. A zero image size is allowed for this uncompressed RGB layout.
Exactly required alignment bytes are ignored as padding, not pixels.
No trailing bytes, missing masks, inconsistent header/size, arbitrary
bitfields, extra colors or malformed dimensions are accepted. The existing
locked decoder still reads the complete raster under unchanged image
resource limits and the isolated worker; the parent writes exact original
bytes, not re-encoded data.

The independently computed nearest-scaled RGB oracle uses channel integer
normalization from 5/6/5 bits, without copying the decoder tables.
The verified image-rs 0.25.9 crate (SHA-256
`e6506c6c10786659413faa717ceebcb8f70731c0a60cbae39795fdf114519c1a`)
matched it exactly for all seven small fixtures and every one of the 65,536
packed words in BOTH top-down and bottom-up displays, with actual RGB8
output type. Pillow 13 independently matched the floor-scaled expected
RGB for all small fixtures and all 65,536 packed words. Different
8-bit rounding conventions differ by at most one channel unit;
this is not a claim of byte-identical decoded pixels across those two
different conversions. Original raw image bytes are identical.

Local pinned Rust1.91.1 compiled the exact candidate module and all seven
tests passed: eleven exact RGB565 checks (seven fixture, both exhaustive
orientations, 4096x1 axis and 349x999 near input byte limit), plus all
twenty-five existing RLE4/RLE8 pixel checks. All twenty-eight malformed
or unsupported RGB565 direct cases were refused. Existing 700,000 input
byte, 4096 axis, 2M pixel, 32 MiB decoder allocation and worker
CPU/wall/address-space bounds remain unchanged. Prior RLE4/RLE8 helpers,
unit tests and uncompressed path are unchanged; bitfields layout variants,
alpha and Windows worker remain unsupported.

Reproduce:
* `python3 tests/bmp_rgb565_parity.py fixture /tmp/bmp-rgb565.json`
* `node tests/upstream_bmp_rgb565_reference.mjs frozen-upstream tests/bmp_rgb565_fixture.json`
* `cargo +1.91.1 test --locked --lib image_write:: -- --nocapture`
* `python3 tests/bmp_rgb565_parity.py candidate` (real isolated native
  MCP, exact byte/mode/readback, atomic refusal) and prior RLE/raster tests.

## Actual validated staging evidence

Exact test-only candidate `c59b6752e783582d9dd94c11ea9fe21cb59ac3ae`,
[CI 51664528776](https://github.com/hctty27/ai-commander/actions/runs/51664528776),
job 159701620596 succeeded. Generated fixture exactly matched committed
fixture, real frozen source compiled, Rust 1.91.1 formatting and locked build
passed. 407 PASS lines: seven actual original write/read/append refusal
fixtures, 11 locked RGB565 exact pixel checks (including exhaustive 65,536
words in each orientation and axis/near-byte cases), 25 exact prior RLE
pixel checks, 70 real RGB565 native MCP assertions (12 exact writes, 12 exact
file modes, 12 exact raw readbacks, 31 malformed/mode/type unchanged
refusals, two path/symlink refusals and one no-staging check), 86 prior RLE4
native regressions, 75 prior RLE8 native regressions and 133 prior raster
regressions. Artifact 17800520780 GitHub reported archive SHA-256
`f922436fa33cf4ba5b7c0a15d433b10f91bdb877f6b212779bcda4a8b7b254a5`.
No release/deployment, new dependencies or Windows worker change.
