# Standard RGB555 and BGRX BI_BITFIELDS BMP parity

Grouped reference comparison: real DesktopCommanderMCP v0.3.9 frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, compiled using its locked npm
dependencies. Native baseline exact thirteenth staging
`589be7902c2ef3842ca271bde8f744536009eb13`, CI 51664909970, actual static
agent artifact 17801150413 archive SHA-256
`9c78028e4e85cae321ff1c0e7b74046ca93e96eda8b8619302131e8a4af2f7f1`
and server 17800612506
`6d086c3636bcc7b0a2d8dfeb29e4600f01fd8b5bb1ddea20bc7aa527e46c49d6`.
Archive and inner executable manifests were verified.

## Actual evidence and narrow change

The frozen original filesystem operations accepted 12 valid synthetic
RGB555/BGRX BI_BITFIELDS files and returned exact base64 and disk bytes,
refusing append unchanged. New fixtures cover both bottom-up/top-down,
odd/even width, required 16-bit row padding, zero/exact uncompressed image
size, and deliberate nonzero unused high bits. Native baseline refused all
22 valid create/rewrite/empty, exact-axis, near-byte and packed-word cases.
80 baseline PASS lines include 52 malformed/unsupported, three mode/type
refusals, two path/symlink refusals, and one no-stage check. Original's raw
byte acceptance of an image-labeled file is not raster-validity proof.

Microsoft [BITMAPINFOHEADER](https://learn.microsoft.com/windows/win32/api/wingdi/ns-wingdi-bitmapinfoheader)
describes fixed RGB masks and DWORD-aligned uncompressed stride, and
[16-bit RGB](https://learn.microsoft.com/en-gb/windows/win32/directshow/working-with-16-bit-rgb)
identifies RGB555 masks. The only added layouts are ordinary 40-byte
BITMAPINFOHEADER BI_BITFIELDS with:
* 16 bits, standard masks R=00007C00 G=000003E0 B=0000001F. Bit 15 is
  unused, not alpha.
* 32 bits, standard masks R=00FF0000 G=0000FF00 B=000000FF. The upper byte
  is unused, not alpha.

The separate validator requires exactly 66-byte pixel offset, mask order,
no optional palette/important colors, no alpha or arbitrary masks, checked
DWORD stride and exact remaining payload. Both signed-height orientations
and zero or exact uncompressed image size are accepted. The exact mandated
padding bytes and unused bits are part of the original representation, not
extra pixels; they are preserved in the returned file. Other DIB variants,
mask formats, gaps and trailing bytes remain explicitly refused. Existing
700,000 input byte/4096 axis/2M pixel/32 MiB decoder allocation and isolated
worker constraints remain. The existing image decoder validates the entire
bounded raster; the parent retains the exact caller-supplied bytes.

## Independent exact pixel results

The locked image-rs 0.25.9 crate (verified SHA-256
`e6506c6c10786659413faa717ceebcb8f70731c0a60cbae39795fdf114519c1a`)
produced actual RGB8, not RGBA, matching the independently computed expected
RGB of 12 fixtures. The RGB555 test exhaustively verifies all 65,536 packed
words in BOTH image orientations, including the unused bit. The BGRX test
checks every possible value of each selected R/G/B channel crossed with
each of the 256 unused high-byte values, in BOTH image orientations (six
65,536-word rasters), plus mixed-channel fixtures. This is exhaustive per
channel/unused-byte pair, not a claim to have tested all 2^32 packed words.
Near-byte and exact-axis rasters verify every pixel at both depths.
Independent Pillow 13 exactly matched the floor-rounded RGB555 expected
bytes for the complete word fixture and the directly extracted BGRX RGB
for those channel/unused-byte combinations. Locked decoder uses normalized
nearest RGB555 rounding (maximum one 8-bit channel difference from Pillow),
so exact equality across different rounding conventions is not claimed.
BGRX has no channel rounding.

Local pinned Rust 1.91.1 full actual module checks passed 11 tests, with
24 new exact pixel checks, all 36 prior RGB565/RLE4/RLE8 pixel checks, and
all 52 malformed/unsupported direct refusals. Existing RGB565 and RLE
helpers/unit tests are byte-for-byte unchanged. Only prior native RGB565
regression's now-valid blanket RGB555 denial is replaced by a genuinely
malformed truncated RGB555. Its other malformed bitfields fixtures remain.
This is not support for alpha, arbitrary masks, other headers, or Windows
isolated image worker.

Reproduce:
* `python3 tests/bmp_standard_bitfields_parity.py fixture /tmp/bmp-standard-bitfields.json`
* `node tests/upstream_bmp_standard_bitfields_reference.mjs frozen-upstream tests/bmp_standard_bitfields_fixture.json`
* `cargo +1.91.1 test --locked --lib image_write:: -- --nocapture`
* `python3 tests/bmp_standard_bitfields_parity.py candidate`
  (real isolated native MCP, exact bytes/mode/readback and atomic refusal)
  together with prior RGB565/RLE/raster tests.

## Actual validated grouped staging evidence

Exact test-only candidate `f3fc0efe5bb68f8ab8cb29a89e79be174ac6e6cb`,
[CI 51666929728](https://github.com/hctty27/ai-commander/actions/runs/51666929728),
job 159709561140 completed successfully. Generated and committed fixtures
matched exactly; real original compiled, Rust 1.91.1 formatting and locked
native build passed. 560 PASS lines: 12 actual original write/read/append
refusal fixtures; 24 exact new bitfields pixel checks including exhaustive
RGB555 and BGRX channel/unused-byte pairs; 36 prior exact BMP pixel checks;
124 real native grouped MCP assertions (22 exact writes, 22 file modes,
22 exact raw readbacks, 55 malformed/mode/type refusals unchanged, two
path/symlink refusals, one no-staging check); 70 RGB565, 86 RLE4, 75 RLE8
and 133 existing native raster regressions. Evidence artifact 17800329305
GitHub archive SHA-256
`4bbebeb853c87ffb2f77a0edbf204d3d85625d2f780182d560852b01dfc451f9`.
No new dependencies, release, deployment or Windows worker change.
