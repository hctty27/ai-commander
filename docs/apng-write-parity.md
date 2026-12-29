# Bounded animated PNG write parity

Frozen original DesktopCommanderMCP v0.3.9 commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4` recognizes PNG (including
APNG content with the `.png` suffix); its image handler Base64-decodes and
writes the supplied bytes, rejecting append. The real original
`handleWriteFile`, built from its exact npm lock and TypeScript sources,
wrote eight synthetic valid APNG variants and one ordinary PNG byte-for-byte.
Independent Pillow 13.0 decoded all actual frames except the two Adam7 cases;
FFmpeg decoded both full animations for those cases (Pillow's interlaced
APNG path raised a decoder API argument error). The checksum-verified seventh
integration `8d0ac0aff230f7deb69adc4e11f2661d36419c98` real MCP baseline rejected
all eight previously unsupported animations without changing existing bytes or
mode; the ordinary PNG write/read regression passed (11 native baseline checks).

The PNG validator keeps the existing still-PNG path unchanged. When animation
chunks are present, a separate bounded preflight verifies IHDR/canvas,
all chunk lengths and CRCs, single animation control and exact frame count,
continuous APNG sequence numbers, IDAT ordering, optional included default
frame or independent default image, complete fdAT streams, frame geometry,
disposal/blend values and exact IEND with no following bytes. Empty
IDAT/fdAT payload chunks remain legal as long as the complete stream contains
image data. Both legal acTL/initial fcTL orders are accepted.

The existing 700,000-byte input, 4096-per-axis, 2M per-canvas pixels, 32MiB
decoder allocation and private Linux document worker limits remain. At most
32 raw raster images (including a separate default) and 8M cumulative canvas
pixels are permitted, checked before expansion. Each raster independently
checks its full zlib stream with a bounded 32KiB buffer, including Adler-32,
exact expected per-row/filter-byte length (Adam7 passes included), and no
trailing compressed bytes. The direct `png` 0.18.1 decoder then processes every
real subframe including a separate default image and the trailer, verifies
frame control/dimensions exactly, and reuses one bounded identity output
buffer with its size subtracted from the decoder's allocation allowance.
No animation is composited, reconstructed, transcoded, or returned to the
parent; the existing guarded atomic writer publishes only the exact original
authorized bytes. Packed indexed samples are checked within their actual
palette and row bounds. Adam7 sub-byte frames clear the reusable buffer because
the verified library implements packed expansion with bitwise OR. The optional
direct PNG dependency is the same package, version, checksum, and features
already pulled by `image`; root Cargo.lock gains only a single `png` dependency
entry, no other package or version changes.

The W3C [PNG Third Edition specification](https://www.w3.org/TR/png-3/)
documents both default roles, frame controls, zero-length chunks, CRC,
sequence and Adam7. The existing bounded writer intentionally rejects APNG
streams with extra bytes after zlib StreamEnd, even though innocuous unused
padding at the last IDAT is permitted for decoders by PNG3; it does not mimic
the original's unconditional acceptance of malformed/over-limit image bytes.
A separate default consumes a frame-budget slot, so an otherwise valid 32-frame
animation plus unrelated default exceeds the supported budget. The original
does not recognize the separate `.apng` file suffix in its image handler; no
new suffix was added. Advanced metadata/format-rendering fidelity is not
claimed. Windows document worker remains disabled and no file-access or
authorization policy changes. Static PNG, JPEG, BMP, GIF, and WebP retain their
existing paths/security limits.

Run `python3 tests/apng_write_parity.py candidate [path/to/frozen-upstream]`
after building debug agent/server; the optional `--pillow` independently
checks valid fixtures with real Pillow and FFmpeg on local development systems.
Use `AIC_APNG_BIN` to select a separately digest-verified artifact directory and
`baseline` mode to observe unsupported previous behavior. Regression data is
synthetic, generated locally with Python standard library; no user files or
external image fetches. A small isolated parser probe with pinned Rust 1.91.1
and matching exact existing dependency versions passed 32/32 (8 valid, 24
invalid/over-limit cases) before actual candidate MCP CI. This is validation
parity, not an original unsafe-write security downgrade or claim of identical
codec rendering/performance; no production deployment.

## Actual candidate verification
Run [51643058227](https://github.com/hctty27/ai-commander/actions/runs/51643058227)
on exact probe head `840a8fe18a1f6c945be4cf7c339da1c64a207161`, job
`159630229477`, passed the actual frozen original build, Rust 1.91.1
rustfmt and locked native agent/server build, 9/9 frozen original exact byte
writes, 51/51 actual MCP APNG/PNG checks (including 24 later/default damaged
or over-limit fixtures, two explicit frame/canvas cap errors, safe existing
and fresh file permissions, capability escape/append refusal and recovery),
and all 133 previous image-format regression checks (193 PASS lines total).
Artifact `17791576066`, SHA256
`7e872ba48f5a63155f666c60a7a3ba29912587ce6197aadcd9e9856283f0ea1c`,
contains exact head, native executable checksums, APNG and old-image logs.
No security or deployment policy changed.
