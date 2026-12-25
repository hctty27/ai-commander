# Test-only source recovery, incomplete fixture corpus

**Do not merge as-is. This is a recovery of previously tested code, not a runnable complete fixture suite or production PDF layout implementation.**

Base commit: b80811ea8db308a5b429697dda82067c965aaf40 (tree 9db86eb17ec32858df7d1d20e08f5c8bebc4e49c).
No dependency manifest/lock changes. Module compiled only when cfg(test, target_os = "linux", feature = "device-runtime").
Frozen behavioral reference DesktopCommanderMCP f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4, @opendocsg/pdf2md 0.3.6, unpdf 1.9.1 PDF.js 6.4.299 d0991a0d5. MIT license notices preserved byte-for-byte.

Historical local actual project Rust 1.91.1 locked device-runtime zlib-rs backend proof, before temporary checkout disappeared:
  cargo fmt --all -- --check; git diff --check: passed.
  cargo test --offline --locked --no-default-features --features device-runtime --lib pdf_layout_dev -- --test-threads=1 --nocapture
  5 passed; 0 failed; 67 filtered out; finished in 2.83s.
  173 synthetic PDFs / 183 pages / 279 streams; 66 transport controls (35 strict / 31 rejected); 68 lexical controls (14 accepted / 54 rejected).
  5 documents / 9 pages exact frozen typed IR; 3 whitespace oracle documents / 6 unsupported page controls; 9 whole-document fallback and incomplete-draft gate.
  Test binary SHA256 e2897095485e1c8044fb3c23f5927b9e98acb35553895265f0915e9638ad3b7e (binary not included).
  Default non-test cargo check --locked was interrupted, NOT verified.
  
All six Rust sources, both licenses, typed-ir-original.json and historical PDF SHA256SUMS are byte-exact recovery. The prior README describes the original complete corpus, not this recovery. Missing: all 185 actual synthetic PDFs (173+9+3), raw whitespace oracle log, lexical and transport manifests, remaining fixture generators, original typed_ir_oracle.mjs. Some earlier synthetic generator/proof scripts are retained in provenance, not guaranteed to regenerate the exact final fixture byte sequence. Any new corpus and oracle expectations must be independently generated, checked and tested; do not claim byte-identical regenerated files, or that the current source recovery was rebuilt. Existing historical SHA256SUMS records original PDFs, not recovered files. The following file hashes verify recovered source bytes only.

No default/runtime worker connection, typed transforms, new capabilities, or real user documents. No production, branch, PR, release, deployment or CI. The next step is controlled synthetic fixture reconstruction, revalidation and review; no worker enablement.
