# Bounded local read-argument advisory

Reference: public Desktop Commander MCP v0.3.9,
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`. Baseline:
`df890b02f559fd4f1adfd04e871eb66d13be6d08`.

The original's actual MCP stdio dispatcher prepends a warning when callers
provide unsupported top-level argument names. Ordinary read calls that supplied
`view_range`, `includeHash`, `recursive` or a batch `length` previously looked
successful without explaining that the parameter was ignored.

This candidate adds the exact one-key warning on an **immediate successful
ordinary local LLM text result** for read_file, get_file_info, list_directory,
and read_multiple_files. Supported names appear in the original order. Multiple
ignored names are sorted by the relay's existing JSON map representation; the
original preserves input order. No global JSON feature or transport change is
required.

The warning only contains bounded fixed public names: the four observed
mistakes plus the existing public read argument names when unsupported by the
selected tool. At most eight names, up to 64 ASCII bytes per key, and a bounded
warning are permitted. Any other name suppresses the entire advisory. No
value, arbitrary name, nested option, or deviceId is reflected. This is a
deliberate safe subset, not full arbitrary-name parity.

After existing selected-device authentication, the static hint is computed;
only after dispatch completes and stores/audits the original result may the
MCP presentation prepend it. Device policy, agent execution, agent history,
relay retention and deferred result retrieval are unchanged. The original
can retain warnings via post-history output mutation; the candidate does not.
It intentionally also skips UI origin, public URL, all errors, partial file
errors/list warnings/denials, binary instructions, image blocks, and deferred
results. Original UI/returned errors can have warnings; this candidate keeps
the current first-block consumer and refusal contracts intact.

The exact encoded warning block size plus one array comma is checked against
existing 1 MiB result and 850000-byte batch-content caps. Ordinary read_file
also conservatively requires combined text payload plus warning within 128
KiB. No existing data is deleted or shortened for a warning; if there is
insufficient space or the content is not an ordinary text result, it is
returned unchanged. No serialized measurement is performed for calls without
an eligible advisory.

Actual local validation:
- Pinned Rust 1.91.1 formatting check and locked agent/server build, 79 library
  tests green; three new tests verify finite whitelist, exact encoded cap
  boundaries (limit-1/limit/limit+1), and immutable blocked/partial/binary/
  deferred envelopes.
- Actual frozen stdio dispatcher compiled from its public locked source
  (installation scripts disabled), actual native MCP with fresh read-only
  paired agent: **67 PASS**. Four exact single-key warnings and results
  (get_file_info normalized only mutable timestamps); sorted multi-key
  difference, no value reflection, safe skips, actual near-cap text and
  aggregate-cap refusal, auth/device/path denials, UI content/metadata,
  retained result and agent history unchanged.
- Candidate-only `python3 tests/read_advisory_parity.py candidate`: **53 PASS**.
  Optional second argument is the exact built frozen upstream directory.
- Prior strict local argument regression: **130 PASS**.
- Actual deferred completion was not manufactured; its unchanged envelope is
  verified by the unit test and the presentation-only source scope.

Only fresh synthetic local data and the loopback MCP transport were used.
No production changes, external URL fetch, or user device access.
