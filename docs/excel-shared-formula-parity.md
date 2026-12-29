# Excel shared-formula cache parity

Reference: actual DesktopCommanderMCP v0.3.9, frozen commit
`f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4`, locked ExcelJS 4.4.0.
Baseline: eighth staging commit `3372b0b2394cbfc30d7bd7ed96e1050312e9f131`,
actual isolated relay + pinned static agent artifacts from CI 51643533703.

## Reproduced difference

The original's rectangular B2:D4 shared formula yields:

```json
[[42,"[object Object]","[object Object]"],["[object Object]","[object Object]",{"error":"#N/A"}],["[object Object]","中文",12.5]]
```

The native baseline instead produced:

```json
[[42,0,false],["[object Object]",null,"[object Object]"],["[object Object]","中文",12.5]]
```

A vertical shared formula with Chinese text also returned a native read error
(`Xlsx error: fail to convert cell name: fail to convert cell name`), while
the original returned the existing typed caches without evaluating formulas.
ExcelJS reloads false/zero formula caches as absent and the original renderer
uses its object fallback; ordinary literal false/zero remain literal. Error
object, strings and nonzero caches retain their existing typed representation.

The locked calamine 0.30.1 formula reader expands only one axis of a rectangular
shared range, and its translation of formula text uses byte conversions that
can fail for Unicode. The native read renderer only needs to know which cells
contain formulas, not their expanded expressions.

## Scoped implementation

The already bounded worksheet XML scan indexes only encountered formula cells.
For a shared formula group, it retains an index, exact master position, valid
reference rectangle and followers. It checks the master is the rectangle's
top-left cell, reference extent is bounded by the existing preview cell limit,
every follower is within a real master range, and duplicate/missing/invalid
formula metadata is rejected. It does not allocate by numeric group index or
expand a range into individual cells. Cached values still come from calamine;
formulas are never evaluated, translated, fetched or executed. Existing
read/edit permissions, ZIP/XML validation, date rendering, range pagination
and other input bounds remain in force. Shared formula cell edits remain
refused; adjacent ordinary edits preserve the original shared formula XML
and unrelated package entries.

The synthetic golden fixture is generated with actual ExcelJS and observed
through the original read/edit handler, with 9 cases each for ordinary and
Unicode shared formulas and 9 post-edit cases. XLSM here is an ordinary OOXML
workbook using that extension; this does not claim macro creation/edit support.
The separate Office search worker still uses its existing formula-search path;
no worker, PDF, legacy Excel, macro or evaluator changes are included.

Verification:
* `node tests/upstream_excel_shared_formula_reference.mjs frozen-upstream tests/excel_shared_formula_fixture.json verify`
  (actual frozen source compiled and its locked dependencies installed).
* `python3 tests/excel_shared_formula_parity.py candidate` (real isolated relay
  and agent MCP, synthetic read/edit/negative/byte-preservation fixtures).
* `tests/windows_foreground_standard_account.ps1 -Agent target/debug/agent.exe -SharedFormulaFixture tests/excel_shared_formula_fixture.json`
  (actual native standard-account agent using synthetic loopback mock TLS wire;
  not a claim of actual relay pairing or Windows structured-write ACL tests).

## Actual validated preview evidence

Test-only candidate `1e4a658124d17a7a37f3b9ede33917e35a0a4d81`,
CI [51648009932](https://github.com/hctty27/ai-commander/actions/runs/51648009932):
both jobs completed successfully. Linux job 159646685620 logged 33 PASS
lines (one actual original verification + 32 real native MCP assertions).
Windows job 159646686080 logged 88 PASS lines, including 54 exact original
read responses (both connections, both extensions and the Unicode workbook),
two invalid membership refusals, four unchanged synthetic file hashes, actual
standard account elevation boundary, state/history/foreground lifecycle and
full fixture/account/profile cleanup. Windows used the existing synthetic
loopback mock wire; it does not prove Windows structured-write permissions or
the disabled isolated document worker.

Evidence artifacts (GitHub reported archive SHA-256):
* Linux 17792448402: `7206e147acadb083b5fb1565a157d33370431f488dc901ff1cc8909449a1f0a6`.
* Windows 17793866948: `7a9fe8dea7dddf3baba0012792a8fc91ef5a22bb8de9def986b1e7ae2003a725`.

The stand-alone direct parser also passed 27 exact original responses and
5 invalid shared reference checks. No new dependencies and no production
deployment or release.
