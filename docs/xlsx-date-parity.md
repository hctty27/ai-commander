# XLSX date and elapsed-time compatibility

Frozen DesktopCommanderMCP v0.3.9 (f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4) uses ExcelJS 4.4.0. Its numeric date-format classifier removes bracket/quoted groups, then tests the remaining format string for date letters. Consequently, `[h]:mm:ss` reads as an ISO timestamp (including zero, negative serials and numeric cached formula results), while bracket-only `[h]`, `[mm]`, and `[ss].0` remain numeric, regardless of Excel's on-screen display.

The original uses the fixed 1899-12-30 or 1904-01-01 epoch plus rounded milliseconds, so serials before March 1900 differ from ordinary spreadsheet date libraries. The prior native read used Calamine's date/duration representation and returned the original synthetic fixture's early 1900 dates one day later, and elapsed formats as serials.

The bounded read path now identifies those numeric cached values using the ordinary styles part, preserves the exact XML serial, and converts the selected cells (including merged master lookups) using the original epoch and rounding. Literal text, booleans, general numbers and bracket-only numeric values retain the existing read path. It never evaluates formulas, follows external resources, writes files, alters permissions or bypasses existing archive/XML/extent/response bounds. This does not claim compatibility for unusual typed nonnumeric formula caches, nonstandard style-part layouts or dates beyond the Rust calendar range.

Synthetic fixture contains 24 cell variants in each of the two workbook epochs, including negative and zero serials, false leap day, fractional milliseconds, cached numeric formulas, default/custom formats, quoted literals and normal numbers/text/booleans. The separate reader script compares the frozen original records and the normal MCP smoke fixture tests the actual agent without a Node runtime.

`node tests/upstream_excel_date_reference.mjs /path/to/compiled/frozen/upstream`
