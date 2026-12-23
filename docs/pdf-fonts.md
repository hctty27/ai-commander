# Native Markdown PDF fonts

ASCII Markdown PDF generation works with the static Rust agent alone; no Node.js, Chromium, font service, or system library is required.

For Chinese and other supported left-to-right Unicode characters, install the **Noto Sans CJK SC Regular and Bold** static CFF fonts on the device, locally. The renderer subsets the glyphs into each PDF so the resulting document does not depend on the receiver having the fonts installed. Basic CJK line wrapping, mixed Latin/CJK, headings, bold, tables, page breaks, insertion, and Unicode document title are supported; italic uses a shear of the actual selected face. Full bidirectional shaping, combining marks, vertical layout, locale-specific glyph selection, emoji, arbitrary font selection, and precise Chromium CSS are not supported yet. Unsupported code points and missing glyphs return an error before any output is written.

## Debian / Ubuntu
Install distribution package `fonts-noto-cjk` through the operating system's normal package manager. It provides the fixed regular and bold TTC paths `/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc` and `NotoSansCJK-Bold.ttc` (Simplified Chinese face, index 2).

## Other distributions / CentOS 7
Obtain the official static OTF files from [Noto CJK Simplified Chinese fonts](https://github.com/notofonts/noto-cjk/tree/main/Sans/OTF/SimplifiedChinese) through a trusted release, and retain the included [OFL font license](https://github.com/notofonts/noto-cjk/blob/main/Sans/LICENSE). Install the two files as ordinary root-owned, non-agent-writable files under `/usr/share/ai-commander/fonts/` using the exact names:
- `NotoSansCJKsc-Regular.otf`
- `NotoSansCJKsc-Bold.otf`

The renderer does not download fonts, follow user-specified paths, or execute scripts. Files at these fixed locations take priority over the distribution TTC files. Each font is bounded at 24 MiB; the worker accepts at most 2,048 distinct Unicode/Latin scalars and the PDF output remains capped at 1 MiB. No font files are copied to the server by the application itself. Missing fonts produce an explicit error, not a blank or substituted glyph.
