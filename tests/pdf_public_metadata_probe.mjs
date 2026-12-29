// Test-only direct frozen parser/UI probe. Only synthetic allowed paths are passed.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { readFile } from "node:fs/promises";

const upstream = path.resolve(process.argv[2]);
const paths = JSON.parse(process.argv[3]);
if (!Array.isArray(paths) || paths.length !== 8 || paths.some(p => typeof p !== "string")) {
    throw new Error("expected eight isolated synthetic PDF paths");
}
const load = name => import(pathToFileURL(path.join(upstream, "dist", name)).href);
await load("bootstrap.js");
const { configManager } = await load("config-manager.js");
const { handleReadFile } = await load("handlers/filesystem-handlers.js");
const { pdf2mdPackage } = await load("tools/pdf/lib/pdf2md.js");
const { unpdfPackage } = await load("tools/pdf/extract-images.js");
await configManager.loadConfig();
for (const pkg of [pdf2mdPackage, unpdfPackage]) {
    await pkg.preload();
    if (!pkg.loaded) throw new Error("frozen PDF load failed: " + pkg.name + " " + pkg.error);
}
const { parse } = pdf2mdPackage.load();
const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const values = [];
for (const p of paths) {
    const bytes = await readFile(p);
    if (bytes.length > 65536) throw new Error("synthetic fixture exceeded limit");
    const parsed = await parse(new Uint8Array(bytes));
    const doc = parsed.pdfDocument;
    let physical;
    try {
        const m = parsed.metadata;
        if (!m || typeof m.info !== "object" || m.info === null) {
            throw new Error("frozen raw parser metadata structure changed");
        }
        physical = {
            topTitlePresent: own(m, "Title"),
            topAuthorPresent: own(m, "Author"),
            infoTitlePresent: own(m.info, "Title"),
            infoAuthorPresent: own(m.info, "Author"),
            infoTitle: m.info.Title ?? null,
            infoAuthor: m.info.Author ?? null,
            xmpTitle: m.metadata?.get("dc:title") ?? null,
            xmpCreator: m.metadata?.get("dc:creator") ?? null,
            pages: doc.numPages,
        };
    } finally {
        try { if (typeof doc.cleanup === "function") await doc.cleanup(false); } catch {}
        await doc.loadingTask.destroy();
    }
    const ui = await handleReadFile({ path: p, origin: "ui" });
    values.push({ physical, ui });
}
await new Promise(resolve => process.stdout.write("AIC_PDF_PHYSICAL_UI " + JSON.stringify(values) + "\n", resolve));
process.exit(0);
