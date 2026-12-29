// Public immutable release objects only. Current alias, locale scripts,
// metadata, auth, MCP and the rest of the zone never match this route.
const HOST = "ai-commander.hcsi.cc";
const versionPattern = /^v(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/;
const scripts = new Set(["linux.sh", "windows.ps1", "windows-repair.ps1"]);
const suffixes = ["linux-x86_64-agent.tar.gz", "windows-x64-agent.zip", "linux-x86_64-server.tar.gz"];
export function versionParts(v) {
  if (!versionPattern.test(v)) return undefined;
  const n = v.slice(1).split(".").map(Number);
  return n.some(Boolean) && n.every(x => x <= 2097151) ? n : undefined;
}
function isActivated(requested, active) {
  const a = versionParts(active), r = versionParts(requested);
  if (!a || !r) return false;
  for (let i=0; i<3; i++) if (a[i] !== r[i]) return a[i] > r[i];
  return true;
}
export function match(request, host=HOST) {
  const u = new URL(request.url);
  if (u.protocol !== "https:" || u.hostname !== host || u.port || u.search ||
      request.method !== "GET" || request.headers.has("Range") ||
      request.headers.has("If-None-Match") || request.headers.has("If-Modified-Since")) return;
  const [, install, version, name, filename, extra] = u.pathname.split("/");
  if (install !== "install" || !versionParts(version) || extra !== undefined) return;
  if (filename === undefined && scripts.has(name)) return {version, component: name === "linux.sh" ? "linux" : "windows", key: version + "/" + name, mime:"text/plain; charset=utf-8"};
  if (name === "packages" && suffixes.some(s => filename === "ai-commander-" + version + "-" + s))
    return {version, component: filename.endsWith("-server.tar.gz") ? "cloud" : filename.endsWith(".zip") ? "windows" : "linux", key: version + "/packages/" + filename, mime:"application/octet-stream"};
}
function noStore(response) {
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(response.body, {status:response.status, headers});
}
export async function serve(request, env, ctx, origin=fetch, edgeCache=caches.default) {
  const host = env.RELEASE_HOST || HOST;
  if (!/^[a-z0-9.-]+$/.test(host)) return origin(request);
  const item = match(request, host);
  if (!item) return origin(request);
  // Always use the live Cloud release metadata, never an R2 latest pointer.
  // On rollback, including a cache hit from a later release, fall back to Cloud.
  try {
    let meta = await origin(new Request("https://" + host + "/install/" + item.component + "-release.json", {cache:"no-store", redirect:"manual"}));
    // Frozen unified Cloud releases did not expose the Cloud-specific route.
    if (item.component === "cloud" && (!meta.ok || !meta.headers.get("Content-Type")?.startsWith("application/json")) && isActivated(item.version, "v0.3.9"))
      meta = await origin(new Request("https://" + host + "/install/linux-release.json", {cache:"no-store", redirect:"manual"}));
    if (!meta.ok || !meta.headers.get("Content-Type")?.startsWith("application/json")) return origin(request);
    const active = await meta.json();
    if (!isActivated(item.version, active.version)) return origin(request);
    // Strip arbitrary user headers/cookies from the public immutable cache key.
    const cacheKey = new Request(request.url, {method:"GET"});
    const cached = await edgeCache.match(cacheKey);
    if (cached) return noStore(cached);
    const object = await env.RELEASES.get(item.key);
    if (!object) return origin(request);
    const sha = object.customMetadata?.sha256;
    if (!sha || !/^[a-f0-9]{64}$/.test(sha) || object.size <= 0 || object.size > 67108864) return origin(request);
    const headers = new Headers({
      "Content-Type": item.mime, "Content-Length": String(object.size),
      "X-Content-Type-Options":"nosniff", "X-AIC-Download-Source":"r2",
      "Cache-Control":"public, max-age=31536000, immutable",
    });
    const response = new Response(object.body, {headers});
    // Cache immutable bytes internally while keeping the existing update
    // protocol's strict no-store response to the caller.
    ctx.waitUntil(edgeCache.put(cacheKey, response.clone()).catch(() => {}));
    return noStore(response);
  } catch (_) {
    return origin(request);
  }
}
export default {fetch:serve};
