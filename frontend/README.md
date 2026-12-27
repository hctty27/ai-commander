# Dashboard frontend

The Rust relay continues to serve the committed `web/index.html`, `web/dashboard.js` and `web/dashboard.css` at their existing URLs. It does not need Node.js, npm, a CDN or a frontend server. Frontend development uses Node.js 24+, the package-lock.json and exact dependency versions. From this directory:

    npm ci --ignore-scripts
    npm run build

Vite regenerates the two static assets; the Node build also emits deterministic gzip/Brotli variants and representation ETags in `../web`; commit the source and matching output together. The browser downloads only its negotiated representation. Rust embeds precompressed bytes; no compressor or Node process runs on the server. The main/PR frontend build CI verifies regeneration. Existing browser CI exercises actual generated pages; only the development proof measures controlled mobile transfer and timing. The dashboard uses Vue 3, TypeScript, Vite, tree-shaken Reka UI accessibility primitives (the component approach used by shadcn-vue), and selected Tailwind CSS utilities without its reset. The header locale selector, device list, pairing/installation workflow and MCP connector are real Vue components. The existing request/session and login boundary stays in the core; components receive narrow callbacks without access to session credentials. There is no dependency or runtime change to the device agent.
