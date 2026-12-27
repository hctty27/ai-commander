# Dashboard frontend

The Rust relay continues to serve the committed `web/index.html`, `web/dashboard.js` and `web/dashboard.css` at their existing URLs. It does not need Node.js, npm, a CDN or a frontend server. Frontend development uses Node.js 24+, the package-lock.json and exact dependency versions. From this directory:

    npm ci --ignore-scripts
    npm run build

Vite regenerates the two static assets in `../web`; commit the source and matching output together. CI verifies regeneration and actual browser interactions. The first migration uses Vue 3, TypeScript, Vite, tree-shaken Reka UI accessibility primitives (the component approach used by shadcn-vue), and selected Tailwind CSS utilities without its reset. Existing request/session behavior is retained in the legacy core while view components are migrated incrementally. There is no dependency or runtime change to the device agent.
