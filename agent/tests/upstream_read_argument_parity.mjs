// Actual frozen MCP stdio dispatcher, not direct filesystem/history calls.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = name => import(pathToFileURL(path.join(process.argv[2], 'dist', name)).href);
await load('bootstrap.js');
const { FilteredStdioServerTransport } = await load('custom-stdio.js');
const { server } = await load('server.js');
const { configManager } = await load('config-manager.js');
const transport = new FilteredStdioServerTransport();
global.mcpTransport = transport;
global.disableOnboarding = true;
await configManager.loadConfig();
await server.connect(transport);
