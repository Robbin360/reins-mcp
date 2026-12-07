#!/usr/bin/env node
import 'dotenv/config';
import { readFileSync } from 'node:fs';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

// Fuente única de versión: package.json de este repo (mismo valor en ambos repos).
const APP_VERSION: string = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8')
).version as string;

const baseUrl = (process.env.REINS_API_URL ?? 'https://reins-api.onrender.com').replace(/\/$/, '');
const remoteUrl = baseUrl.endsWith('/mcp') ? baseUrl : `${baseUrl}/mcp`;
const apiKey = process.env.REINS_API_KEY ?? '';

// Nunca imprimir la key: solo si está configurada.
console.error(`Reins MCP v${APP_VERSION} proxy → ${remoteUrl} keySet=${Boolean(apiKey)}`);

let remoteClient: Client | null = null;
let connecting: Promise<Client> | null = null;

async function getRemoteClient(): Promise<Client> {
  if (remoteClient) return remoteClient;
  if (!connecting) {
    connecting = (async () => {
      const transport = new StreamableHTTPClientTransport(new URL(remoteUrl), {
        requestInit: { headers: { authorization: `Bearer ${apiKey}` } },
      });
      const client = new Client({ name: 'reins', version: APP_VERSION });
      await client.connect(transport);
      remoteClient = client;
      return client;
    })().catch((error) => {
      connecting = null;
      throw error;
    });
  }
  return connecting;
}

// Servidor stdio: superficie idéntica al /mcp remoto (10 tools; 7 requieren key de aprobador).
const server = new Server({ name: 'reins', version: APP_VERSION }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => {
  const client = await getRemoteClient();
  return client.listTools();
});

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  try {
    const client = await getRemoteClient();
    return await client.callTool(request.params);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { content: [{ type: 'text', text: `Reins proxy error: ${message}` }], isError: true };
  }
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(`Reins MCP v${APP_VERSION} running on stdio (proxy)`);
}

main().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(1);
});
