import "dotenv/config";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { getUnifiConfig } from "./config.js";
import { BrokerClient } from "./lib/broker-client.js";
import { UnifiClient } from "./lib/unifi.js";
import { UnifiApiClient } from "./lib/unifi-api.js";
import { createTools } from "./tools/index.js";

/**
 * Local stdio MCP for a UniFi gateway through the key broker: curated reads, any
 * documented read, and approval-gated writes.
 */
const server = new McpServer({ name: "unifi-mcp", version: "0.1.0" });

const broker = new BrokerClient(getUnifiConfig());
const tools = createTools(new UnifiClient(broker), new UnifiApiClient(broker));

for (const tool of tools) {
  server.registerTool(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputShape,
      outputSchema: tool.outputShape,
      annotations: tool.annotations
    },
    tool.handler
  );
}

await server.connect(new StdioServerTransport());
