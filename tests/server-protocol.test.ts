import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { describe, expect, it } from "vitest";

describe("MCP server protocol", () => {
  it("starts over stdio and lists the read tools and the approval-gated change tools", async () => {
    // Listing tools never contacts the broker, so the socket need not exist.
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", "src/server.ts"],
      cwd: process.cwd(),
      env: { ...process.env, UNIFI_BROKER_SOCKET: "/nonexistent/broker.sock" },
      stderr: "pipe"
    });
    const client = new Client({ name: "unifi-mcp-test", version: "0.1.0" });

    try {
      await client.connect(transport);
      const { tools } = await client.listTools();

      expect(tools.map((tool) => tool.name)).toEqual([
        "unifi_list_clients",
        "unifi_list_devices",
        "unifi_list_networks",
        "unifi_list_wifi_broadcasts",
        "unifi_list_firewall_policies",
        "unifi_read",
        "unifi_internal_read",
        "unifi_inspect_device",
        "unifi_preview_change",
        "unifi_preview_batch",
        "unifi_apply_change"
      ]);
      for (const tool of tools) {
        expect(tool.annotations?.readOnlyHint).toBe(
          tool.name !== "unifi_apply_change"
        );
        expect(tool.outputSchema).toBeDefined();
      }
      expect(
        tools.find((tool) => tool.name === "unifi_apply_change")?.annotations
      ).toMatchObject({ destructiveHint: true, idempotentHint: false });

      const result = await client.callTool({
        name: "unifi_list_devices",
        arguments: {}
      });
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result.content)).toContain(
        "broker is not reachable"
      );
    } finally {
      await client.close();
    }
  });
});
