import { describe, expect, it } from "vitest";

import { UnifiBrokerError } from "../src/errors.js";
import type { BrokerJsonRequest } from "../src/lib/broker-client.js";
import { UnifiClient } from "../src/lib/unifi.js";
import { UnifiApiClient } from "../src/lib/unifi-api.js";
import {
  applyChangeSchema,
  internalReadSchema,
  previewBatchSchema,
  previewChangeSchema,
  readSchema
} from "../src/tools/api.js";
import { createTools } from "../src/tools/index.js";
import {
  listClientsSchema,
  listFirewallPoliciesSchema
} from "../src/tools/reads.js";
import { networkListSchema } from "../src/types.js";

const POLICY_ID = "6f000000-0000-4000-8000-000000000013";

function toolsWith(
  read: () => Promise<unknown>,
  write: (request: BrokerJsonRequest) => Promise<unknown> = async () => ({})
) {
  const tools = createTools(
    new UnifiClient({ read }),
    new UnifiApiClient({ request: write })
  );
  return (name: string) => tools.find((tool) => tool.name === name)!;
}

describe("tool schemas", () => {
  it("defaults and bounds the client list", () => {
    expect(listClientsSchema.parse({})).toEqual({ limit: 200 });
    expect(listClientsSchema.parse({ search: "  tv " }).search).toBe("tv");
    expect(() => listClientsSchema.parse({ limit: 501 })).toThrow();
    expect(() => listClientsSchema.parse({ search: "" })).toThrow();
    expect(() => listClientsSchema.parse({ type: "BLUETOOTH" })).toThrow();
  });

  it("includes system-defined firewall policies by default", () => {
    expect(listFirewallPoliciesSchema.parse({})).toEqual({
      userDefinedOnly: false
    });
  });
});

describe("tool handlers", () => {
  it("returns structured content that matches the declared output schema", async () => {
    const tool = toolsWith(async () => [
      { id: "n1", name: "Default", vlanId: 1, enabled: true, default: true }
    ])("unifi_list_networks");

    const response = await tool.handler({});

    expect(response.isError).toBeUndefined();
    expect(networkListSchema.parse(response.structuredContent).count).toBe(1);
  });

  it("reports invalid input and broker failures as readable tool errors", async () => {
    const getTool = toolsWith(async () => {
      throw new UnifiBrokerError("Broker: Gateway returned HTTP 401.");
    });

    expect(
      await getTool("unifi_list_clients").handler({ limit: 0 })
    ).toMatchObject({
      isError: true,
      content: [{ text: expect.stringContaining("limit:") }]
    });
    expect(await getTool("unifi_list_devices").handler({})).toEqual({
      isError: true,
      content: [{ type: "text", text: "Broker: Gateway returned HTTP 401." }]
    });
  });
});

describe("full API tools", () => {
  it("bounds reads and writes to documented operations and well-formed approvals", () => {
    expect(readSchema.parse({ operation: "getDnsPolicyPage" })).toEqual({
      operation: "getDnsPolicyPage",
      params: {}
    });
    expect(() => readSchema.parse({ operation: "deleteDnsPolicy" })).toThrow();
    expect(() =>
      previewChangeSchema.parse({ operation: "getDnsPolicyPage" })
    ).toThrow();
    expect(() =>
      readSchema.parse({
        operation: "getDnsPolicyPage",
        params: { filter: "x".repeat(1001) }
      })
    ).toThrow();
    expect(() =>
      applyChangeSchema.parse({
        changeId: "not-hex",
        approvalCode: "AB12-CD34"
      })
    ).toThrow();
  });

  it("checks parameter names before contacting the broker", async () => {
    const requests: BrokerJsonRequest[] = [];
    const tool = toolsWith(
      async () => [],
      async (request) => {
        requests.push(request);
        return {};
      }
    )("unifi_read");

    const response = await tool.handler({
      operation: "getAclRule",
      params: { ruleId: POLICY_ID }
    });

    expect(response.isError).toBe(true);
    expect(response.content[0]?.text).toBe(
      "getAclRule parameters: unknown ruleId; missing aclRuleId. Expected: aclRuleId."
    );
    expect(requests).toEqual([]);
  });

  it("sends reads and changes to the broker as JSON requests", async () => {
    const requests: BrokerJsonRequest[] = [];
    const getTool = toolsWith(
      async () => [],
      async (request) => {
        requests.push(request);
        return request.operation === "preview-change"
          ? {
              operationId: "updateDnsPolicy",
              kind: "update",
              method: "PUT",
              target: "sites/s/dns/policies/p",
              impact: {},
              current: {},
              body: {},
              diff: [],
              rollback: {},
              changeId: "0123456789abcdef",
              approvalExpiresInSeconds: 600
            }
          : { operationId: "getAclRule", result: { id: POLICY_ID } };
      }
    );

    await getTool("unifi_read").handler({
      operation: "getAclRule",
      params: { aclRuleId: POLICY_ID }
    });
    const preview = await getTool("unifi_preview_change").handler({
      operation: "updateDnsPolicy",
      params: { dnsPolicyId: POLICY_ID },
      changes: { ttlSeconds: 600 }
    });

    expect(requests).toEqual([
      {
        operation: "read-api",
        operationId: "getAclRule",
        params: { aclRuleId: POLICY_ID }
      },
      {
        operation: "preview-change",
        operationId: "updateDnsPolicy",
        params: { dnsPolicyId: POLICY_ID },
        changes: { ttlSeconds: 600 }
      }
    ]);
    expect(preview.structuredContent?.approval).toContain("pending");
    expect(preview.structuredContent?.approval).toContain("question tool");
  });

  it("inspects a device with its details and latest statistics together", async () => {
    const tool = toolsWith(
      async () => [],
      async (request) => ({
        operationId:
          request.operation === "read-api" ? request.operationId : "",
        result: {
          from: request.operation === "read-api" ? request.operationId : ""
        }
      })
    )("unifi_inspect_device");

    const response = await tool.handler({ deviceId: POLICY_ID });

    expect(response.structuredContent).toEqual({
      device: { from: "getAdoptedDeviceDetails" },
      latestStatistics: { from: "getAdoptedDeviceLatestStatistics" }
    });
  });

  it("passes the broker's refusal of an unapproved write through as a tool error", async () => {
    const tool = toolsWith(
      async () => [],
      async () => {
        throw new UnifiBrokerError(
          "Broker: No approved change is pending. Preview the change first."
        );
      }
    )("unifi_apply_change");

    const response = await tool.handler({
      changeId: "0123456789abcdef",
      approvalCode: "AB12-CD34"
    });

    expect(response).toEqual({
      isError: true,
      content: [
        {
          type: "text",
          text: "Broker: No approved change is pending. Preview the change first."
        }
      ]
    });
  });
});

describe("internal API tools", () => {
  it("sends named internal reads and checks internal write parameters", async () => {
    const requests: BrokerJsonRequest[] = [];
    const getTool = toolsWith(
      async () => [],
      async (request) => {
        requests.push(request);
        return request.operation === "read-internal"
          ? { read: "knownClients", count: 0, items: [] }
          : {
              operationId: "renameClient",
              kind: "update",
              method: "PUT",
              target: "api/s/default/rest/user/5f3c2b1a0d9e8f7a6b5c4d3e",
              impact: {},
              current: {},
              body: {},
              diff: [],
              rollback: {},
              changeId: "0123456789abcdef",
              approvalExpiresInSeconds: 600
            };
      }
    );

    await getTool("unifi_internal_read").handler({ operation: "knownClients" });
    await getTool("unifi_internal_read").handler({
      operation: "systemLog",
      params: { hours: 6 }
    });
    const wrong = await getTool("unifi_preview_change").handler({
      operation: "renameClient",
      params: { clientId: "5f3c2b1a0d9e8f7a6b5c4d3e" },
      changes: { name: "TV" }
    });
    await getTool("unifi_preview_change").handler({
      operation: "renameClient",
      params: { id: "5f3c2b1a0d9e8f7a6b5c4d3e" },
      changes: { name: "TV" }
    });

    expect(wrong.content[0]?.text).toBe(
      "renameClient parameters: expected only id."
    );
    expect(requests).toEqual([
      { operation: "read-internal", name: "knownClients", params: {} },
      {
        operation: "read-internal",
        name: "systemLog",
        params: { hours: 6 }
      },
      {
        operation: "preview-change",
        operationId: "renameClient",
        params: { id: "5f3c2b1a0d9e8f7a6b5c4d3e" },
        changes: { name: "TV" }
      }
    ]);
    expect(() => internalReadSchema.parse({ operation: "backups" })).toThrow();
  });
});

describe("batch tool", () => {
  it("checks every change's parameters, then sends one batch request", async () => {
    const requests: BrokerJsonRequest[] = [];
    const tool = toolsWith(
      async () => [],
      async (request) => {
        requests.push(request);
        return {
          batch: true,
          count: 2,
          items: [],
          rollback: [],
          changeId: "0123456789abcdef",
          approvalExpiresInSeconds: 600
        };
      }
    )("unifi_preview_batch");
    const rename = (id: string, name: string) => ({
      operation: "renameClient",
      params: { id },
      changes: { name }
    });

    const wrong = await tool.handler({
      changes: [
        rename("a", "Kitchen"),
        { ...rename("b", "Den"), params: { clientId: "b" } }
      ]
    });
    const ok = await tool.handler({
      changes: [rename("a", "Kitchen"), rename("b", "Den")]
    });

    expect(wrong.content[0]?.text).toBe(
      "Change 2: renameClient parameters: expected only id."
    );
    expect(ok.structuredContent?.approval).toContain("pending");
    expect(requests).toEqual([
      {
        operation: "preview-batch",
        changes: [
          {
            operationId: "renameClient",
            params: { id: "a" },
            changes: { name: "Kitchen" }
          },
          {
            operationId: "renameClient",
            params: { id: "b" },
            changes: { name: "Den" }
          }
        ]
      }
    ]);
    expect(() => previewBatchSchema.parse({ changes: [] })).toThrow();
  });
});
