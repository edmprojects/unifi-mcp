import { describe, expect, it } from "vitest";

import type { BrokerJsonRequest } from "../../src/lib/broker-client.js";
import { UnifiApiClient } from "../../src/lib/unifi-api.js";

/** Documented app IDs: category × 65536 + the app's number in its category. */
const APPS: Record<number, string> = {
  [4 * 65536 + 94]: "Netflix",
  [4 * 65536 + 150]: "YouTube",
  94: "Not Netflix: app 94 of category 0"
};
const CATEGORIES = [
  { id: 4, name: "Media streaming services" },
  { id: 13, name: "Web services" }
];

function trafficClient(appIds: number[]) {
  const requests: BrokerJsonRequest[] = [];
  const app = (application: number) => ({
    application,
    category: 4,
    total_bytes: 1000
  });
  const client = new UnifiApiClient({
    request: async (request) => {
      requests.push(request);
      if (request.operation === "read-internal") {
        return {
          read: "traffic",
          count: 1,
          items: [
            {
              total_usage_by_app: appIds.map(app),
              client_usage_by_app: [
                {
                  client: { mac: "aa:bb:cc:00:00:01" },
                  usage_by_app: [app(appIds[0]!)]
                }
              ]
            }
          ]
        };
      }
      if (
        request.operation === "read-api" &&
        request.operationId === "getDpiApplicationCategories"
      ) {
        return { result: { data: CATEGORIES } };
      }
      if (request.operation === "read-api") {
        const filter = String(request.params?.filter);
        const ids = filter.slice("id.in(".length, -1).split(",").map(Number);
        return {
          result: {
            data: ids
              .filter((id) => id in APPS)
              .map((id) => ({ id, name: APPS[id] }))
          }
        };
      }
      throw new Error(`unexpected ${request.operation}`);
    }
  });
  return { client, requests };
}

describe("traffic app names", () => {
  it("names every app by category and number, and leaves an unknown one null", async () => {
    const { client } = trafficClient([94, 150, 999]);

    const result = await client.readInternal("traffic", { hours: 24 });

    type Entry = Record<string, unknown>;
    const [item] = result.items as Array<{
      total_usage_by_app: Entry[];
      client_usage_by_app: Array<{ usage_by_app: Entry[] }>;
    }>;
    expect(
      item!.total_usage_by_app.map((entry) => entry.applicationName)
    ).toEqual(["Netflix", "YouTube", null]);
    expect(item!.total_usage_by_app[0]!.categoryName).toBe(
      "Media streaming services"
    );
    expect(item!.client_usage_by_app[0]!.usage_by_app[0]).toMatchObject({
      applicationName: "Netflix",
      categoryName: "Media streaming services"
    });
  });

  it("asks for app names in pages of 100 IDs that fit the broker's filter limit", async () => {
    const ids = Array.from({ length: 250 }, (_, index) => 60000 + index);
    const { client, requests } = trafficClient(ids);

    await client.readInternal("traffic");

    const filters = requests
      .filter(
        (request) =>
          request.operation === "read-api" &&
          request.operationId === "getDpiApplications"
      )
      .map((request) =>
        request.operation === "read-api" ? String(request.params.filter) : ""
      );
    expect(filters).toHaveLength(3);
    for (const filter of filters)
      expect(filter.length).toBeLessThanOrEqual(1000);
  });

  it("leaves other internal reads untouched", async () => {
    const { client, requests } = trafficClient([94]);

    await client.readInternal("health");

    expect(requests).toHaveLength(1);
  });
});
