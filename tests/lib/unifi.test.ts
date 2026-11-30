import { describe, expect, it } from "vitest";

import type {
  BrokerOperation,
  BrokerReader
} from "../../src/lib/broker-client.js";
import { UnifiClient } from "../../src/lib/unifi.js";

const IOT_NETWORK_ID = "6a0b1c2d-0000-4000-8000-000000000030";
const IOT_ZONE_ID = "7a0b1c2d-0000-4000-8000-0000000000a1";
const GATEWAY_ZONE_ID = "7a0b1c2d-0000-4000-8000-0000000000a2";

/** Records shaped like the Network API spec's list responses. */
const FIXTURES: Record<BrokerOperation, unknown> = {
  clients: [
    {
      type: "WIRELESS",
      id: "c1",
      name: "Den TV",
      connectedAt: "2026-11-29T19:00:00Z",
      ipAddress: "192.168.30.20",
      access: { type: "DEFAULT" },
      macAddress: "aa:bb:cc:00:00:01",
      uplinkDeviceId: "d1"
    },
    {
      type: "WIRED",
      id: "c2",
      name: "Desk Mac",
      ipAddress: "192.168.1.50",
      access: { type: "DEFAULT" },
      macAddress: "aa:bb:cc:00:00:02"
    },
    { type: "VPN", id: "c3", name: "Phone VPN", access: { type: "VPN" } }
  ],
  devices: [
    {
      id: "d1",
      macAddress: "aa:bb:cc:00:00:10",
      ipAddress: "192.168.1.1",
      name: "Gateway",
      model: "UDM",
      state: "ONLINE",
      supported: true,
      firmwareVersion: "6.0.19",
      firmwareUpdatable: false,
      features: ["gateway", "switching", "accessPoint"],
      interfaces: ["ports", "radios"]
    }
  ],
  networks: [
    {
      management: "GATEWAY",
      id: IOT_NETWORK_ID,
      name: "IoT",
      enabled: true,
      vlanId: 30,
      metadata: { origin: "USER_DEFINED" },
      default: false,
      zoneId: IOT_ZONE_ID
    }
  ],
  "wifi-broadcasts": [
    {
      type: "STANDARD",
      id: "w1",
      name: "Home IoT",
      network: { type: "SPECIFIC", networkId: IOT_NETWORK_ID },
      enabled: true,
      metadata: { origin: "USER_DEFINED" },
      // The broker strips passphrases; this checks the normalizer drops any
      // other security detail too.
      securityConfiguration: {
        type: "WPA2_PERSONAL",
        presharedKeyNetworkIds: []
      },
      broadcastingDeviceFilter: null
    }
  ],
  "firewall-policies": [
    {
      id: "p1",
      enabled: true,
      name: "Block IoT gateway web admin",
      index: 10000,
      action: { type: "BLOCK" },
      source: {
        zoneId: IOT_ZONE_ID,
        trafficFilter: {
          type: "NETWORK",
          networkFilter: {
            networkIds: [IOT_NETWORK_ID, "removed-network"],
            matchOpposite: false
          }
        }
      },
      destination: { zoneId: GATEWAY_ZONE_ID, trafficFilter: { type: "PORT" } },
      ipProtocolScope: { ipVersion: "IPV4_AND_IPV6" },
      connectionStateFilter: ["NEW"],
      loggingEnabled: false,
      reportFlowEnabled: false,
      metadata: { origin: "USER_DEFINED" }
    },
    {
      id: "p2",
      enabled: true,
      name: "Allow return traffic",
      index: 1,
      action: { type: "ALLOW", allowReturnTraffic: true },
      source: { zoneId: GATEWAY_ZONE_ID },
      destination: { zoneId: "unknown-zone" },
      ipProtocolScope: { ipVersion: "IPV4" },
      loggingEnabled: false,
      metadata: { origin: "SYSTEM_DEFINED" }
    }
  ],
  "firewall-zones": [
    {
      id: IOT_ZONE_ID,
      name: "IoT",
      networkIds: [IOT_NETWORK_ID],
      metadata: {}
    },
    { id: GATEWAY_ZONE_ID, name: "Gateway", networkIds: [], metadata: {} }
  ]
};

function clientWith(overrides: Partial<Record<BrokerOperation, unknown>> = {}) {
  const fixtures = { ...FIXTURES, ...overrides };
  const reader: BrokerReader = {
    read: async (operation) => fixtures[operation]
  };
  return new UnifiClient(reader);
}

describe("UnifiClient clients", () => {
  it("normalizes every client type and keeps the total before filtering", async () => {
    const result = await clientWith().listClients({ limit: 200 });

    expect(result.totalCount).toBe(3);
    expect(result.clients[0]).toEqual({
      id: "c1",
      name: "Den TV",
      type: "WIRELESS",
      ipAddress: "192.168.30.20",
      macAddress: "aa:bb:cc:00:00:01",
      connectedAt: "2026-11-29T19:00:00Z",
      uplinkDeviceId: "d1",
      accessType: "DEFAULT"
    });
    expect(result.clients[2]).toMatchObject({ type: "VPN", macAddress: null });
  });

  it("filters by type and by a case-insensitive name, IP, or MAC substring", async () => {
    const client = clientWith();

    expect(
      (await client.listClients({ type: "WIRED", limit: 200 })).clients
    ).toHaveLength(1);
    expect(
      (await client.listClients({ search: "den tv", limit: 200 })).matchedCount
    ).toBe(1);
    expect(
      (await client.listClients({ search: "192.168.", limit: 200 }))
        .matchedCount
    ).toBe(2);
    expect(
      (await client.listClients({ search: "AA:BB:CC:00:00:02", limit: 200 }))
        .clients[0]?.name
    ).toBe("Desk Mac");
  });

  it("applies the limit after counting matches", async () => {
    const result = await clientWith().listClients({ limit: 1 });

    expect(result).toMatchObject({ totalCount: 3, matchedCount: 3 });
    expect(result.clients).toHaveLength(1);
  });

  it("accepts the original reader's four-field client records", async () => {
    const result = await clientWith({
      clients: [
        {
          name: "TV",
          ipAddress: "192.168.30.20",
          macAddress: "aa",
          type: "WIRELESS"
        }
      ]
    }).listClients({ limit: 200 });

    expect(result.clients[0]).toEqual({
      id: null,
      name: "TV",
      type: "WIRELESS",
      ipAddress: "192.168.30.20",
      macAddress: "aa",
      connectedAt: null,
      uplinkDeviceId: null,
      accessType: null
    });
  });

  it("rejects a non-list broker result instead of reporting no clients", async () => {
    await expect(
      clientWith({ clients: { data: [] } }).listClients({ limit: 200 })
    ).rejects.toMatchObject({
      code: "broker_bad_reply"
    });
  });
});

describe("UnifiClient configuration", () => {
  it("normalizes devices and networks", async () => {
    const client = clientWith();

    expect((await client.listDevices()).devices[0]).toMatchObject({
      name: "Gateway",
      state: "ONLINE",
      firmwareUpdatable: false,
      features: ["gateway", "switching", "accessPoint"]
    });
    expect((await client.listNetworks()).networks[0]).toEqual({
      id: IOT_NETWORK_ID,
      name: "IoT",
      vlanId: 30,
      enabled: true,
      isDefault: false,
      management: "GATEWAY",
      zoneId: IOT_ZONE_ID,
      origin: "USER_DEFINED"
    });
  });

  it("resolves Wi-Fi network names and exposes only the security type", async () => {
    const result = await clientWith().listWifiBroadcasts();

    expect(result.broadcasts[0]).toEqual({
      id: "w1",
      name: "Home IoT",
      type: "STANDARD",
      enabled: true,
      securityType: "WPA2_PERSONAL",
      networkMode: "SPECIFIC",
      networkId: IOT_NETWORK_ID,
      networkName: "IoT",
      deviceFilterType: null,
      origin: "USER_DEFINED"
    });
  });

  it("resolves firewall zone names, keeps gateway order, and filters to user-defined", async () => {
    const client = clientWith();
    const all = await client.listFirewallPolicies({ userDefinedOnly: false });

    expect(all.policies.map((policy) => policy.id)).toEqual(["p1", "p2"]);
    expect(all.policies[0]).toMatchObject({
      action: "BLOCK",
      allowReturnTraffic: null,
      source: {
        zoneId: IOT_ZONE_ID,
        zoneName: "IoT",
        trafficFilterType: "NETWORK"
      },
      destination: {
        zoneName: "Gateway",
        trafficFilterType: "PORT",
        networkSelector: null
      },
      connectionStates: ["NEW"]
    });
    expect(all.policies[1]).toMatchObject({
      allowReturnTraffic: true,
      destination: { zoneId: "unknown-zone", zoneName: null }
    });
    expect(
      (await client.listFirewallPolicies({ userDefinedOnly: true })).count
    ).toBe(1);
  });

  it("resolves network selector IDs to names and keeps unknown IDs", async () => {
    const [policy] = (
      await clientWith().listFirewallPolicies({ userDefinedOnly: true })
    ).policies;

    expect(policy?.source.networkSelector).toEqual({
      networks: [
        { id: IOT_NETWORK_ID, name: "IoT" },
        { id: "removed-network", name: null }
      ],
      matchOpposite: false
    });
  });

  it("reports an inverted network selector", async () => {
    const policies = FIXTURES["firewall-policies"] as Array<
      Record<string, unknown>
    >;
    const inverted = {
      ...policies[0],
      destination: {
        zoneId: GATEWAY_ZONE_ID,
        trafficFilter: {
          type: "NETWORK",
          networkFilter: { networkIds: [IOT_NETWORK_ID], matchOpposite: true }
        }
      }
    };

    const [policy] = (
      await clientWith({
        "firewall-policies": [inverted]
      }).listFirewallPolicies({
        userDefinedOnly: false
      })
    ).policies;

    expect(policy?.destination.networkSelector).toEqual({
      networks: [{ id: IOT_NETWORK_ID, name: "IoT" }],
      matchOpposite: true
    });
  });
});
