import type {
  ClientList,
  DeviceList,
  FirewallPolicyList,
  NetworkList,
  WifiBroadcastList
} from "../types.js";
import type { BrokerOperation, BrokerReader } from "./broker-client.js";
import { asRecordList, type RawRecord } from "./normalize.js";
import {
  nameLookup,
  normalizeFirewallPolicy,
  normalizeNetwork,
  normalizeWifiBroadcast
} from "./unifi-configuration-normalizers.js";
import {
  normalizeClient,
  normalizeDevice
} from "./unifi-inventory-normalizers.js";

export type ClientType = "WIRED" | "WIRELESS" | "VPN" | "TELEPORT";

export type ListClientsInput = {
  type?: ClientType;
  search?: string;
  limit: number;
};

/** Read-only gateway client returning normalized, agent-facing results. */
export class UnifiClient {
  constructor(private readonly broker: BrokerReader) {}

  /**
   * The broker always returns the full list, so filtering happens here.
   * `search` matches a case-insensitive substring of name, IP, or MAC address.
   */
  async listClients(input: ListClientsInput): Promise<ClientList> {
    const all = (await this.list("clients")).map(normalizeClient);
    const needle = input.search?.toLowerCase();
    const matched = all.filter(
      (client) =>
        (!input.type || client.type === input.type) &&
        (!needle ||
          [client.name, client.ipAddress, client.macAddress].some((field) =>
            field?.toLowerCase().includes(needle)
          ))
    );
    return {
      totalCount: all.length,
      matchedCount: matched.length,
      clients: matched.slice(0, input.limit)
    };
  }

  async listDevices(): Promise<DeviceList> {
    const devices = (await this.list("devices")).map(normalizeDevice);
    return { count: devices.length, devices };
  }

  async listNetworks(): Promise<NetworkList> {
    const networks = (await this.list("networks")).map(normalizeNetwork);
    return { count: networks.length, networks };
  }

  async listWifiBroadcasts(): Promise<WifiBroadcastList> {
    const [broadcasts, networks] = await Promise.all([
      this.list("wifi-broadcasts"),
      this.list("networks")
    ]);
    const networkName = nameLookup(networks);
    return {
      count: broadcasts.length,
      broadcasts: broadcasts.map((raw) =>
        normalizeWifiBroadcast(raw, networkName)
      )
    };
  }

  /** Keeps the gateway's order; `index` gives each policy's evaluation position. */
  async listFirewallPolicies(input: {
    userDefinedOnly: boolean;
  }): Promise<FirewallPolicyList> {
    const [policies, zones, networks] = await Promise.all([
      this.list("firewall-policies"),
      this.list("firewall-zones"),
      this.list("networks")
    ]);
    const names = { zone: nameLookup(zones), network: nameLookup(networks) };
    const normalized = policies
      .map((raw) => normalizeFirewallPolicy(raw, names))
      .filter(
        (policy) => !input.userDefinedOnly || policy.origin === "USER_DEFINED"
      );
    return { count: normalized.length, policies: normalized };
  }

  private async list(operation: BrokerOperation): Promise<RawRecord[]> {
    return asRecordList(await this.broker.read(operation), operation);
  }
}
