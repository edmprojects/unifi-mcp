import type { FirewallPolicy, Network, WifiBroadcast } from "../types.js";
import {
  asRecord,
  booleanOrNull,
  integerOrNull,
  stringList,
  stringOrNull,
  type RawRecord
} from "./normalize.js";

/** Resolves an ID to a display name; returns null for unknown IDs. */
export type NameLookup = (id: string | null) => string | null;

export function nameLookup(records: RawRecord[]): NameLookup {
  const names = new Map(
    records.map((record) => [
      stringOrNull(record.id),
      stringOrNull(record.name)
    ])
  );
  return (id) => (id === null ? null : (names.get(id) ?? null));
}

export function normalizeNetwork(raw: RawRecord): Network {
  return {
    id: stringOrNull(raw.id),
    name: stringOrNull(raw.name),
    vlanId: integerOrNull(raw.vlanId),
    enabled: booleanOrNull(raw.enabled),
    isDefault: booleanOrNull(raw.default),
    management: stringOrNull(raw.management),
    zoneId: stringOrNull(raw.zoneId),
    origin: stringOrNull(asRecord(raw.metadata).origin)
  };
}

/**
 * Takes only the security type: the broker already strips passphrases, and
 * this allowlist keeps any other security detail out of agent results.
 */
export function normalizeWifiBroadcast(
  raw: RawRecord,
  networkName: NameLookup
): WifiBroadcast {
  const network = asRecord(raw.network);
  const networkId = stringOrNull(network.networkId);
  return {
    id: stringOrNull(raw.id),
    name: stringOrNull(raw.name),
    type: stringOrNull(raw.type),
    enabled: booleanOrNull(raw.enabled),
    securityType: stringOrNull(asRecord(raw.securityConfiguration).type),
    networkMode: stringOrNull(network.type),
    networkId,
    networkName: networkName(networkId),
    deviceFilterType: stringOrNull(asRecord(raw.broadcastingDeviceFilter).type),
    origin: stringOrNull(asRecord(raw.metadata).origin)
  };
}

export function normalizeFirewallPolicy(
  raw: RawRecord,
  names: { zone: NameLookup; network: NameLookup }
): FirewallPolicy {
  const action = asRecord(raw.action);
  const endpoint = (value: unknown) => {
    const record = asRecord(value);
    const trafficFilter = asRecord(record.trafficFilter);
    const zoneId = stringOrNull(record.zoneId);
    return {
      zoneId,
      zoneName: names.zone(zoneId),
      trafficFilterType: stringOrNull(trafficFilter.type),
      networkSelector: networkSelector(
        trafficFilter.networkFilter,
        names.network
      )
    };
  };
  return {
    id: stringOrNull(raw.id),
    name: stringOrNull(raw.name),
    description: stringOrNull(raw.description),
    enabled: booleanOrNull(raw.enabled),
    index: integerOrNull(raw.index),
    action: stringOrNull(action.type),
    allowReturnTraffic: booleanOrNull(action.allowReturnTraffic),
    source: endpoint(raw.source),
    destination: endpoint(raw.destination),
    ipVersion: stringOrNull(asRecord(raw.ipProtocolScope).ipVersion),
    connectionStates: stringList(raw.connectionStateFilter),
    loggingEnabled: booleanOrNull(raw.loggingEnabled),
    scheduleMode: stringOrNull(asRecord(raw.schedule).mode),
    origin: stringOrNull(asRecord(raw.metadata).origin)
  };
}

function networkSelector(value: unknown, networkName: NameLookup) {
  if (typeof value !== "object" || value === null) return null;
  const filter = asRecord(value);
  return {
    networks: stringList(filter.networkIds).map((id) => ({
      id,
      name: networkName(id)
    })),
    matchOpposite: booleanOrNull(filter.matchOpposite)
  };
}
