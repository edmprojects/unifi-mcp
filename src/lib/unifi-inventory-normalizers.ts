import type { Client, Device } from "../types.js";
import {
  asRecord,
  booleanOrNull,
  stringList,
  stringOrNull,
  type RawRecord
} from "./normalize.js";

/**
 * Fields the gateway omits for a client, such as a VPN client's MAC address,
 * are null.
 */
export function normalizeClient(raw: RawRecord): Client {
  return {
    id: stringOrNull(raw.id),
    name: stringOrNull(raw.name),
    type: stringOrNull(raw.type),
    ipAddress: stringOrNull(raw.ipAddress),
    macAddress: stringOrNull(raw.macAddress),
    connectedAt: stringOrNull(raw.connectedAt),
    uplinkDeviceId: stringOrNull(raw.uplinkDeviceId),
    accessType: stringOrNull(asRecord(raw.access).type)
  };
}

export function normalizeDevice(raw: RawRecord): Device {
  return {
    id: stringOrNull(raw.id),
    name: stringOrNull(raw.name),
    model: stringOrNull(raw.model),
    state: stringOrNull(raw.state),
    ipAddress: stringOrNull(raw.ipAddress),
    macAddress: stringOrNull(raw.macAddress),
    firmwareVersion: stringOrNull(raw.firmwareVersion),
    firmwareUpdatable: booleanOrNull(raw.firmwareUpdatable),
    supported: booleanOrNull(raw.supported),
    features: stringList(raw.features),
    interfaces: stringList(raw.interfaces)
  };
}
