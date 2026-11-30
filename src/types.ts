import { z } from "zod";

/*
 * Agent-facing result shapes. Each schema is both the TypeScript type and the
 * tool's declared outputSchema, so the SDK rejects a result that drifts from it.
 * Fields the gateway may omit are nullable rather than optional, so agents see
 * the full shape on every record.
 */

const text = z.string().nullable();
const flag = z.boolean().nullable();

export const clientSchema = z.object({
  id: text,
  name: text,
  type: text,
  ipAddress: text,
  macAddress: text,
  connectedAt: text,
  uplinkDeviceId: text,
  accessType: text
});

export const clientListSchema = z.object({
  totalCount: z.number().int(),
  matchedCount: z.number().int(),
  clients: z.array(clientSchema)
});

export const deviceSchema = z.object({
  id: text,
  name: text,
  model: text,
  state: text,
  ipAddress: text,
  macAddress: text,
  firmwareVersion: text,
  firmwareUpdatable: flag,
  supported: flag,
  features: z.array(z.string()),
  interfaces: z.array(z.string())
});

export const deviceListSchema = z.object({
  count: z.number().int(),
  devices: z.array(deviceSchema)
});

export const networkSchema = z.object({
  id: text,
  name: text,
  vlanId: z.number().int().nullable(),
  enabled: flag,
  isDefault: flag,
  management: text,
  zoneId: text,
  origin: text
});

export const networkListSchema = z.object({
  count: z.number().int(),
  networks: z.array(networkSchema)
});

export const wifiBroadcastSchema = z.object({
  id: text,
  name: text,
  type: text,
  enabled: flag,
  securityType: text,
  /** NATIVE uses the access point's native network; SPECIFIC names one. */
  networkMode: text,
  networkId: text,
  networkName: text,
  deviceFilterType: text,
  origin: text
});

export const wifiBroadcastListSchema = z.object({
  count: z.number().int(),
  broadcasts: z.array(wifiBroadcastSchema)
});

/**
 * Set when the traffic filter selects networks. With `matchOpposite`, the
 * policy matches every network except those listed.
 */
const firewallNetworkSelectorSchema = z.object({
  networks: z.array(z.object({ id: z.string(), name: text })),
  matchOpposite: flag
});

const firewallEndpointSchema = z.object({
  zoneId: text,
  zoneName: text,
  trafficFilterType: text,
  networkSelector: firewallNetworkSelectorSchema.nullable()
});

export const firewallPolicySchema = z.object({
  id: text,
  name: text,
  description: text,
  enabled: flag,
  index: z.number().int().nullable(),
  action: text,
  allowReturnTraffic: flag,
  source: firewallEndpointSchema,
  destination: firewallEndpointSchema,
  ipVersion: text,
  connectionStates: z.array(z.string()),
  loggingEnabled: flag,
  scheduleMode: text,
  origin: text
});

export const firewallPolicyListSchema = z.object({
  count: z.number().int(),
  policies: z.array(firewallPolicySchema)
});

export type Client = z.infer<typeof clientSchema>;
export type ClientList = z.infer<typeof clientListSchema>;
export type Device = z.infer<typeof deviceSchema>;
export type DeviceList = z.infer<typeof deviceListSchema>;
export type Network = z.infer<typeof networkSchema>;
export type NetworkList = z.infer<typeof networkListSchema>;
export type WifiBroadcast = z.infer<typeof wifiBroadcastSchema>;
export type WifiBroadcastList = z.infer<typeof wifiBroadcastListSchema>;
export type FirewallPolicy = z.infer<typeof firewallPolicySchema>;
export type FirewallPolicyList = z.infer<typeof firewallPolicyListSchema>;
