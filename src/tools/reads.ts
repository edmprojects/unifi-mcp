import { z } from "zod";

import type { UnifiClient } from "../lib/unifi.js";
import {
  clientListSchema,
  deviceListSchema,
  firewallPolicyListSchema,
  networkListSchema,
  wifiBroadcastListSchema
} from "../types.js";
import { READ_ONLY, type ToolDefinition, withParsedArgs } from "./response.js";

export const listClientsSchema = z.object({
  type: z.enum(["WIRED", "WIRELESS", "VPN", "TELEPORT"]).optional(),
  search: z.string().trim().min(1).max(64).optional(),
  limit: z.number().int().min(1).max(500).default(200)
});

export const listFirewallPoliciesSchema = z.object({
  userDefinedOnly: z.boolean().default(false)
});

const noInputSchema = z.object({});

/** Read tools. None of them changes the gateway. */
export function createReadTools(client: UnifiClient): ToolDefinition[] {
  return [
    {
      name: "unifi_list_clients",
      title: "List UniFi Clients",
      description:
        "Lists clients connected to the gateway with type, IP and MAC address, connection time, and uplink device. Filters by type or a name, IP, or MAC substring.",
      inputShape: listClientsSchema.shape,
      annotations: READ_ONLY,
      outputShape: clientListSchema.shape,
      handler: (args: unknown) =>
        withParsedArgs(listClientsSchema, args, (input) =>
          client.listClients(input)
        )
    },
    {
      name: "unifi_list_devices",
      title: "List UniFi Devices",
      description:
        "Lists adopted UniFi devices with model, state, IP and MAC address, firmware version, and whether an update is available.",
      inputShape: noInputSchema.shape,
      annotations: READ_ONLY,
      outputShape: deviceListSchema.shape,
      handler: (args: unknown) =>
        withParsedArgs(noInputSchema, args, () => client.listDevices())
    },
    {
      name: "unifi_list_networks",
      title: "List UniFi Networks and VLANs",
      description:
        "Lists networks with their VLAN IDs, enabled state, management type, and firewall zone.",
      inputShape: noInputSchema.shape,
      annotations: READ_ONLY,
      outputShape: networkListSchema.shape,
      handler: (args: unknown) =>
        withParsedArgs(noInputSchema, args, () => client.listNetworks())
    },
    {
      name: "unifi_list_wifi_broadcasts",
      title: "List UniFi Wi-Fi Broadcasts",
      description:
        "Lists Wi-Fi SSIDs with enabled state, security type, and assigned network. Never returns passphrases.",
      inputShape: noInputSchema.shape,
      annotations: READ_ONLY,
      outputShape: wifiBroadcastListSchema.shape,
      handler: (args: unknown) =>
        withParsedArgs(noInputSchema, args, () => client.listWifiBroadcasts())
    },
    {
      name: "unifi_list_firewall_policies",
      title: "List UniFi Firewall Policies",
      description:
        "Lists firewall policies in gateway order with action, source and destination zones and network selectors (resolved to names), IP version, and logging. Optionally only user-defined policies.",
      inputShape: listFirewallPoliciesSchema.shape,
      annotations: READ_ONLY,
      outputShape: firewallPolicyListSchema.shape,
      handler: (args: unknown) =>
        withParsedArgs(listFirewallPoliciesSchema, args, (input) =>
          client.listFirewallPolicies(input)
        )
    }
  ];
}
