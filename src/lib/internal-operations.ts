/*
 * Operations on the Network application's internal (unofficial) API. The
 * broker's unifi_internal.py defines and enforces them; this list gives the
 * MCP typed names and parameters. tests/internal-operations.test.ts fails if
 * the two drift.
 */

export const INTERNAL_READS = {
  activeClients:
    "Connected clients with IP, network, AP or switch port, signal, uptime, and traffic.",
  knownClients:
    "Every client the gateway remembers, with name, note, fixed IP, and first and last seen.",
  health:
    "Status of WAN, LAN, WLAN, and VPN: counts, WAN IP, ISP, latency, and throughput.",
  devices:
    "Devices with firmware and available upgrades, radio settings and stats, and port tables.",
  rogueAps: "Neighboring access points seen in the last 24 hours.",
  portForwards: "Port forwarding rules: what is reachable from the internet.",
  routes: "Static routes.",
  portProfiles:
    "Switch port profiles: which networks a port carries, PoE, isolation, and speed.",
  systemLog:
    "Recent system log events, admin (AUDIT) and client and device (CLIENT_DEVICES) alike: what happened to which client, device, network, or admin, and when. params: hours (1-168, default 24), limit (1-100, default 50).",
  traffic:
    "Traffic by app over a recent window: totals per app, and each client's usage by app (bytes received, transmitted, and active seconds). params: hours (1-24, default 24); the gateway keeps 24 hours."
} as const;

export type InternalReadId = keyof typeof INTERNAL_READS;

/** Each write's single path parameter; `id` is an internal record ID (a UUID, or 24 hex characters on older versions). */
export const INTERNAL_WRITES = {
  renameClient: { param: "id", changes: "{ name }" },
  setClientNote: { param: "id", changes: "{ note } (empty clears it)" },
  setClientFixedIp: {
    param: "id",
    changes:
      "{ use_fixedip, fixed_ip, network_id } (fixed_ip and network_id when reserving)"
  },
  renameDevice: { param: "id", changes: "{ name }" },
  setDeviceLed: {
    param: "id",
    changes: '{ led_override: "default" | "on" | "off" }'
  },
  setDeviceRadio: {
    param: "id",
    changes:
      '{ radio (e.g. "ng" 2.4 GHz, "na" 5 GHz), and any of channel ("auto" or a number), ht (width: 20, 40, 80, 160, 320), tx_power_mode (auto, high, medium, low, custom), tx_power (dBm) }'
  },
  locateDevice: { param: "mac", changes: "{ enabled }" },
  blockClient: { param: "mac", changes: "none" },
  unblockClient: { param: "mac", changes: "none" },
  reconnectClient: { param: "mac", changes: "none" },
  forgetClient: { param: "mac", changes: "none" },
  upgradeDevice: { param: "mac", changes: "none" }
} as const;

export type InternalWriteId = keyof typeof INTERNAL_WRITES;

export const INTERNAL_READ_IDS = Object.keys(INTERNAL_READS) as [
  InternalReadId,
  ...InternalReadId[]
];
export const INTERNAL_WRITE_IDS = Object.keys(INTERNAL_WRITES) as [
  InternalWriteId,
  ...InternalWriteId[]
];
