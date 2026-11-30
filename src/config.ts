import { execFileSync } from "node:child_process";
import { isAbsolute } from "node:path";

import { UnifiMcpError } from "./errors.js";

/** Where the installed LaunchDaemon binds (docs/persistent-broker.md). */
export const SERVICE_BROKER_SOCKET =
  "/Library/Application Support/UniFiBroker/run/broker.sock";

/** Where to look when the broker is missing or failing. */
export const BROKER_HELP =
  "See docs/persistent-broker.md in the unifi-mcp checkout and /Library/Logs/UniFiBroker/broker.log.";

export const SERVICE_USER = "_unifibroker";

export type UnifiConfig = {
  brokerSocketPath: string;
  /** The broker's user ID, or null when the broker is not installed. */
  serviceUid: number | null;
};

/**
 * Reads settings once. The MCP never holds the UniFi API key; it only needs
 * the installed broker's socket. UNIFI_BROKER_SOCKET overrides the path, for
 * tests; the socket must still belong to the broker's user.
 */
export function getUnifiConfig(): UnifiConfig {
  const override = process.env.UNIFI_BROKER_SOCKET?.trim();
  if (override && !isAbsolute(override)) {
    throw new UnifiMcpError(
      "UNIFI_BROKER_SOCKET must be an absolute path. Leave it unset to use the broker's default socket.",
      "config_invalid_socket"
    );
  }
  return {
    brokerSocketPath: override || SERVICE_BROKER_SOCKET,
    serviceUid: lookupServiceUid()
  };
}

function lookupServiceUid(): number | null {
  try {
    const output = execFileSync("/usr/bin/id", ["-u", SERVICE_USER], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    });
    const uid = Number(output.trim());
    return Number.isInteger(uid) ? uid : null;
  } catch {
    return null;
  }
}
