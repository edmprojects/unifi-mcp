import "dotenv/config";

import { getUnifiConfig } from "./config.js";
import { formatErrorMessage, UnifiMcpError } from "./errors.js";
import { BrokerClient } from "./lib/broker-client.js";
import { INTERNAL_READ_IDS } from "./lib/internal-operations.js";
import { UnifiClient } from "./lib/unifi.js";
import { UnifiApiClient } from "./lib/unifi-api.js";

/**
 * Walks every curated and internal read against the live broker. It prints counts only, not client
 * names or addresses, so its output is safe to paste.
 * An operation the running broker predates is reported, not treated as fatal.
 */
async function main(): Promise<void> {
  const broker = new BrokerClient(getUnifiConfig());
  const client = new UnifiClient(broker);
  const api = new UnifiApiClient(broker);
  const internalSteps = INTERNAL_READ_IDS.map(
    (name): [string, () => Promise<string>] => [
      `internal ${name}`,
      async () => `${(await api.readInternal(name)).count} records`
    ]
  );
  const steps: Array<[string, () => Promise<string>]> = [
    [
      "clients",
      async () => {
        const result = await client.listClients({ limit: 500 });
        return `${result.totalCount} clients`;
      }
    ],
    ["devices", async () => `${(await client.listDevices()).count} devices`],
    ["networks", async () => `${(await client.listNetworks()).count} networks`],
    [
      "wifi broadcasts",
      async () => `${(await client.listWifiBroadcasts()).count} broadcasts`
    ],
    [
      "firewall policies",
      async () =>
        `${(await client.listFirewallPolicies({ userDefinedOnly: false })).count} policies`
    ],
    ...internalSteps
  ];

  let failed = false;
  for (const [label, step] of steps) {
    try {
      console.log(`${label}: ${await step()}`);
    } catch (error) {
      const unsupported =
        error instanceof UnifiMcpError &&
        error.code === "broker_operation_unsupported";
      failed ||= !unsupported;
      console.log(
        `${label}: ${unsupported ? "needs broker restart" : "ERROR"} - ${formatErrorMessage(error)}`
      );
    }
  }
  if (failed) process.exitCode = 1;
}

await main();
