import type { UnifiClient } from "../lib/unifi.js";
import type { UnifiApiClient } from "../lib/unifi-api.js";
import { createApiTools } from "./api.js";
import { createReadTools } from "./reads.js";

/** Transport-independent tool definitions, testable without a server. */
export function createTools(client: UnifiClient, api: UnifiApiClient) {
  return [...createReadTools(client), ...createApiTools(api)];
}
