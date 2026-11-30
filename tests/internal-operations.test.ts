import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";

import {
  INTERNAL_READS,
  INTERNAL_WRITES
} from "../src/lib/internal-operations.js";

/** The broker's own registry, read from broker/unifi_internal.py. */
function brokerRegistry(): { reads: Record<string, string>; writes: string[] } {
  const script = [
    "import json, sys",
    "sys.path.insert(0, 'broker')",
    "import unifi_internal",
    "print(json.dumps({'reads': {name: entry[4] for name, entry in unifi_internal.READS.items()},",
    "                  'writes': list(unifi_internal.ALL_WRITES)}))"
  ].join("\n");
  return JSON.parse(
    execFileSync("/usr/bin/python3", ["-I", "-c", script], { encoding: "utf8" })
  ) as { reads: Record<string, string>; writes: string[] };
}

describe("internal operations", () => {
  it("match the broker's registry name for name and summary for summary", () => {
    const registry = brokerRegistry();

    expect(INTERNAL_READS).toEqual(registry.reads);
    expect(Object.keys(INTERNAL_WRITES)).toEqual(registry.writes);
  });
});
