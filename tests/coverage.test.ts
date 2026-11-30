import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import {
  MATRIX_PATH,
  readSpec,
  readInternalStatus,
  readStatus,
  renderMatrix,
  specOperations,
  statusOf,
  validateCoverage,
  validateInternalCoverage
} from "../scripts/coverage-lib.js";
import { UnifiClient } from "../src/lib/unifi.js";
import { UnifiApiClient } from "../src/lib/unifi-api.js";
import { internalOperations } from "../scripts/coverage.js";
import { createTools } from "../src/tools/index.js";

const root = process.cwd();
const unused = async () => {
  throw new Error("not called");
};
const toolNames = createTools(
  new UnifiClient({ read: unused }),
  new UnifiApiClient({ request: unused })
).map((tool) => tool.name);

describe("coverage matrix", () => {
  it("accounts for every documented operation with claims the checkout supports", () => {
    const operations = specOperations(readSpec(root));

    expect(operations).toHaveLength(73);
    expect(
      validateCoverage(root, operations, readStatus(root), toolNames)
    ).toEqual([]);
  });

  it("is regenerated after every status change", () => {
    const spec = readSpec(root);

    expect(readFileSync(MATRIX_PATH, "utf8")).toBe(
      renderMatrix(spec, specOperations(spec), readStatus(root), {
        operations: internalOperations(),
        status: readInternalStatus(root)
      })
    );
  });

  it("tracks every internal operation with claims the checkout supports", () => {
    expect(
      validateInternalCoverage(
        root,
        internalOperations(),
        readInternalStatus(root),
        toolNames
      )
    ).toEqual([]);
  });

  it("derives status from evidence, not from a written label", () => {
    const base = {
      milestone: "M",
      tools: [],
      fixtureTests: [],
      live: null,
      blocked: null
    };
    const tested = {
      ...base,
      tools: ["t"],
      fixtureTests: [{ file: "f", marker: "m" }]
    };

    expect(statusOf(base)).toBe("open");
    expect(statusOf({ ...base, tools: ["t"] })).toBe("implemented");
    expect(statusOf(tested)).toBe("fixture-tested");
    expect(
      statusOf({ ...tested, live: { date: "d", how: "h", result: "r" } })
    ).toBe("live-verified");
    expect(statusOf({ ...base, blocked: "reason" })).toBe("blocked");
  });

  it("rejects claims the checkout cannot back", () => {
    const operations = specOperations(readSpec(root));
    const status = readStatus(root);
    const forged = {
      ...status,
      getDnsPolicyPage: {
        ...status.getDnsPolicyPage!,
        tools: ["unifi_no_such_tool"],
        fixtureTests: [
          { file: "tests/tools.test.ts", marker: "no such marker in file" }
        ]
      }
    };

    expect(validateCoverage(root, operations, forged, toolNames)).toEqual([
      "getDnsPolicyPage: unknown tool unifi_no_such_tool",
      'getDnsPolicyPage: tests/tools.test.ts does not contain "no such marker in file"'
    ]);
  });
});
