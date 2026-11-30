import { describe, expect, it } from "vitest";

import { readSpec, specOperations } from "../scripts/coverage-lib.js";
import { API_OPERATIONS } from "../src/lib/api-operations.js";
import {
  READ_OPERATION_IDS,
  WRITE_OPERATION_IDS
} from "../src/lib/unifi-api.js";

describe("generated operation catalog", () => {
  it("matches the spec; regenerate with `pnpm generate:operations` when it changes", () => {
    const operations = specOperations(readSpec(process.cwd()));

    expect(
      Object.fromEntries(
        Object.entries(API_OPERATIONS).map(([id, operation]) => [
          id,
          `${operation.method} ${operation.path}`
        ])
      )
    ).toEqual(
      Object.fromEntries(
        operations.map((operation) => [
          operation.operationId,
          `${operation.method} ${operation.path}`
        ])
      )
    );
    expect(READ_OPERATION_IDS).toHaveLength(41);
    expect(WRITE_OPERATION_IDS).toHaveLength(32);
  });
});
