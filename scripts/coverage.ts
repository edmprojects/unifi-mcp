import { readFileSync, writeFileSync } from "node:fs";

import { UnifiClient } from "../src/lib/unifi.js";
import { UnifiApiClient } from "../src/lib/unifi-api.js";
import {
  INTERNAL_READS,
  INTERNAL_WRITES
} from "../src/lib/internal-operations.js";
import { createTools } from "../src/tools/index.js";
import {
  MATRIX_PATH,
  readSpec,
  readInternalStatus,
  readStatus,
  renderMatrix,
  specOperations,
  validateCoverage,
  validateInternalCoverage
} from "./coverage-lib.js";

/** Writes docs/coverage.md; with --check, fails if it is stale or a claim is unsupported. */
export function registeredToolNames(): string[] {
  const unused = async () => {
    throw new Error("not called");
  };
  return createTools(
    new UnifiClient({ read: unused }),
    new UnifiApiClient({ request: unused })
  ).map((tool) => tool.name);
}

/** Every internal operation with a one-line summary, reads then writes. */
export function internalOperations(): Record<string, string> {
  return {
    ...INTERNAL_READS,
    ...Object.fromEntries(
      Object.entries(INTERNAL_WRITES).map(([name, { changes }]) => [
        name,
        `Write: changes ${changes}.`
      ])
    )
  };
}

function main(): void {
  const root = process.cwd();
  const spec = readSpec(root);
  const operations = specOperations(spec);
  const status = readStatus(root);
  const problems = validateCoverage(
    root,
    operations,
    status,
    registeredToolNames()
  );
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  const internal = {
    operations: internalOperations(),
    status: readInternalStatus(root)
  };
  const internalProblems = validateInternalCoverage(
    root,
    internal.operations,
    internal.status,
    registeredToolNames()
  );
  if (internalProblems.length > 0) {
    console.error(internalProblems.join("\n"));
    process.exit(1);
  }
  const matrix = renderMatrix(spec, operations, status, internal);
  if (process.argv.includes("--check")) {
    if (readFileSync(MATRIX_PATH, "utf8") !== matrix) {
      console.error(`${MATRIX_PATH} is stale. Run \`pnpm coverage\`.`);
      process.exit(1);
    }
    return;
  }
  writeFileSync(MATRIX_PATH, matrix);
  console.log(`Wrote ${MATRIX_PATH}.`);
}

if (process.argv[1]?.endsWith("coverage.ts")) main();
