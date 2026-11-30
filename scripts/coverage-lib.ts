import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

/*
 * The endpoint coverage matrix. `coverage/status.json` records, for every
 * operation in the Network API spec, which MCP tools reach it, which fixture
 * tests cover it, and any live verification against a real gateway. A row's status
 * is derived from that evidence, never written by hand, and `validateCoverage`
 * checks each claim against the spec and the checkout.
 */

export const SPEC_PATH = "spec/network-11.0.104.openapi.json";
export const STATUS_PATH = "coverage/status.json";
/** Internal (unofficial) API operations, tracked apart from the spec's. */
export const INTERNAL_STATUS_PATH = "coverage/internal-status.json";
export const MATRIX_PATH = "docs/coverage.md";

const METHODS = ["get", "post", "put", "patch", "delete"] as const;

export type SpecOperation = {
  operationId: string;
  method: string;
  path: string;
  area: string;
  summary: string;
};

export type OperationEvidence = {
  milestone: string;
  tools: string[];
  /** Each file must contain its marker, tying the claim to a real test. */
  fixtureTests: Array<{ file: string; marker: string }>;
  live: { date: string; how: string; result: string } | null;
  blocked: string | null;
  note?: string;
};

export type CoverageStatus =
  "blocked" | "live-verified" | "fixture-tested" | "implemented" | "open";

type Spec = {
  info: { version: string };
  paths: Record<
    string,
    Partial<
      Record<
        (typeof METHODS)[number],
        { operationId: string; tags?: string[]; summary?: string }
      >
    >
  >;
};

export function readSpec(root: string): Spec {
  return JSON.parse(readFileSync(join(root, SPEC_PATH), "utf8")) as Spec;
}

export function specOperations(spec: Spec): SpecOperation[] {
  return Object.entries(spec.paths).flatMap(([path, operations]) =>
    METHODS.flatMap((method) => {
      const operation = operations[method];
      return operation
        ? [
            {
              operationId: operation.operationId,
              method: method.toUpperCase(),
              path,
              area: operation.tags?.[0] ?? "Other",
              summary: operation.summary ?? ""
            }
          ]
        : [];
    })
  );
}

export function readStatus(root: string): Record<string, OperationEvidence> {
  return JSON.parse(readFileSync(join(root, STATUS_PATH), "utf8")) as Record<
    string,
    OperationEvidence
  >;
}

export function statusOf(evidence: OperationEvidence): CoverageStatus {
  if (evidence.blocked) return "blocked";
  if (evidence.tools.length === 0) return "open";
  if (evidence.fixtureTests.length === 0) return "implemented";
  return evidence.live ? "live-verified" : "fixture-tested";
}

/** Returns every problem found; an empty list means the matrix is trustworthy. */
export function validateCoverage(
  root: string,
  operations: SpecOperation[],
  status: Record<string, OperationEvidence>,
  toolNames: string[]
): string[] {
  const problems: string[] = [];
  const ids = new Set(operations.map((operation) => operation.operationId));
  for (const id of ids) {
    if (!status[id]) problems.push(`${id}: missing from ${STATUS_PATH}`);
  }
  for (const [id, evidence] of Object.entries(status)) {
    if (!ids.has(id)) problems.push(`${id}: not an operation in ${SPEC_PATH}`);
    for (const tool of evidence.tools) {
      if (!toolNames.includes(tool))
        problems.push(`${id}: unknown tool ${tool}`);
    }
    for (const { file, marker } of evidence.fixtureTests) {
      const path = join(root, file);
      if (!existsSync(path)) problems.push(`${id}: missing test file ${file}`);
      else if (!readFileSync(path, "utf8").includes(marker)) {
        problems.push(
          `${id}: ${file} does not contain ${JSON.stringify(marker)}`
        );
      }
    }
    if (evidence.live && evidence.tools.length === 0) {
      problems.push(`${id}: live evidence without a tool`);
    }
    if (evidence.blocked && evidence.tools.length > 0) {
      problems.push(`${id}: blocked but has tools`);
    }
  }
  return problems;
}

export function readInternalStatus(
  root: string
): Record<string, OperationEvidence> {
  return JSON.parse(
    readFileSync(join(root, INTERNAL_STATUS_PATH), "utf8")
  ) as Record<string, OperationEvidence>;
}

/** Problems with the internal status file; `operations` maps name to summary. */
export function validateInternalCoverage(
  root: string,
  operations: Record<string, string>,
  status: Record<string, OperationEvidence>,
  toolNames: string[]
): string[] {
  const asSpec = Object.keys(operations).map((operationId) => ({
    operationId,
    method: "",
    path: "",
    area: "Internal",
    summary: operations[operationId]!
  }));
  return validateCoverage(root, asSpec, status, toolNames).map((problem) =>
    problem
      .replace(SPEC_PATH, "the internal operation list")
      .replace(STATUS_PATH, INTERNAL_STATUS_PATH)
  );
}

export function renderMatrix(
  spec: Spec,
  operations: SpecOperation[],
  status: Record<string, OperationEvidence>,
  internal: {
    operations: Record<string, string>;
    status: Record<string, OperationEvidence>;
  }
): string {
  const counts = new Map<CoverageStatus, number>();
  for (const operation of operations) {
    const value = statusOf(status[operation.operationId]!);
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  const summary = (
    [
      "live-verified",
      "fixture-tested",
      "implemented",
      "open",
      "blocked"
    ] as const
  )
    .map((value) => `${value}: ${counts.get(value) ?? 0}`)
    .join(" · ");

  const areas = [...new Set(operations.map((operation) => operation.area))];
  const sections = areas.map((area) => {
    const rows = operations
      .filter((operation) => operation.area === area)
      .map((operation) => {
        const evidence = status[operation.operationId]!;
        const detail = [
          evidence.blocked,
          evidence.live
            ? `Live ${evidence.live.date}: ${sentence(evidence.live.result)}`
            : null,
          evidence.note
        ]
          .filter(Boolean)
          .join(" ");
        return `| \`${operation.method} ${operation.path}\` | \`${operation.operationId}\` | ${statusOf(evidence)} | ${evidence.tools.map((tool) => `\`${tool}\``).join(", ") || "—"} | ${evidence.milestone} | ${detail.replace(/\|/g, "\\|")} |`;
      });
    return [
      `## ${area}`,
      "",
      "| Operation | ID | Status | Tools | Milestone | Evidence and notes |",
      "| --- | --- | --- | --- | --- | --- |",
      ...rows
    ].join("\n");
  });

  const internalRows = Object.entries(internal.operations).map(
    ([name, summary]) => {
      const evidence = internal.status[name]!;
      const detail = [
        evidence.live
          ? `Live ${evidence.live.date}: ${sentence(evidence.live.result)}`
          : null,
        evidence.note
      ]
        .filter(Boolean)
        .join(" ");
      return `| \`${name}\` | ${summary.replace(/\|/g, "\\|")} | ${statusOf(evidence)} | ${evidence.tools.map((tool) => `\`${tool}\``).join(", ") || "—"} | ${detail.replace(/\|/g, "\\|")} |`;
    }
  );

  return [
    "# Network API coverage",
    "",
    "<!-- Generated by `pnpm coverage` from coverage/status.json. Do not edit by hand. -->",
    "",
    `Source: Ubiquiti's UniFi Network API spec ${spec.info.version} (\`${SPEC_PATH}\`), as a UniFi gateway serves it from its API docs page. Live verification ran against a single-site UniFi gateway on Network ${spec.info.version}. Rows not marked live-verified are tested only against fixtures.`,
    "",
    "Statuses: **live-verified** (tool, fixture tests, and a recorded call against a real gateway), **fixture-tested** (tool and automated fixture tests), **implemented** (tool only), **open** (not yet built), **blocked** (with the reason).",
    "",
    `${operations.length} operations. ${summary}`,
    "",
    ...sections.flatMap((section) => [section, ""]),
    "## Internal (unofficial) operations",
    "",
    "Named operations on the Network application's undocumented internal API (`broker/unifi_internal.py`), which can change with any UniFi update. Each read returns hand-written allowlisted fields; each write goes through the same approval and read-back. Tracked in `coverage/internal-status.json`.",
    "",
    "| Operation | What it does | Status | Tools | Evidence and notes |",
    "| --- | --- | --- | --- | --- |",
    ...internalRows,
    ""
  ].join("\n");
}

function sentence(text: string): string {
  return /[.!?]$/.test(text) ? text : `${text}.`;
}
