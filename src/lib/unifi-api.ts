import { UnifiMcpError } from "../errors.js";
import {
  API_OPERATIONS,
  type ApiOperation,
  type ApiOperationId
} from "./api-operations.js";
import type { BrokerRequester } from "./broker-client.js";
import { asRecord } from "./normalize.js";
import {
  INTERNAL_WRITES,
  type InternalReadId,
  type InternalWriteId
} from "./internal-operations.js";

export type ApiParams = Record<string, string | number | boolean>;

export const READ_OPERATION_IDS = operationIds(
  (operation) => operation.method === "GET"
);
export const WRITE_OPERATION_IDS = operationIds(
  (operation) => operation.method !== "GET"
);
export const ALL_WRITE_IDS = [
  ...WRITE_OPERATION_IDS,
  ...(Object.keys(INTERNAL_WRITES) as InternalWriteId[])
] as [string, ...string[]];

const APPROVAL_INSTRUCTION =
  'The broker showed this change and a one-time approval code to the owner only, through `sudo "/Library/Application Support/UniFiBroker/bin/unifi-broker" pending`. Ask the owner for the code with your question tool (AskUserQuestion, request_user_input, or your client\'s equivalent) and wait for the answer in this turn, so the apply and its checks continue without a new message. Ask in chat only if you have no question tool. Then call unifi_apply_change with this changeId.';

/**
 * Full-API access through the broker: any documented read, and any documented
 * write as preview then approved apply. The broker validates requests against
 * the spec, filters credentials, and holds approvals; this client only checks
 * parameter names early so mistakes fail with a clear message.
 */
export class UnifiApiClient {
  constructor(private readonly broker: BrokerRequester) {}

  async read(
    operationId: string,
    params: ApiParams
  ): Promise<Record<string, unknown>> {
    checkParams(operationId, params);
    return asObject(
      await this.broker.request({ operation: "read-api", operationId, params }),
      "read-api"
    );
  }

  /** A named read on the internal (unofficial) API; fields are allowlisted by the broker. */
  async readInternal(
    name: InternalReadId,
    params: ApiParams = {}
  ): Promise<Record<string, unknown>> {
    const result = asObject(
      await this.broker.request({ operation: "read-internal", name, params }),
      "read-internal"
    );
    return name === "traffic" ? this.withAppNames(result) : result;
  }

  /**
   * Adds applicationName and categoryName to every traffic entry. Traffic
   * reports DPI numbers only; the names come from the documented DPI lists,
   * and a number missing from them is named null.
   */
  private async withAppNames(
    result: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const entries = trafficEntries(result);
    const appIds = [...new Set(entries.map(dpiApplicationId))];
    const [categories, ...appPages] = await Promise.all([
      this.read("getDpiApplicationCategories", { limit: 200 }),
      ...chunks(appIds, APP_IDS_PER_REQUEST).map((ids) =>
        this.read("getDpiApplications", {
          limit: ids.length,
          filter: `id.in(${ids.join(",")})`
        })
      )
    ]);
    const categoryName = namesById([categories]);
    const appName = namesById(appPages);
    for (const entry of entries) {
      entry.applicationName = appName.get(dpiApplicationId(entry)) ?? null;
      entry.categoryName = categoryName.get(entry.category) ?? null;
    }
    return result;
  }

  /** One call for the common "what is this device doing" question. */
  async inspectDevice(deviceId: string): Promise<Record<string, unknown>> {
    const [details, statistics] = await Promise.all([
      this.read("getAdoptedDeviceDetails", { deviceId }),
      this.read("getAdoptedDeviceLatestStatistics", { deviceId })
    ]);
    return {
      device: details.result ?? null,
      latestStatistics: statistics.result ?? null
    };
  }

  async previewChange(
    operationId: string,
    params: ApiParams,
    changes: Record<string, unknown> | undefined
  ): Promise<Record<string, unknown>> {
    checkWriteParams(operationId, params);
    const plan = asObject(
      await this.broker.request({
        operation: "preview-change",
        operationId,
        params,
        changes
      }),
      "preview-change"
    );
    return { ...plan, approval: APPROVAL_INSTRUCTION };
  }

  /**
   * Plans several routine changes for one approval code. The broker refuses
   * anything disruptive or destructive, and more than one change per target.
   */
  async previewBatch(
    changes: Array<{
      operation: string;
      params: ApiParams;
      changes?: Record<string, unknown>;
    }>
  ): Promise<Record<string, unknown>> {
    changes.forEach((change, index) => {
      try {
        checkWriteParams(change.operation, change.params);
      } catch (error) {
        throw new UnifiMcpError(
          `Change ${index + 1}: ${(error as Error).message}`,
          "invalid_params"
        );
      }
    });
    const plan = asObject(
      await this.broker.request({
        operation: "preview-batch",
        changes: changes.map((change) => ({
          operationId: change.operation,
          params: change.params,
          changes: change.changes
        }))
      }),
      "preview-batch"
    );
    return { ...plan, approval: APPROVAL_INSTRUCTION };
  }

  async applyChange(
    changeId: string,
    approvalCode: string
  ): Promise<Record<string, unknown>> {
    return asObject(
      await this.broker.request({
        operation: "apply-change",
        changeId,
        approvalCode
      }),
      "apply-change"
    );
  }
}

/** The broker caps a filter at 1,000 characters; 100 IDs of up to 8 digits fit. */
const APP_IDS_PER_REQUEST = 100;

type TrafficEntry = Record<string, unknown> & {
  application: number;
  category: number;
};

/**
 * Traffic numbers an app within its category; the documented app list
 * (getDpiApplications) combines the two as category × 65536 + application.
 * Seen live on Network 11.0.104: matching on the app number alone named only
 * category 0 apps, and could match an app in another category.
 */
function dpiApplicationId(entry: TrafficEntry): number {
  return entry.category * 65536 + entry.application;
}

/** Every per-app entry of a traffic read: the totals and each client's usage. */
function trafficEntries(result: Record<string, unknown>): TrafficEntry[] {
  const entries: unknown[] = [];
  for (const item of arrayOf(result.items)) {
    entries.push(...arrayOf(asRecord(item).total_usage_by_app));
    for (const client of arrayOf(asRecord(item).client_usage_by_app)) {
      entries.push(...arrayOf(asRecord(client).usage_by_app));
    }
  }
  return entries.filter(
    (entry): entry is TrafficEntry =>
      typeof asRecord(entry).application === "number" &&
      typeof asRecord(entry).category === "number"
  );
}

/** id → name from documented list reads ({ result: { data: [{ id, name }] } }). */
function namesById(reads: Record<string, unknown>[]): Map<unknown, string> {
  const names = new Map<unknown, string>();
  for (const read of reads) {
    for (const row of arrayOf(asRecord(read.result).data)) {
      const { id, name } = asRecord(row);
      if (typeof name === "string") names.set(id, name);
    }
  }
  return names;
}

function chunks<T>(values: T[], size: number): T[][] {
  const result: T[][] = [];
  for (let start = 0; start < values.length; start += size) {
    result.push(values.slice(start, start + size));
  }
  return result;
}

function arrayOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function operationIds(include: (operation: ApiOperation) => boolean) {
  const ids = (Object.keys(API_OPERATIONS) as ApiOperationId[]).filter((id) =>
    include(API_OPERATIONS[id])
  );
  return ids as [ApiOperationId, ...ApiOperationId[]];
}

function checkWriteParams(operationId: string, params: ApiParams): void {
  if (operationId in INTERNAL_WRITES) {
    checkInternalParams(operationId as InternalWriteId, params);
  } else {
    checkParams(operationId, params);
  }
}

function checkInternalParams(
  operationId: InternalWriteId,
  params: ApiParams
): void {
  const expected = INTERNAL_WRITES[operationId].param;
  const names = Object.keys(params);
  if (names.length !== 1 || names[0] !== expected) {
    throw new UnifiMcpError(
      `${operationId} parameters: expected only ${expected}.`,
      "invalid_params"
    );
  }
}

function checkParams(operationId: string, params: ApiParams): void {
  const operation = API_OPERATIONS[operationId as ApiOperationId] as
    ApiOperation | undefined;
  if (!operation) {
    throw new UnifiMcpError(
      `Unknown operation ${operationId}.`,
      "unknown_operation"
    );
  }
  const names = operation.params.map((param) => param.name);
  const unknown = Object.keys(params).filter((name) => !names.includes(name));
  const missing = operation.params
    .filter((param) => param.required && !(param.name in params))
    .map((param) => param.name);
  if (unknown.length || missing.length) {
    const expected = names.length ? names.join(", ") : "none";
    throw new UnifiMcpError(
      `${operationId} parameters: ${[
        unknown.length ? `unknown ${unknown.join(", ")}` : "",
        missing.length ? `missing ${missing.join(", ")}` : ""
      ]
        .filter(Boolean)
        .join("; ")}. Expected: ${expected}.`,
      "invalid_params"
    );
  }
}

function asObject(value: unknown, operation: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new UnifiMcpError(
      `The broker returned an unexpected result for "${operation}".`,
      "broker_bad_reply"
    );
  }
  return value as Record<string, unknown>;
}
