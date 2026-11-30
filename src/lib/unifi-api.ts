import { UnifiMcpError } from "../errors.js";
import {
  API_OPERATIONS,
  type ApiOperation,
  type ApiOperationId
} from "./api-operations.js";
import type { BrokerRequester } from "./broker-client.js";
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
  'The broker showed this change and a one-time approval code to the owner only, through `sudo "/Library/Application Support/UniFiBroker/bin/unifi-broker" pending`. Ask the owner for the code, then call unifi_apply_change with this changeId.';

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
    return asObject(
      await this.broker.request({ operation: "read-internal", name, params }),
      "read-internal"
    );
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
