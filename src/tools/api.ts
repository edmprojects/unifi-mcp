import { z } from "zod";

import {
  INTERNAL_READ_IDS,
  INTERNAL_READS,
  INTERNAL_WRITES
} from "../lib/internal-operations.js";
import {
  ALL_WRITE_IDS,
  READ_OPERATION_IDS,
  type UnifiApiClient
} from "../lib/unifi-api.js";
import { READ_ONLY, type ToolDefinition, withParsedArgs } from "./response.js";

const paramsSchema = z
  .record(
    z.string().max(64),
    z.union([z.string().max(1000), z.number().int(), z.boolean()])
  )
  .refine((params) => Object.keys(params).length <= 8, "at most 8 parameters")
  .default({});

export const readSchema = z.object({
  operation: z.enum(READ_OPERATION_IDS),
  params: paramsSchema
});

export const inspectDeviceSchema = z.object({ deviceId: z.string().uuid() });

export const internalReadSchema = z.object({
  operation: z.enum(INTERNAL_READ_IDS),
  params: paramsSchema
});

const internalReadHelp = Object.entries(INTERNAL_READS)
  .map(([name, summary]) => `${name}: ${summary}`)
  .join(" ");

const internalWriteHelp = Object.entries(INTERNAL_WRITES)
  .map(
    ([name, { param, changes }]) =>
      `${name} (params.${param}; changes ${changes})`
  )
  .join("; ");

export const previewChangeSchema = z.object({
  operation: z.enum(ALL_WRITE_IDS),
  params: paramsSchema,
  changes: z.record(z.string().max(64), z.unknown()).optional()
});

export const previewBatchSchema = z.object({
  changes: z
    .array(
      z.object({
        operation: z.enum(ALL_WRITE_IDS),
        params: paramsSchema,
        changes: z.record(z.string().max(64), z.unknown()).optional()
      })
    )
    .min(1)
    .max(25)
});

export const applyChangeSchema = z.object({
  changeId: z.string().regex(/^[0-9a-f]{16}$/),
  approvalCode: z.string().regex(/^[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}$/)
});

const anyObject = { operationId: z.string(), result: z.unknown() };

/** Every documented operation, through one read tool and one write workflow. */
export function createApiTools(api: UnifiApiClient): ToolDefinition[] {
  return [
    {
      name: "unifi_read",
      title: "Read Any UniFi Network API Resource",
      description:
        "Runs one documented Network API read (operation names follow the API, such as getDnsPolicyPage, getAclRule, getAdoptedDeviceLatestStatistics, getWans) and returns its documented fields. Pass path IDs and offset, limit (most lists allow at most 200), or filter in params; the site is supplied automatically. Wi-Fi passphrases and voucher codes are never returned.",
      inputShape: readSchema.shape,
      outputShape: anyObject,
      annotations: READ_ONLY,
      handler: (args: unknown) =>
        withParsedArgs(readSchema, args, (input) =>
          api.read(input.operation, input.params)
        )
    },
    {
      name: "unifi_internal_read",
      title: "Read UniFi Internal API",
      description: `Runs one named read on the Network application's internal, unofficial API, for what the documented API lacks. ${internalReadHelp} Returns only allowlisted fields; credentials are never included.`,
      inputShape: internalReadSchema.shape,
      outputShape: {
        read: z.string(),
        count: z.number(),
        items: z.array(z.unknown())
      },
      annotations: READ_ONLY,
      handler: (args: unknown) =>
        withParsedArgs(internalReadSchema, args, (input) =>
          api.readInternal(input.operation, input.params)
        )
    },
    {
      name: "unifi_inspect_device",
      title: "Inspect UniFi Device",
      description:
        "Gets one adopted device's details (ports, radios, uplink, firmware) and its latest statistics (uptime, CPU, memory, traffic) in one call.",
      inputShape: inspectDeviceSchema.shape,
      outputShape: { device: z.unknown(), latestStatistics: z.unknown() },
      annotations: READ_ONLY,
      handler: (args: unknown) =>
        withParsedArgs(inspectDeviceSchema, args, (input) =>
          api.inspectDevice(input.deviceId)
        )
    },
    {
      name: "unifi_preview_change",
      title: "Preview UniFi Configuration Change",
      description: `Plans one documented Network API write without applying it. For updates, pass only the fields to change in \`changes\`; the broker merges them into the current record. Returns the target, current state, exact body, diff, impact, and rollback. The broker gives the owner a one-time approval code through \`sudo … pending\`; ask the owner for it with your question tool, without ending your turn. Credential fields cannot be set. Internal (unofficial) writes use the same flow: ${internalWriteHelp}. Their IDs come from unifi_internal_read knownClients or devices.`,
      inputShape: previewChangeSchema.shape,
      outputShape: {
        operationId: z.string(),
        kind: z.string(),
        method: z.string(),
        target: z.string(),
        impact: z.unknown(),
        current: z.unknown(),
        body: z.unknown(),
        diff: z.array(z.unknown()),
        rollback: z.unknown(),
        changeId: z.string(),
        approvalExpiresInSeconds: z.number(),
        approval: z.string()
      },
      // Changes nothing on the gateway; it records a pending approval in the broker.
      annotations: READ_ONLY,
      handler: (args: unknown) =>
        withParsedArgs(previewChangeSchema, args, (input) =>
          api.previewChange(input.operation, input.params, input.changes)
        )
    },
    {
      name: "unifi_preview_batch",
      title: "Preview a Batch of UniFi Changes",
      description:
        "Plans up to 25 routine changes, such as client renames, notes, or DNS record edits, for one approval code. Each change takes the same operation, params, and changes as unifi_preview_change and is planned exactly as it would be alone. Refuses disruptive or destructive changes and more than one change per target; preview those singly. Returns every plan and its rollback; the owner gets one code through `sudo … pending`.",
      inputShape: previewBatchSchema.shape,
      outputShape: {
        batch: z.boolean(),
        count: z.number(),
        items: z.array(z.unknown()),
        rollback: z.array(z.unknown()),
        changeId: z.string(),
        approvalExpiresInSeconds: z.number(),
        approval: z.string()
      },
      // Changes nothing on the gateway; it records one pending approval.
      annotations: READ_ONLY,
      handler: (args: unknown) =>
        withParsedArgs(previewBatchSchema, args, (input) =>
          api.previewBatch(input.changes)
        )
    },
    {
      name: "unifi_apply_change",
      title: "Apply Approved UniFi Change",
      description:
        "Applies the previewed change or batch with the owner's one-time approval code, then reads each target back and reports what changed. A batch applies in order and stops at the first change that does not apply; status partial lists results and what was not attempted. Refuses unapproved, mismatched, expired, reused, and stale approvals. Use the returned rollback to undo.",
      inputShape: applyChangeSchema.shape,
      outputShape: {
        operationId: z.string(),
        kind: z.string(),
        target: z.string(),
        status: z.enum(["applied", "not_verified", "indeterminate", "partial"]),
        verified: z.boolean()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false
      },
      handler: (args: unknown) =>
        withParsedArgs(applyChangeSchema, args, (input) =>
          api.applyChange(input.changeId, input.approvalCode)
        )
    }
  ];
}
