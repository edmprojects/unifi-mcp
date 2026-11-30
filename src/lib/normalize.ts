import { UnifiMcpError } from "../errors.js";

/*
 * Coercions shared by the normalizers. The gateway's records are untrusted
 * JSON, so every field is checked rather than cast.
 */

export type RawRecord = Record<string, unknown>;

export function asRecord(value: unknown): RawRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as RawRecord)
    : {};
}

/** Rejects a broker result that is not a list, instead of reporting zero records. */
export function asRecordList(value: unknown, operation: string): RawRecord[] {
  if (!Array.isArray(value)) {
    throw new UnifiMcpError(
      `The broker returned an unexpected result for "${operation}".`,
      "broker_bad_reply"
    );
  }
  return value.map(asRecord);
}

export function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

export function booleanOrNull(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export function integerOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) ? value : null;
}

export function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}
