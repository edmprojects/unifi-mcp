import { ZodError } from "zod";

/** Local validation, configuration, and broker transport failures, with a stable code. */
export class UnifiMcpError extends Error {
  constructor(
    message: string,
    readonly code: string
  ) {
    super(message);
    this.name = "UnifiMcpError";
  }
}

/**
 * An error the broker reported. Its messages are already written to be safe:
 * the broker never echoes the API key, request, or response body.
 */
export class UnifiBrokerError extends UnifiMcpError {
  constructor(message: string, code = "broker_error") {
    super(message, code);
    this.name = "UnifiBrokerError";
  }
}

/** Converts failures into safe tool-visible messages without stack traces. */
export function formatErrorMessage(error: unknown): string {
  if (error instanceof ZodError) {
    return error.issues
      .map((issue) => `${issue.path.join(".") || "input"}: ${issue.message}`)
      .join("; ");
  }
  if (error instanceof Error) return error.message;
  return "Unknown error";
}
