import type { z } from "zod";

import { formatErrorMessage } from "../errors.js";

export type ToolResponse = {
  isError?: boolean;
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
};

export type ToolAnnotations = {
  readOnlyHint: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint: boolean;
};

/** One MCP tool: everything server.ts needs to register it. */
export type ToolDefinition = {
  name: string;
  title: string;
  description: string;
  inputShape: z.ZodRawShape;
  outputShape: z.ZodRawShape;
  annotations: ToolAnnotations;
  handler: (args: unknown) => Promise<ToolResponse>;
};

export const READ_ONLY: ToolAnnotations = {
  readOnlyHint: true,
  openWorldHint: false
};

/** Parses input, runs the handler, and returns JSON text plus structuredContent. */
export async function withParsedArgs<TSchema extends z.ZodTypeAny>(
  schema: TSchema,
  args: unknown,
  handler: (input: z.infer<TSchema>) => Promise<Record<string, unknown>>
): Promise<ToolResponse> {
  try {
    const result = await handler(schema.parse(args ?? {}));
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      structuredContent: result
    };
  } catch (error) {
    return {
      isError: true,
      content: [{ type: "text", text: formatErrorMessage(error) }]
    };
  }
}
