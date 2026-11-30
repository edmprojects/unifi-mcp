import { lstat } from "node:fs/promises";
import { createConnection } from "node:net";
import { dirname } from "node:path";

import { BROKER_HELP, SERVICE_USER, type UnifiConfig } from "../config.js";
import { UnifiBrokerError, UnifiMcpError } from "../errors.js";

/** Every read the broker answers. None of them changes the gateway. */
export const BROKER_OPERATIONS = [
  "clients",
  "devices",
  "networks",
  "wifi-broadcasts",
  "firewall-policies",
  "firewall-zones"
] as const;

export type BrokerOperation = (typeof BROKER_OPERATIONS)[number];

/**
 * Requests sent as one JSON line. Reads of the full API and every write go
 * through these; the broker validates each against the spec. Writes need
 * the one-time code the broker gave only the owner, through `sudo … pending`,
 * for that exact change, so the MCP can carry an approval but never create one.
 */
export type BrokerJsonRequest =
  | {
      operation: "read-api";
      operationId: string;
      params: Record<string, string | number | boolean>;
    }
  | {
      operation: "read-internal";
      name: string;
      params?: Record<string, string | number | boolean>;
    }
  | {
      operation: "preview-change";
      operationId: string;
      params: Record<string, string | number | boolean>;
      changes?: Record<string, unknown>;
    }
  | {
      operation: "preview-batch";
      changes: Array<{
        operationId: string;
        params: Record<string, string | number | boolean>;
        changes?: Record<string, unknown>;
      }>;
    }
  | { operation: "apply-change"; changeId: string; approvalCode: string };

export type BrokerReader = {
  read(operation: BrokerOperation): Promise<unknown>;
};

export type BrokerRequester = {
  request(request: BrokerJsonRequest): Promise<unknown>;
};

/** An older installed broker answers this for operations it predates. */
const UNKNOWN_OPERATION_REPLY = "Unknown operation.";

// A full clients list of 2,000 records (the broker's page cap) is well under 2 MiB.
const MAX_REPLY_BYTES = 8 * 1024 * 1024;

/**
 * Owns the Unix-socket protocol: one request line out, one JSON line back.
 * Reads send a bare operation name, as the original reader expects; the write
 * and the full-API requests send a JSON object line. The API key never
 * crosses this boundary.
 */
export class BrokerClient implements BrokerReader, BrokerRequester {
  constructor(
    private readonly config: UnifiConfig,
    private readonly timeoutMs = 60_000
  ) {}

  read(operation: BrokerOperation): Promise<unknown> {
    return this.send(`${operation}\n`, operation);
  }

  request(request: BrokerJsonRequest): Promise<unknown> {
    return this.send(`${JSON.stringify(request)}\n`, request.operation);
  }

  private async send(line: string, operation: string): Promise<unknown> {
    await assertPrivateSocket(
      this.config.brokerSocketPath,
      this.config.serviceUid
    );
    const reply = parseReply(await this.exchange(line));

    if ("error" in reply) {
      if (reply.error === UNKNOWN_OPERATION_REPLY) {
        throw new UnifiBrokerError(
          `The running broker does not support "${operation}". Update the installed broker. ${BROKER_HELP}`,
          "broker_operation_unsupported"
        );
      }
      throw new UnifiBrokerError(`Broker: ${reply.error}`);
    }
    return reply.result;
  }

  private exchange(request: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const socket = createConnection(this.config.brokerSocketPath);

      socket.setTimeout(this.timeoutMs, () =>
        socket.destroy(
          new UnifiMcpError(
            `The broker did not answer within ${this.timeoutMs / 1000} seconds.`,
            "broker_timeout"
          )
        )
      );
      socket.on("connect", () => socket.end(request));
      socket.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_REPLY_BYTES) {
          socket.destroy(
            new UnifiMcpError(
              "The broker reply was too large.",
              "broker_reply_too_large"
            )
          );
          return;
        }
        chunks.push(chunk);
      });
      socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      socket.on("error", (error: NodeJS.ErrnoException) =>
        reject(error instanceof UnifiMcpError ? error : unavailable(error.code))
      );
    });
  }
}

/**
 * Refuses a socket another local user could have planted: the socket and its
 * directory must belong to the broker's user, and other users must not be
 * able to enter the directory. Only that user or root can create files there.
 */
async function assertPrivateSocket(
  socketPath: string,
  serviceUid: number | null
): Promise<void> {
  try {
    const [directory, socket] = await Promise.all([
      lstat(dirname(socketPath)),
      lstat(socketPath)
    ]);
    if (serviceUid === null) {
      throw new UnifiMcpError(
        `The UniFi broker is not installed (no ${SERVICE_USER} user). ${BROKER_HELP}`,
        "broker_not_installed"
      );
    }
    const trusted =
      socket.isSocket() &&
      directory.isDirectory() &&
      directory.uid === serviceUid &&
      socket.uid === serviceUid &&
      (directory.mode & 0o007) === 0;
    if (!trusted) {
      throw new UnifiMcpError(
        `${socketPath} is not the broker's private socket. ${BROKER_HELP}`,
        "broker_socket_untrusted"
      );
    }
  } catch (error) {
    if (error instanceof UnifiMcpError) throw error;
    throw unavailable((error as NodeJS.ErrnoException).code);
  }
}

function unavailable(errorCode: string | undefined): UnifiMcpError {
  return new UnifiMcpError(
    `The UniFi broker is not reachable (${errorCode ?? "unknown error"}). ${BROKER_HELP}`,
    "broker_unavailable"
  );
}

function parseReply(text: string): { result: unknown } | { error: string } {
  try {
    const reply: unknown = JSON.parse(text);
    if (typeof reply === "object" && reply !== null) {
      if ("result" in reply) return { result: reply.result };
      if ("error" in reply && typeof reply.error === "string")
        return { error: reply.error };
    }
  } catch {
    // Reported below with the same message as a well-formed but unexpected reply.
  }
  throw new UnifiMcpError(
    "The broker returned an unexpected reply.",
    "broker_bad_reply"
  );
}
