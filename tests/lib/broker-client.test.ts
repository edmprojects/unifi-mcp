import { chmod, mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { BrokerClient } from "../../src/lib/broker-client.js";

/** The test stands in for _unifibroker: it owns the directory and the socket. */
const OWN_UID = process.getuid!();

/** A stand-in broker speaking the same one-line protocol as unifi_broker.py. */
function fakeBroker(socketPath: string, reply: (operation: string) => string) {
  const requests: string[] = [];
  const server = createServer((connection) => {
    let received = "";
    connection.on("data", (chunk) => {
      received += chunk.toString();
      if (received.includes("\n")) {
        const operation = received.trim();
        requests.push(operation);
        connection.end(reply(operation) + "\n");
      }
    });
  });
  return new Promise<{ server: Server; requests: string[] }>((resolve) =>
    server.listen(socketPath, () => resolve({ server, requests }))
  );
}

describe("BrokerClient", () => {
  let directory: string;
  let socketPath: string;
  let server: Server | undefined;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "unifi-mcp-test-"));
    socketPath = join(directory, "broker.sock");
  });

  afterEach(async () => {
    await new Promise((resolve) =>
      server ? server.close(resolve) : resolve(null)
    );
    server = undefined;
    await rm(directory, { recursive: true, force: true });
  });

  it("sends one operation line and returns the result", async () => {
    const broker = await fakeBroker(socketPath, () =>
      JSON.stringify({ result: [{ name: "TV" }] })
    );
    server = broker.server;

    const result = await new BrokerClient({
      brokerSocketPath: socketPath,
      serviceUid: OWN_UID
    }).read("clients");

    expect(result).toEqual([{ name: "TV" }]);
    expect(broker.requests).toEqual(["clients"]);
  });

  it("sends a write request as one JSON line", async () => {
    const broker = await fakeBroker(socketPath, () =>
      JSON.stringify({ result: { ok: true } })
    );
    server = broker.server;
    const request = {
      operation: "read-api",
      operationId: "getInfo",
      params: {}
    } as const;

    await new BrokerClient({
      brokerSocketPath: socketPath,
      serviceUid: OWN_UID
    }).request(request);

    expect(broker.requests.map((line) => JSON.parse(line))).toEqual([request]);
  });

  it("reports an operation the running broker predates as needing a restart", async () => {
    server = (
      await fakeBroker(socketPath, () =>
        JSON.stringify({ error: "Unknown operation." })
      )
    ).server;

    await expect(
      new BrokerClient({
        brokerSocketPath: socketPath,
        serviceUid: OWN_UID
      }).read("devices")
    ).rejects.toMatchObject({
      code: "broker_operation_unsupported",
      message: expect.stringContaining("docs/persistent-broker.md")
    });
  });

  it("passes broker errors through with a stable code", async () => {
    server = (
      await fakeBroker(socketPath, () =>
        JSON.stringify({ error: "Gateway returned HTTP 401." })
      )
    ).server;

    await expect(
      new BrokerClient({
        brokerSocketPath: socketPath,
        serviceUid: OWN_UID
      }).read("clients")
    ).rejects.toMatchObject({
      code: "broker_error",
      message: "Broker: Gateway returned HTTP 401."
    });
  });

  it("rejects a reply that is not the broker's JSON envelope", async () => {
    server = (await fakeBroker(socketPath, () => "not json")).server;

    await expect(
      new BrokerClient({
        brokerSocketPath: socketPath,
        serviceUid: OWN_UID
      }).read("clients")
    ).rejects.toMatchObject({ code: "broker_bad_reply" });
  });

  it("refuses a socket in a directory other users can enter", async () => {
    server = (
      await fakeBroker(socketPath, () => JSON.stringify({ result: [] }))
    ).server;
    await chmod(directory, 0o755);

    await expect(
      new BrokerClient({
        brokerSocketPath: socketPath,
        serviceUid: OWN_UID
      }).read("clients")
    ).rejects.toMatchObject({ code: "broker_socket_untrusted" });
  });

  it("trusts only a socket and directory owned by the broker's user that others cannot enter", async () => {
    server = (
      await fakeBroker(socketPath, () => JSON.stringify({ result: [] }))
    ).server;
    const client = (serviceUid: number | null) =>
      new BrokerClient({ brokerSocketPath: socketPath, serviceUid });

    await chmod(directory, 0o750);
    await expect(client(OWN_UID).read("clients")).resolves.toEqual([]);
    await expect(client(OWN_UID + 1).read("clients")).rejects.toMatchObject({
      code: "broker_socket_untrusted"
    });
    await expect(client(null).read("clients")).rejects.toMatchObject({
      code: "broker_not_installed"
    });
    await chmod(directory, 0o755);
    await expect(client(OWN_UID).read("clients")).rejects.toMatchObject({
      code: "broker_socket_untrusted"
    });
  });

  it("says where to look when no socket exists", async () => {
    await expect(
      new BrokerClient({
        brokerSocketPath: socketPath,
        serviceUid: OWN_UID
      }).read("clients")
    ).rejects.toMatchObject({
      code: "broker_unavailable",
      message: expect.stringContaining("docs/persistent-broker.md")
    });
  });

  it("times out when the broker never answers", async () => {
    const held: Socket[] = [];
    // Half-open keeps the reply side open after the request, like a stalled broker.
    server = createServer({ allowHalfOpen: true }, (connection) =>
      held.push(connection)
    );
    await new Promise<void>((resolve) => server!.listen(socketPath, resolve));

    await expect(
      new BrokerClient(
        { brokerSocketPath: socketPath, serviceUid: OWN_UID },
        50
      ).read("clients")
    ).rejects.toMatchObject({ code: "broker_timeout" });
    held.forEach((connection) => connection.destroy());
  });
});
