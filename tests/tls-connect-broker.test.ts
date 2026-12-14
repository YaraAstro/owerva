import net from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import { WorkerBroker } from "../packages/core/dist/index.js";
import { ApprovalRecord } from "../packages/schema/dist/index.js";
import { createTlsConnectBroker } from "../workers/egress-broker/dist/tls-connect.js";
import type { Server } from "node:net";

const servers: Server[] = [];
const fixtureSockets: net.Socket[] = [];
afterEach(async () => {
  for (const socket of fixtureSockets.splice(0)) socket.destroy();
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))));
});

function registration(maxRequests = 10) {
  const now = Date.now();
  const origin = "https://tls.example.com";
  const config = loadConfigFromString(JSON.stringify({ version: 1, profile: "quick",
    target: { baseUrl: origin }, scope: { mode: "staging", allowedOrigins: [origin],
      maxRequests, maxBytes: 100000, maxDurationMs: 30000 } }), { format: "json" }).config;
  const approval = ApprovalRecord.parse({ approvalId: "tls-connect-test", project: "test",
    operator: "tester", permissionReference: "TLS-TEST", permissionBasis: "written-authorization",
    domainOwnershipOnly: false, environment: "staging", allowedOrigins: [origin],
    allowedModes: ["passive"], allowedMethods: ["GET"], permittedTestAccountRefs: [],
    limits: { maxRequestsPerSecond: 100, maxRequests, maxDurationMs: 30000,
      maxPages: 1, maxBytes: 100000 },
    issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60000).toISOString(),
    revoked: false, reviewer: { reviewerId: "reviewer", status: "approved",
      reviewedAt: new Date(now - 1000).toISOString(), writtenApprovalRef: "TLS-TEST",
      approvedModes: ["passive"], approvedEgress: true } });
  const job = new WorkerBroker().prepareJob({ jobId: "tls-job", runId: "tls-run",
    workerType: "security", config, approval, requestedMode: "passive",
    requiresExternalEgress: true, ceilings: { cpus: 1, memoryMb: 256,
      pidsLimit: 64, timeoutMs: 30000, scratchLimitMb: 64 } });
  return { job, liveApproval: approval };
}

async function connectRequest(port: number, authority: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    let response = "";
    socket.setTimeout(3000, () => socket.destroy(new Error("CONNECT timed out")));
    socket.on("connect", () => socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`));
    socket.on("data", chunk => { response += chunk.toString(); socket.end(); });
    socket.on("error", reject);
    socket.on("close", () => resolve(response));
  });
}

async function rawRequest(port: number, payload: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    const chunks: Buffer[] = [];
    let settled = false;
    socket.setTimeout(3000, () => socket.destroy(new Error("Raw TLS probe timed out")));
    socket.on("connect", () => socket.write(payload));
    socket.on("data", chunk => { chunks.push(chunk); settled = true; resolve(Buffer.concat(chunks)); socket.destroy(); });
    socket.on("error", reject);
    socket.on("close", () => { if (!settled) resolve(Buffer.concat(chunks)); });
  });
}

async function lfConnectRequest(port: number, authority: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.setTimeout(3000, () => socket.destroy(new Error("LF CONNECT timed out")));
    socket.on("connect", () => socket.write(`CONNECT ${authority} HTTP/1.0\n\n`));
    socket.on("data", chunk => { resolve(chunk.toString()); socket.destroy(); });
    socket.on("error", reject);
  });
}

async function lfTunnelRoundTrip(port: number, authority: string, payload: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    let connected = false;
    socket.setTimeout(3000, () => socket.destroy(new Error("LF tunnel timed out")));
    socket.on("connect", () => socket.write(`CONNECT ${authority} HTTP/1.0\n\n`));
    socket.on("data", chunk => {
      if (!connected) {
        if (!chunk.toString().includes("200 Connection Established")) { reject(new Error("LF CONNECT failed")); socket.destroy(); return; }
        connected = true;
        socket.write(payload);
      } else { resolve(chunk); socket.destroy(); }
    });
    socket.on("error", reject);
  });
}

describe("T31 TLS-only CONNECT boundary", () => {
  it("dials only an approved authority at a validated numeric address", async () => {
    const upstream = net.createServer(socket => socket.on("data", bytes => socket.write(bytes)));
    servers.push(upstream);
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const addr = upstream.address();
    if (!addr || typeof addr === "string") throw new Error("No upstream port");
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      dial: (address, port) => {
        expect(address).toBe("93.184.215.14"); expect(port).toBe(443);
        dialCount += 1;
        return net.connect(addr.port, "127.0.0.1");
      } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    expect(await connectRequest(proxy.port, "other.example.com:443")).toContain("403 Forbidden");
    expect(dialCount).toBe(0);
    expect(await connectRequest(proxy.port, "tls.example.com:443")).toContain("200 Connection Established");
    expect(dialCount).toBe(1);
  });

  it("rejects mixed public/private DNS answers before opening a socket", async () => {
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 },
        { address: "169.254.169.254", family: 4 }],
      dial: () => { dialCount += 1; throw new Error("Must not dial"); } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    expect(await connectRequest(proxy.port, "tls.example.com:443")).toContain("403 Forbidden");
    await rawRequest(proxy.port, Buffer.from([0x16, 0x03, 0x01, 0, 4, 0x01, 0, 0, 0]));
    expect(dialCount).toBe(0);
  });

  it("relays a TLS ClientHello to the approved numeric target and rejects other raw bytes", async () => {
    let upstreamBytes = 0;
    const upstream = net.createServer(socket => { fixtureSockets.push(socket); socket.on("data", bytes => {
      upstreamBytes += bytes.length;
      socket.write(bytes);
    }); });
    servers.push(upstream);
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const addr = upstream.address();
    if (!addr || typeof addr === "string") throw new Error("No upstream port");
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      dial: (address, port) => {
        expect(address).toBe("93.184.215.14"); expect(port).toBe(443);
        dialCount += 1;
        return net.connect(addr.port, "127.0.0.1");
      } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    const hello = Buffer.from([0x16, 0x03, 0x01, 0, 4, 0x01, 0, 0, 0]);
    expect(await rawRequest(proxy.port, hello)).toEqual(hello);
    expect(upstreamBytes).toBe(hello.length);
    expect(dialCount).toBe(1);
    await rawRequest(proxy.port, Buffer.from([0x00, 0x03, 0x01, 0, 4, 0x01, 0, 0, 0]));
    expect(dialCount).toBe(1);
  });

  it("rechecks the connection limit after concurrent DNS lookups", async () => {
    const upstream = net.createServer(socket => { fixtureSockets.push(socket); });
    servers.push(upstream);
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const addr = upstream.address();
    if (!addr || typeof addr === "string") throw new Error("No upstream port");
    let finishLookup: (() => void) | undefined;
    const lookupGate = new Promise<void>(resolve => { finishLookup = resolve; });
    let lookups = 0;
    let dialCount = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(1),
      resolver: async () => {
        lookups += 1;
        if (lookups === 2) finishLookup?.();
        await lookupGate;
        return [{ address: "93.184.215.14", family: 4 }];
      },
      dial: () => { dialCount += 1; return net.connect(addr.port, "127.0.0.1"); } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    const responses = await Promise.all([
      connectRequest(proxy.port, "tls.example.com:443"),
      connectRequest(proxy.port, "tls.example.com:443"),
    ]);
    expect(lookups).toBe(2);
    expect(responses.filter(value => value.includes("200 Connection Established"))).toHaveLength(1);
    expect(responses.filter(value => value.includes("403 Forbidden"))).toHaveLength(1);
    expect(dialCount).toBe(1);
  });

  it("accepts only the approved testssl LF-only CONNECT authority", async () => {
    const upstream = net.createServer(socket => { fixtureSockets.push(socket); socket.on("data", bytes => socket.write(bytes)); });
    servers.push(upstream);
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const addr = upstream.address();
    if (!addr || typeof addr === "string") throw new Error("No upstream port");
    let dials = 0;
    const broker = createTlsConnectBroker({ loadRegistration: async () => registration(),
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      dial: () => { dials += 1; return net.connect(addr.port, "127.0.0.1"); } });
    servers.push(broker);
    await new Promise<void>(resolve => broker.listen(0, "127.0.0.1", resolve));
    const proxy = broker.address();
    if (!proxy || typeof proxy === "string") throw new Error("No proxy port");
    expect(await lfConnectRequest(proxy.port, "tls.example.com:443")).toContain("200 Connection Established");
    const hello = Buffer.from([0x16, 0x03, 0x01, 0, 4, 0x01, 0, 0, 0]);
    expect(await lfTunnelRoundTrip(proxy.port, "tls.example.com:443", hello)).toEqual(hello);
    expect(await lfConnectRequest(proxy.port, "other.example.com:443")).toContain("403 Forbidden");
    expect(dials).toBe(2);
  });
});
