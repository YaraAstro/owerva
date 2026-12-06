import net, { type Socket } from "node:net";
import { ApprovalRecord, WorkerJobPayload, type WorkerJobPayload as Job } from "@owerva/schema";
import { createScopePolicy, defaultDnsResolver, evaluateApproval,
  evaluateScopePolicy, hashApprovalRecord, validateResolvedAddress,
  type DnsResolver } from "@owerva/scope";

export interface TlsConnectBrokerOptions {
  readonly loadRegistration: () => Promise<unknown>;
  readonly resolver?: DnsResolver;
  /** Test seam only. Production always dials the verified numeric address. */
  readonly dial?: (address: string, port: number) => Socket;
}

const MAX_CONNECTIONS = 600;
const MAX_CONCURRENT = 8;
const MAX_TOTAL_BYTES = 20_000_000;
const MAX_SOCKET_BYTES = 512_000;
const MAX_DURATION_MS = 180_000;

function parseRegistration(raw: unknown): { job: Job; approval: ApprovalRecord; target: URL } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Missing TLS registration");
  const input = raw as Record<string, unknown>;
  const job = WorkerJobPayload.parse(input.job);
  const approval = ApprovalRecord.parse(input.liveApproval);
  const target = new URL(job.config.target.baseUrl);
  if (job.workerType !== "security" || job.requestedMode !== "passive" ||
      job.config.scope.mode !== "staging" || target.protocol !== "https:" ||
      (target.port && target.port !== "443") ||
      job.approvalSnapshot.record.approvalId !== approval.approvalId ||
      hashApprovalRecord(approval) !== job.approvalSnapshot.approvalDigest)
    throw new Error("Invalid TLS registration");
  const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
  if (!evaluateScopePolicy(policy, target.toString()).allowed)
    throw new Error("TLS target outside job scope");
  const decision = evaluateApproval({ approval: job.approvalSnapshot,
    targetUrl: target.toString(), environment: "staging", requestedMode: "passive",
    requestedMethod: "GET", requiresExternalEgress: true,
    requestedLimits: { maxRequests: job.config.scope.maxRequests,
      maxDurationMs: job.config.scope.maxDurationMs },
    lookupLiveApproval: id => id === approval.approvalId ? approval : undefined });
  if (!decision.allowed) throw new Error(`TLS approval denied: ${decision.code}`);
  return { job, approval, target };
}

function isTlsClientHello(packet: Buffer | undefined): packet is Buffer {
  if (!packet || packet.length < 6 || packet.length > 20_000) return false;
  const recordLength = packet.readUInt16BE(3);
  return packet[0] === 0x16 && packet[1] === 0x03 && packet[2]! <= 0x04 &&
    packet[5] === 0x01 &&
    recordLength > 0 && recordLength <= 16_384;
}

/** Dedicated one-job TLS broker. Attach it only to a private TLS scanner network. */
export function createTlsConnectBroker(options: TlsConnectBrokerOptions): net.Server {
  const resolver = options.resolver ?? defaultDnsResolver;
  const dial = options.dial ?? ((address: string, port: number) => net.connect({ host: address, port }));
  const started = Date.now();
  let connections = 0;
  let active = 0;
  let totalBytes = 0;
  const sockets = new Set<Socket>();
  const server = net.createServer();
  const handleTunnel = (client: Socket, authority?: string, initialPacket?: Buffer) => {
    const rawTls = initialPacket !== undefined;
    client.pause();
    let stage = "registration";
    void (async () => {
      const { job, target } = parseRegistration(await options.loadRegistration());
      stage = "authority-or-budget";
      const expected = `${target.hostname}:443`;
      if ((!rawTls && authority !== expected) ||
          connections >= Math.min(MAX_CONNECTIONS, job.config.scope.maxRequests) ||
          active >= MAX_CONCURRENT ||
          Date.now() - started >= Math.min(MAX_DURATION_MS, job.config.scope.maxDurationMs) ||
          totalBytes + (initialPacket?.length ?? 0) >= Math.min(MAX_TOTAL_BYTES, job.config.scope.maxBytes))
        throw new Error("TLS tunnel denied by job scope or budget");
      const policy = createScopePolicy(job.config, { allowNonFixtureModes: true });
      stage = "dns";
      const addresses = await resolver(target.hostname);
      if (addresses.length === 0) throw new Error("TLS DNS returned no addresses");
      for (const entry of addresses) {
        if (!validateResolvedAddress(entry.address, policy!).allowed)
          throw new Error("TLS DNS contained a forbidden address");
      }
      // Recheck after the asynchronous lookup, then reserve before dialing.
      stage = "authority-or-budget";
      if (connections >= Math.min(MAX_CONNECTIONS, job.config.scope.maxRequests) ||
          active >= MAX_CONCURRENT ||
          Date.now() - started >= Math.min(MAX_DURATION_MS, job.config.scope.maxDurationMs))
        throw new Error("TLS connection budget exhausted");
      connections += 1; active += 1;
      stage = "dial";
      let upstream: Socket;
      try { upstream = dial(addresses[0]!.address, 443); }
      catch { active -= 1; throw new Error("TLS upstream dial failed"); }
      sockets.add(client); sockets.add(upstream);
      let socketBytes = initialPacket?.length ?? 0;
      totalBytes += socketBytes;
      const closePair = () => { client.destroy(); upstream.destroy(); };
      const count = (chunk: Buffer) => {
        socketBytes += chunk.length; totalBytes += chunk.length;
        if (socketBytes > MAX_SOCKET_BYTES ||
            totalBytes > Math.min(MAX_TOTAL_BYTES, job.config.scope.maxBytes) ||
            Date.now() - started >= Math.min(MAX_DURATION_MS, job.config.scope.maxDurationMs))
          closePair();
      };
      client.on("data", count); upstream.on("data", count);
      client.setTimeout(15_000, closePair); upstream.setTimeout(15_000, closePair);
      upstream.once("connect", () => {
        process.stderr.write("TLS_EVENT:upstream-connected\n");
        stage = "tunnel";
        if (initialPacket) {
          client.on("data", chunk => upstream.write(chunk));
          upstream.on("data", chunk => client.write(chunk));
          upstream.write(initialPacket);
          client.resume();
        } else {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          client.pipe(upstream); upstream.pipe(client);
        }
      });
      client.once("close", () => { active -= 1; sockets.delete(client); sockets.delete(upstream); upstream.destroy(); });
      upstream.once("close", () => client.destroy());
      upstream.once("error", () => { process.stderr.write("TLS_EVENT:upstream-error\n"); closePair(); });
      client.once("error", closePair);
    })().catch(() => {
      process.stderr.write(`TLS_EVENT:denied-${stage}\n`);
      if (rawTls) client.destroy();
      else client.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n", () => client.destroy());
    });
  };
  server.on("connection", client => {
    process.stderr.write("TLS_EVENT:tcp-accepted\n");
    let first = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      first = Buffer.concat([first, chunk]);
      if (first.length > 20_000) { client.destroy(); return; }
      if (first[0] === 0x16) {
        if (first.length < 6) return;
        client.removeListener("data", onData);
        if (isTlsClientHello(first)) {
          process.stderr.write("TLS_EVENT:raw-tls-received\n");
          handleTunnel(client, undefined, first);
        } else client.destroy();
        return;
      }
      const prefix = "CONNECT";
      const firstText = first.toString("ascii");
      if (first.length > 512 || !prefix.startsWith(firstText.slice(0, Math.min(firstText.length, prefix.length)))) {
        client.destroy(); return;
      }
      const separator = firstText.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
      const end = firstText.indexOf(separator);
      if (end < 0) return;
      client.removeListener("data", onData);
      if (end + separator.length !== first.length) { client.destroy(); return; }
      const lines = firstText.slice(0, end).split(separator === "\r\n\r\n" ? "\r\n" : "\n");
      const match = /^CONNECT ([a-zA-Z0-9.-]+):443 HTTP\/1\.[01]$/.exec(lines[0] ?? "");
      const authority = match ? `${match[1]}:443` : "";
      if (!match || lines.slice(1).some(line => line !== `Host: ${authority}`)) {
        client.destroy(); return;
      }
      process.stderr.write(`TLS_EVENT:${separator === "\n\n" ? "lf-connect-received" : "connect-received"}\n`);
      handleTunnel(client, authority);
    };
    client.on("data", onData);
  });
  server.on("close", () => { for (const socket of sockets) socket.destroy(); });
  return server;
}
