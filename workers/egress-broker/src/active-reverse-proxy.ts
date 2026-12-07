import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import type { Server as HttpsServer } from "node:https";

const MAX_ACTIVE_BODY_BYTES = 32 * 1024;
const MAX_BROKER_REPLY_BYTES = 3 * 1024 * 1024;
const HOP_OR_SECRET_HEADER = /^(?:host|connection|proxy-.*|transfer-encoding|content-length|upgrade|te|trailer|authorization|cookie|set-cookie)$/i;
const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST"]);

export interface ActiveProxyRequest {
  readonly url: URL;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body?: Buffer;
}

export interface ActiveProxyResponse {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: Buffer;
}

export interface ActiveProxyOptions {
  readonly targetOrigin: string;
  readonly allowedPathnames?: readonly string[];
  readonly forward: (request: ActiveProxyRequest) => Promise<ActiveProxyResponse>;
  readonly onDenied?: (reason: string) => void;
}

function targetOrigin(input: string): URL {
  const parsed = new URL(input);
  if (parsed.protocol !== "https:" || parsed.pathname !== "/" || parsed.search || parsed.hash ||
      parsed.username || parsed.password)
    throw new Error("Active proxy target must be an HTTPS origin");
  return parsed;
}

function deny(res: ServerResponse, reason: string, onDenied?: (reason: string) => void): void {
  onDenied?.(reason);
  res.writeHead(403, { "content-type": "text/plain", "cache-control": "no-store" });
  res.end("Scanner request denied");
}

/** The proxy has no external network attachment; its only forwarder is the job egress broker. */
export function createActiveRequestHandler(options: ActiveProxyOptions) {
  const origin = targetOrigin(options.targetOrigin);
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      if (!ALLOWED_METHODS.has(req.method ?? "")) {
        deny(res, "method", options.onDenied);
        return;
      }
      if (req.headers.host !== origin.host) {
        deny(res, "host", options.onDenied);
        return;
      }
      if (typeof req.url !== "string" || !req.url.startsWith("/") ||
          req.url.startsWith("//") || /[\r\n]/.test(req.url)) {
        deny(res, "path-form", options.onDenied);
        return;
      }
      const url = new URL(req.url, origin);
      if (url.origin !== origin.origin) {
        deny(res, "origin", options.onDenied);
        return;
      }
      if (options.allowedPathnames && !options.allowedPathnames.includes(url.pathname)) {
        deny(res, "path", options.onDenied);
        return;
      }
      const headers: Record<string, string> = {};
      let headerCount = 0;
      for (const [name, value] of Object.entries(req.headers)) {
        if (HOP_OR_SECRET_HEADER.test(name)) continue;
        if (++headerCount > 32 || typeof value !== "string" || value.length > 8192 || /[\r\n]/.test(value)) {
          deny(res, "headers", options.onDenied);
          return;
        }
        headers[name] = value;
      }
      const chunks: Buffer[] = [];
      let bodyBytes = 0;
      for await (const chunk of req) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bodyBytes += bytes.length;
        if (bodyBytes > MAX_ACTIVE_BODY_BYTES) {
          deny(res, "body-limit", options.onDenied);
          return;
        }
        chunks.push(bytes);
      }
      if (req.method !== "POST" && bodyBytes !== 0) {
        deny(res, "unexpected-body", options.onDenied);
        return;
      }
      const reply = await options.forward({ url, method: req.method!, headers,
        ...(req.method === "POST" ? { body: Buffer.concat(chunks) } : {}) });
      if (!Number.isInteger(reply.status) || reply.status < 100 || reply.status > 599 ||
          reply.body.length > MAX_BROKER_REPLY_BYTES)
        throw new Error("Invalid broker response");
      const safeResponseHeaders: Record<string, string | string[]> = {
        "cache-control": "no-store", "content-length": String(reply.body.length),
      };
      for (const [name, value] of Object.entries(reply.headers)) {
        if (HOP_OR_SECRET_HEADER.test(name) || value === undefined) continue;
        safeResponseHeaders[name] = value;
      }
      res.writeHead(reply.status, safeResponseHeaders);
      res.end(reply.body);
    } catch {
      options.onDenied?.("broker-or-proxy-error");
      if (!res.headersSent) res.writeHead(502, { "cache-control": "no-store" });
      res.end("Scanner transport unavailable");
    }
  };
}

export function createActiveReverseProxy(options: ActiveProxyOptions & {
  readonly tlsKey: Buffer;
  readonly tlsCert: Buffer;
}): HttpsServer {
  const server = https.createServer({ key: options.tlsKey, cert: options.tlsCert },
    createActiveRequestHandler(options));
  server.on("connect", (_request, socket) => {
    options.onDenied?.("connect");
    socket.destroy();
  });
  server.on("upgrade", (_request, socket) => {
    options.onDenied?.("upgrade");
    socket.destroy();
  });
  return server;
}

/** The internal reverse proxy delegates each request to the broker's per-job approval gate. */
export function createActiveBrokerForwarder(input: {
  readonly brokerUrl: string;
  readonly jobId: string;
  readonly token: string;
}) {
  const endpoint = new URL("/v1/fetch", input.brokerUrl);
  if (endpoint.protocol !== "http:" || !endpoint.hostname || !input.jobId || !input.token)
    throw new Error("Invalid active broker forwarding configuration");
  return (request: ActiveProxyRequest): Promise<ActiveProxyResponse> => new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify({ jobId: input.jobId,
      url: request.url.toString(), method: request.method, headers: request.headers,
      ...(request.body !== undefined ? { bodyBase64: request.body.toString("base64") } : {}) }));
    const connection = http.request(endpoint, { method: "POST", timeout: 30_000,
      headers: { authorization: `Bearer ${input.token}`,
        "content-type": "application/json", "content-length": payload.length } }, response => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      response.on("data", (chunk: Buffer) => {
        bytes += chunk.length;
        if (bytes > MAX_BROKER_REPLY_BYTES * 2) {
          response.destroy(new Error("Active broker reply limit exceeded"));
          return;
        }
        chunks.push(chunk);
      });
      response.on("error", reject);
      response.on("end", () => {
        try {
          if (response.statusCode !== 200) throw new Error("Active broker denied request");
          const raw = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
          if (typeof raw.status !== "number" || typeof raw.bodyBase64 !== "string" ||
              !raw.headers || typeof raw.headers !== "object" || Array.isArray(raw.headers))
            throw new Error("Invalid active broker reply");
          const body = Buffer.from(raw.bodyBase64, "base64");
          if (body.length > MAX_BROKER_REPLY_BYTES || body.toString("base64") !== raw.bodyBase64)
            throw new Error("Invalid active broker body");
          resolve({ status: raw.status, headers: raw.headers as ActiveProxyResponse["headers"], body });
        } catch (error) { reject(error); }
      });
    });
    connection.on("timeout", () => connection.destroy(new Error("Active broker timed out")));
    connection.on("error", reject);
    connection.end(payload);
  });
}
