import http, { type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { createActiveBrokerForwarder, createActiveRequestHandler } from
  "../workers/egress-broker/dist/active-reverse-proxy.js";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map(server =>
    new Promise<void>(resolve => server.close(() => resolve()))));
});

async function listen(server: Server): Promise<number> {
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No test server address");
  return address.port;
}

function send(port: number, input: { method?: string; path?: string;
  host?: string; headers?: Record<string, string>; body?: string }) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const request = http.request({ hostname: "127.0.0.1", port,
      method: input.method ?? "GET", path: input.path ?? "/good",
      headers: { host: input.host ?? "staging.example.com", ...input.headers } }, response => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode ?? 0,
        body: Buffer.concat(chunks).toString("utf8") }));
    });
    request.on("error", reject);
    request.end(input.body);
  });
}

describe("T31 internal active reverse proxy", () => {
  it("admits only the explicit multi-page allowlist", async () => {
    const forwarded: string[] = [];
    const proxy = http.createServer(createActiveRequestHandler({
      targetOrigin: "https://staging.example.com",
      allowedPathnames: ["/", "/collection", "/contact"],
      forward: async request => {
        forwarded.push(request.url.toString());
        return { status: 200, headers: {}, body: Buffer.from("ok") };
      },
    }));
    const port = await listen(proxy);
    expect((await send(port, { path: "/collection?sort=new" })).status).toBe(200);
    expect((await send(port, { path: "/contact" })).status).toBe(200);
    expect((await send(port, { path: "/collection/item" })).status).toBe(403);
    expect((await send(port, { path: "/admin" })).status).toBe(403);
    expect(forwarded).toEqual([
      "https://staging.example.com/collection?sort=new",
      "https://staging.example.com/contact",
    ]);
  });
  it("forwards an approved request and rejects wrong host, method, and oversized body", async () => {
    const forwarded: Array<{ url: string; method: string; body?: string;
      headers: Record<string, string> }> = [];
    const denials: string[] = [];
    const server = http.createServer(createActiveRequestHandler({
      targetOrigin: "https://staging.example.com",
      allowedPathnames: ["/good"],
      onDenied: reason => denials.push(reason),
      forward: async request => {
        forwarded.push({ url: request.url.toString(), method: request.method,
          body: request.body?.toString(), headers: request.headers });
        return { status: 201, headers: { "content-type": "text/plain",
          "set-cookie": "session=private" }, body: Buffer.from("ok") };
      },
    }));
    const port = await listen(server);
    expect((await send(port, { method: "POST", path: "/good?q=probe",
      headers: { "content-type": "application/x-www-form-urlencoded",
        cookie: "session=secret" }, body: "q=probe" })).status).toBe(201);
    expect(forwarded).toMatchObject([{ url: "https://staging.example.com/good?q=probe",
      method: "POST", body: "q=probe" }]);
    expect(forwarded[0]!.headers.cookie).toBeUndefined();
    expect((await send(port, { host: "other.example.com" })).status).toBe(403);
    expect((await send(port, { path: "/admin" })).status).toBe(403);
    expect((await send(port, { method: "DELETE" })).status).toBe(403);
    expect((await send(port, { method: "POST", body: "x".repeat(32 * 1024 + 1) })).status).toBe(403);
    expect(forwarded).toHaveLength(1);
    expect(denials).toContain("host");
    expect(denials).toContain("path");
    expect(denials).toContain("method");
    expect(denials).toContain("body-limit");
  });

  it("sends each proxied request to the job broker and fails closed on broker denial", async () => {
    const seen: unknown[] = [];
    let deny = false;
    const broker = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      seen.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      expect(req.headers.authorization).toBe("Bearer fixture-token");
      res.writeHead(deny ? 403 : 200, { "content-type": "application/json" });
      res.end(JSON.stringify(deny ? { error: "denied" } : {
        status: 200, headers: { "content-type": "text/plain" },
        bodyBase64: Buffer.from("fixture").toString("base64"),
      }));
    });
    const brokerPort = await listen(broker);
    const forward = createActiveBrokerForwarder({
      brokerUrl: `http://127.0.0.1:${brokerPort}`, jobId: "job-active", token: "fixture-token" });
    const proxy = http.createServer(createActiveRequestHandler({
      targetOrigin: "https://staging.example.com", forward }));
    const proxyPort = await listen(proxy);
    expect(await send(proxyPort, { method: "POST", body: "q=probe" }))
      .toMatchObject({ status: 200, body: "fixture" });
    expect(seen).toMatchObject([{ jobId: "job-active", method: "POST",
      url: "https://staging.example.com/good",
      bodyBase64: Buffer.from("q=probe").toString("base64") }]);
    deny = true;
    expect((await send(proxyPort, {})).status).toBe(502);
  });
});
