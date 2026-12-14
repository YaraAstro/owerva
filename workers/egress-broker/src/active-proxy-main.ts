import { readFile } from "node:fs/promises";
import { createActiveBrokerForwarder, createActiveReverseProxy } from "./active-reverse-proxy.js";

interface Registration {
  readonly targetOrigin: string;
  readonly allowedPathnames: readonly string[];
  readonly brokerUrl: string;
  readonly jobId: string;
}

async function main(): Promise<void> {
  const registrationFile = process.env.OWERA_ACTIVE_PROXY_REGISTRATION_FILE;
  const tokenFile = process.env.OWERA_ACTIVE_PROXY_TOKEN_FILE;
  const certFile = process.env.OWERA_ACTIVE_PROXY_CERT_FILE;
  const keyFile = process.env.OWERA_ACTIVE_PROXY_KEY_FILE;
  if (!registrationFile || !tokenFile || !certFile || !keyFile)
    throw new Error("Active proxy registration, token, and certificate paths are required");
  const registration = JSON.parse(await readFile(registrationFile, "utf8")) as Registration;
  const broker = new URL(registration.brokerUrl);
  if (broker.protocol !== "http:" || !/^ow_zap_active_broker_[a-f0-9]{10}$/.test(broker.hostname) ||
      broker.port !== "8443" || !/^job-zap-active-[a-f0-9]{10}$/.test(registration.jobId) ||
      !Array.isArray(registration.allowedPathnames) ||
      registration.allowedPathnames.length < 1 || registration.allowedPathnames.length > 3 ||
      !registration.allowedPathnames.every(path => typeof path === "string" &&
        /^\/[a-zA-Z0-9/_-]*$/.test(path) && !path.includes("//")) ||
      new Set(registration.allowedPathnames).size !== registration.allowedPathnames.length)
    throw new Error("Invalid active proxy registration");
  const token = (await readFile(tokenFile, "utf8")).trim();
  if (!/^[A-Za-z0-9_-]{32,256}$/.test(token)) throw new Error("Invalid active proxy token");
  const server = createActiveReverseProxy({
    targetOrigin: registration.targetOrigin,
    allowedPathnames: registration.allowedPathnames,
    tlsCert: await readFile(certFile), tlsKey: await readFile(keyFile),
    forward: createActiveBrokerForwarder({ brokerUrl: registration.brokerUrl,
      jobId: registration.jobId, token }),
    onDenied: reason => process.stdout.write(`owerva-active-proxy-denied:${reason}\n`),
  });
  server.listen(443, "0.0.0.0");
  server.once("error", () => {
    process.stderr.write("Active proxy failed to bind\n");
    process.exitCode = 1;
  });
}

void main().catch(() => {
  process.stderr.write("Active proxy failed to start\n");
  process.exitCode = 1;
});
