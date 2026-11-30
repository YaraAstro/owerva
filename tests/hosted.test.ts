import { describe, expect, it, vi } from "vitest";
import { inspectHostedSite } from "../packages/core/dist/index.js";

describe("passive hosted inspection", () => {
  it("inspects an explicitly named public HTTPS origin with HEAD", async () => {
    const transport = vi.fn(async () => ({
      status: 200,
      headers: {
        "content-type": "text/html",
        "strict-transport-security": "max-age=31536000",
      },
      body: Buffer.alloc(0),
    }));
    const report = await inspectHostedSite("https://example.com/", {
      resolver: async () => [{ address: "93.184.215.14", family: 4 }],
      transport,
    });
    expect(report.status).toBe(200);
    expect(report.checks.strictTransportSecurity).toBe("max-age=31536000");
    expect(transport).toHaveBeenCalledWith(
      expect.objectContaining({ method: "HEAD" }),
    );
  });

  it("rejects private DNS answers before transport", async () => {
    const transport = vi.fn();
    await expect(
      inspectHostedSite("https://example.com/", {
        resolver: async () => [{ address: "127.0.0.1", family: 4 }],
        transport,
      }),
    ).rejects.toThrow();
    expect(transport).not.toHaveBeenCalled();
  });

  it("does not follow an off-origin redirect", async () => {
    const transport = vi.fn(async () => ({
      status: 302,
      headers: { location: "https://different.example/" },
      body: Buffer.alloc(0),
    }));
    await expect(
      inspectHostedSite("https://example.com/", {
        resolver: async () => [{ address: "93.184.215.14", family: 4 }],
        transport,
      }),
    ).rejects.toThrow(/outside approved allowedOrigins/);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it("rejects non-HTTPS URLs and custom ports", async () => {
    await expect(inspectHostedSite("http://example.com/")).rejects.toThrow();
    await expect(
      inspectHostedSite("https://example.com:8443/"),
    ).rejects.toThrow();
  });
});
