import { describe, expect, it } from "vitest";
import { createFetchGate } from "../workers/egress-broker/dist/fetch-gate.js";

describe("broker upstream fetch gate", () => {
  it("keeps queued requests below the configured concurrency ceiling", async () => {
    const acquire = createFetchGate(2, 2);
    const first = await acquire();
    const second = await acquire();
    let thirdEntered = false;
    const third = acquire().then(release => { thirdEntered = true; return release; });
    await Promise.resolve();
    expect(thirdEntered).toBe(false);
    first();
    const thirdRelease = await third;
    expect(thirdEntered).toBe(true);
    second(); thirdRelease();
    const fourth = await acquire();
    fourth();
  });

  it("rejects excess queued requests", async () => {
    const acquire = createFetchGate(1, 1);
    const first = await acquire();
    const second = acquire();
    await expect(acquire()).rejects.toThrow("queue full");
    first();
    const release = await second;
    release();
  });
});
