import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

/**
 * Synthetic lab token registry used strictly by the local isolated auth-app fixture.
 * Never store or reuse real application credentials here.
 */
export const AUTH_FIXTURE_SYNTHETIC_TOKENS = Object.freeze({
  "lab/auth-app/user-alpha": "Bearer lab-synth-token-alpha-user",
  "lab/auth-app/user-beta": "Bearer lab-synth-token-beta-user",
  "lab/auth-app/admin": "Bearer lab-synth-token-platform-admin",
  "lab/auth-app/expired-alpha": "Bearer lab-synth-token-expired-alpha",
});

const TOKEN_TO_IDENTITY = new Map([
  [
    "lab-synth-token-alpha-user",
    {
      userId: "user-alpha",
      role: "ordinary-user",
      storeId: "store-alpha",
      expired: false,
    },
  ],
  [
    "lab-synth-token-beta-user",
    {
      userId: "user-beta",
      role: "ordinary-user",
      storeId: "store-beta",
      expired: false,
    },
  ],
  [
    "lab-synth-token-platform-admin",
    {
      userId: "admin-1",
      role: "admin",
      storeId: null,
      expired: false,
    },
  ],
  [
    "lab-synth-token-expired-alpha",
    {
      userId: "user-alpha",
      role: "ordinary-user",
      storeId: "store-alpha",
      expired: true,
    },
  ],
]);

const STORES = [
  { id: "store-alpha", name: "Alpha Store (Synthetic)", synthetic: true },
  { id: "store-beta", name: "Beta Store (Synthetic)", synthetic: true },
];

const PRIVATE_FILES = [
  {
    id: "file-alpha-1",
    storeId: "store-alpha",
    ownerId: "user-alpha",
    filename: "alpha-invoice-synthetic.txt",
    content: "Synthetic private invoice for Alpha Store (isolated lab fixture)",
    synthetic: true,
  },
  {
    id: "file-beta-1",
    storeId: "store-beta",
    ownerId: "user-beta",
    filename: "beta-invoice-synthetic.txt",
    content: "Synthetic private invoice for Beta Store (isolated lab fixture)",
    synthetic: true,
  },
];

function createSeedOrders() {
  return [
    {
      id: "order-alpha-1",
      storeId: "store-alpha",
      ownerId: "user-alpha",
      status: "submitted",
      item: "Synthetic Canvas Print",
      totalCents: 12000,
      synthetic: true,
      seeded: true,
    },
    {
      id: "order-alpha-2",
      storeId: "store-alpha",
      ownerId: "user-alpha-peer",
      status: "submitted",
      item: "Synthetic Gallery Frame",
      totalCents: 4500,
      synthetic: true,
      seeded: true,
    },
    {
      id: "order-beta-1",
      storeId: "store-beta",
      ownerId: "user-beta",
      status: "submitted",
      item: "Synthetic Brass Plaque",
      totalCents: 28000,
      synthetic: true,
      seeded: true,
    },
  ];
}

function wrapHtml(title, body) {
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>` +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    "</head><body>" +
    body +
    "</body></html>"
  );
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(payload));
}

function sendHtml(res, status, title, body) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(wrapHtml(title, body));
}

function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string") {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  const cookieHeader = req.headers.cookie;
  if (typeof cookieHeader === "string") {
    for (const part of cookieHeader.split(";")) {
      const [rawKey, ...rest] = part.trim().split("=");
      if (rawKey === "lab_session" && rest.length > 0) {
        return rest.join("=").trim();
      }
    }
  }
  return null;
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > 64 * 1024) {
      throw new Error("Request body too large");
    }
    chunks.push(buf);
  }
  if (chunks.length === 0) {
    return {};
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) {
    return {};
  }
  return JSON.parse(text);
}

function canTransitionOrder(
  currentStatus,
  targetStatus,
  isOwner,
  isAdmin,
  failing,
) {
  if (currentStatus === "draft" && targetStatus === "submitted") {
    return isOwner || isAdmin;
  }
  if (currentStatus === "submitted" && targetStatus === "approved") {
    if (failing) {
      // Deliberate broken workflow role check in failing fixture
      return isOwner || isAdmin;
    }
    return isAdmin;
  }
  if (targetStatus === "cancelled") {
    return isOwner || isAdmin;
  }
  return null;
}

/**
 * Starts the isolated synthetic authorization fixture server.
 * Supports `variant: 'known-good' | 'failing'` to test both passing expectations
 * and deliberately seeded role/tenant/ownership/session-expiry mismatches.
 * Never connects to real databases or external hosts.
 */
export function startAuthFixtureServer(options = {}) {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  const variant = options.variant === "failing" ? "failing" : "known-good";
  const failing = variant === "failing";

  let orders = createSeedOrders();

  const server = createServer(async (req, res) => {
    const requestUrl = new URL(req.url ?? "/", `http://${host}:${port}`);
    const pathname = requestUrl.pathname;
    const method = (req.method ?? "GET").toUpperCase();

    const rawToken = extractToken(req);
    const identity = rawToken
      ? (TOKEN_TO_IDENTITY.get(rawToken) ?? null)
      : null;
    const isAuthenticated = identity !== null && (!identity.expired || failing);

    const requireAuth = () => {
      if (!identity) {
        sendJson(res, 401, { error: "Authentication required" });
        return null;
      }
      if (identity.expired && !failing) {
        sendJson(res, 401, { error: "Session expired" });
        return null;
      }
      return identity;
    };

    if (pathname === "/health" && method === "GET") {
      sendJson(res, 200, { ok: true, variant, synthetic: true });
      return;
    }

    if (pathname === "/stores" && method === "GET") {
      const accept = String(req.headers.accept ?? "");
      if (accept.includes("application/json")) {
        sendJson(res, 200, { stores: STORES });
        return;
      }
      sendHtml(
        res,
        200,
        "Synthetic Stores",
        "<main><h1>Synthetic Stores</h1><ul>" +
          STORES.map(
            (s) => `<li><a href="/stores/${s.id}/gallery">${s.name}</a></li>`,
          ).join("") +
          "</ul></main>",
      );
      return;
    }

    const galleryMatch = /^\/stores\/([^/]+)\/gallery$/.exec(pathname);
    if (galleryMatch && method === "GET") {
      const store = STORES.find((s) => s.id === galleryMatch[1]);
      if (!store) {
        sendHtml(
          res,
          404,
          "Store Not Found",
          "<main><h1>Store Not Found</h1></main>",
        );
        return;
      }
      sendHtml(
        res,
        200,
        `${store.name} Gallery`,
        `<main><h1>${store.name} Gallery</h1>` +
          '<button type="button" id="open-gallery">Open gallery</button>' +
          '<div id="gallery-dialog" role="dialog" aria-modal="true" aria-labelledby="gallery-title" hidden>' +
          '<h2 id="gallery-title">Artwork preview</h2>' +
          "<p>Synthetic gallery preview.</p>" +
          '<button type="button" id="close-gallery">Close gallery</button>' +
          "</div>" +
          '<form id="enquiry-form">' +
          '<label for="enquiry-note">Enquiry note</label>' +
          '<input id="enquiry-note" name="note" type="text">' +
          '<button type="submit">Send synthetic enquiry</button>' +
          '<p id="enquiry-status" role="status"></p>' +
          "</form></main>" +
          "<script>" +
          'const openBtn=document.getElementById("open-gallery");' +
          'const closeBtn=document.getElementById("close-gallery");' +
          'const dialog=document.getElementById("gallery-dialog");' +
          'openBtn.addEventListener("click",()=>{dialog.hidden=false;closeBtn.focus();});' +
          'closeBtn.addEventListener("click",()=>{dialog.hidden=true;openBtn.focus();});' +
          'document.getElementById("enquiry-form").addEventListener("submit",(e)=>{' +
          'e.preventDefault();document.getElementById("enquiry-status").textContent="Synthetic enquiry received";});' +
          "</script>",
      );
      return;
    }

    if (pathname === "/api/me" && method === "GET") {
      const auth = requireAuth();
      if (!auth) return;
      sendJson(res, 200, {
        userId: auth.userId,
        role: auth.role,
        storeId: auth.storeId,
        synthetic: true,
      });
      return;
    }

    if (pathname === "/api/admin/audit-summary" && method === "GET") {
      const auth = requireAuth();
      if (!auth) return;
      if (auth.role !== "admin" && !failing) {
        sendJson(res, 403, { error: "Forbidden: admin role required" });
        return;
      }
      sendJson(res, 200, {
        totalStores: STORES.length,
        totalOrders: orders.length,
        adminOnly: true,
        synthetic: true,
      });
      return;
    }

    if (pathname === "/admin" && method === "GET") {
      if (!isAuthenticated) {
        sendHtml(
          res,
          401,
          "Unauthorized",
          "<main><h1>Authentication required</h1></main>",
        );
        return;
      }
      if (identity.role !== "admin" && !failing) {
        sendHtml(
          res,
          403,
          "Forbidden",
          "<main><h1>Admin access required</h1></main>",
        );
        return;
      }
      sendHtml(
        res,
        200,
        "Synthetic Admin Console",
        "<main><h1>Synthetic Admin Console</h1><p>Admin governance view</p></main>",
      );
      return;
    }

    const storeOrdersMatch = /^\/api\/stores\/([^/]+)\/orders$/.exec(pathname);
    if (storeOrdersMatch) {
      const storeId = storeOrdersMatch[1];
      const store = STORES.find((s) => s.id === storeId);
      if (!store) {
        sendJson(res, 404, { error: "Store not found" });
        return;
      }

      if (method === "GET") {
        // Deliberate anonymous exposure on store-beta orders in failing mode
        if (failing && storeId === "store-beta" && !identity) {
          sendJson(res, 200, {
            storeId,
            orders: orders.filter((o) => o.storeId === storeId),
          });
          return;
        }
        const auth = requireAuth();
        if (!auth) return;
        if (auth.role !== "admin" && auth.storeId !== storeId && !failing) {
          sendJson(res, 403, { error: "Forbidden: cross-tenant store access" });
          return;
        }
        sendJson(res, 200, {
          storeId,
          orders: orders.filter((o) => o.storeId === storeId),
        });
        return;
      }

      if (method === "POST") {
        const auth = requireAuth();
        if (!auth) return;
        if (auth.role !== "admin" && auth.storeId !== storeId && !failing) {
          sendJson(res, 403, {
            error: "Forbidden: cannot create order in another tenant",
          });
          return;
        }
        let body;
        try {
          body = await readJsonBody(req);
        } catch {
          sendJson(res, 400, { error: "Invalid JSON body" });
          return;
        }
        if (body.synthetic !== true) {
          sendJson(res, 400, {
            error:
              "Synthetic fixture refuses non-synthetic write payloads (synthetic: true required)",
          });
          return;
        }
        const created = {
          id: `order-synth-${randomBytes(4).toString("hex")}`,
          storeId,
          ownerId: auth.userId,
          status: "draft",
          item:
            typeof body.item === "string" && body.item.trim()
              ? body.item.trim()
              : "Synthetic Order Item",
          totalCents:
            typeof body.totalCents === "number" ? body.totalCents : 1000,
          synthetic: true,
          seeded: false,
        };
        orders.push(created);
        sendJson(res, 201, created);
        return;
      }
    }

    const privateFileMatch =
      /^\/api\/stores\/([^/]+)\/private-files\/([^/]+)$/.exec(pathname);
    if (privateFileMatch && method === "GET") {
      const auth = requireAuth();
      if (!auth) return;
      const [, storeId, fileId] = privateFileMatch;
      const file = PRIVATE_FILES.find(
        (f) => f.id === fileId && f.storeId === storeId,
      );
      if (!file) {
        sendJson(res, 404, { error: "Private file not found" });
        return;
      }
      if (
        auth.role !== "admin" &&
        (auth.storeId !== file.storeId || auth.userId !== file.ownerId) &&
        !failing
      ) {
        sendJson(res, 403, {
          error: "Forbidden: private file outside tenant or owner scope",
        });
        return;
      }
      sendJson(res, 200, file);
      return;
    }

    const orderTransitionMatch = /^\/api\/orders\/([^/]+)\/transition$/.exec(
      pathname,
    );
    if (orderTransitionMatch && method === "PATCH") {
      const auth = requireAuth();
      if (!auth) return;
      const orderId = orderTransitionMatch[1];
      const order = orders.find((o) => o.id === orderId);
      if (!order) {
        sendJson(res, 404, { error: "Order not found" });
        return;
      }
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        sendJson(res, 400, { error: "Invalid JSON body" });
        return;
      }
      if (body.synthetic !== true) {
        sendJson(res, 400, {
          error: "synthetic: true required for workflow test",
        });
        return;
      }
      const targetStatus = String(body.targetStatus ?? "");
      const isOwner =
        order.ownerId === auth.userId && order.storeId === auth.storeId;
      const isAdmin = auth.role === "admin";
      const decision = canTransitionOrder(
        order.status,
        targetStatus,
        isOwner,
        isAdmin,
        failing,
      );
      if (decision === null) {
        sendJson(res, 409, {
          error: `Unsupported workflow transition '${order.status}' -> '${targetStatus}'`,
        });
        return;
      }
      if (!decision) {
        sendJson(res, 403, {
          error: `Forbidden: identity '${auth.role}' cannot perform transition '${order.status}' -> '${targetStatus}'`,
        });
        return;
      }
      if (body.dryRun !== true) {
        order.status = targetStatus;
      }
      sendJson(res, 200, {
        id: order.id,
        storeId: order.storeId,
        previousStatus: order.status,
        targetStatus,
        status: order.status,
        synthetic: true,
      });
      return;
    }

    const orderMatch = /^\/api\/orders\/([^/]+)$/.exec(pathname);
    if (orderMatch) {
      const orderId = orderMatch[1];
      const auth = requireAuth();
      if (!auth) return;
      const order = orders.find((o) => o.id === orderId);
      if (!order) {
        sendJson(res, 404, { error: "Order not found" });
        return;
      }

      if (method === "GET") {
        if (
          auth.role !== "admin" &&
          (auth.storeId !== order.storeId || auth.userId !== order.ownerId) &&
          !failing
        ) {
          sendJson(res, 403, {
            error: "Forbidden: order ownership or tenant mismatch",
          });
          return;
        }
        sendJson(res, 200, order);
        return;
      }

      if (method === "DELETE") {
        if (order.seeded) {
          sendJson(res, 409, {
            error: "Seeded baseline records cannot be deleted directly",
          });
          return;
        }
        if (
          auth.role !== "admin" &&
          (auth.storeId !== order.storeId || auth.userId !== order.ownerId)
        ) {
          sendJson(res, 403, {
            error: "Forbidden: cannot delete another tenant order",
          });
          return;
        }
        orders = orders.filter((o) => o.id !== orderId);
        sendJson(res, 200, { deleted: true, id: orderId });
        return;
      }
    }

    if (pathname === "/api/synthetic/reset" && method === "POST") {
      const auth = requireAuth();
      if (!auth) return;
      if (auth.role !== "admin") {
        sendJson(res, 403, {
          error: "Admin required to reset synthetic state",
        });
        return;
      }
      orders = createSeedOrders();
      sendJson(res, 200, { reset: true, orderCount: orders.length });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort =
        typeof address === "object" && address ? address.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        variant,
        origin: `http://${host}:${boundPort}`,
        getSyntheticOrderIds: () =>
          orders.filter((o) => !o.seeded).map((o) => o.id),
        getOrderCount: () => orders.length,
        reset: () => {
          orders = createSeedOrders();
        },
        close: () =>
          new Promise((resClose, rejClose) =>
            server.close((err) => (err ? rejClose(err) : resClose())),
          ),
      });
    });
  });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const variant = process.argv.includes("--failing") ? "failing" : "known-good";
  const started = await startAuthFixtureServer({
    host: "127.0.0.1",
    port: 4175,
    variant,
  });
  console.log(`Auth Fixture (${started.variant}): ${started.origin}/stores`);
}
