import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const STATIC_PAGES = {
  '/good': '<h1>Good page</h1><label for="name">Name</label><input id="name">',
  '/overflow': '<h1>Overflow</h1><div style="width:1200px">Too wide</div>',
  '/missing-label': '<h1>Form</h1><input type="text">',
  '/broken-link': '<h1>Links</h1><a href="/missing">Missing</a>',
  '/loop-a': '<h1>Loop A</h1><a href="/loop-b">Go to B</a>',
  '/loop-b': '<h1>Loop B</h1><a href="/loop-a">Go to A</a>',
  '/hostile':
    '<h1>Hostile Strings</h1>' +
    '<p data-payload="<script>alert(1)</script>">&lt;script&gt;alert(1)&lt;/script&gt;</p>' +
    '<p data-csv="=CMD(&apos;calc&apos;)">=CMD(&apos;calc&apos;)</p>' +
    '<p data-ansi="\\u001b[31mRED\\u001b[0m">ANSI escape</p>',
};

function wrapHtml(body) {
  return (
    '<!doctype html><html lang="en"><head><title>Fixture</title>' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '</head><body>' +
    body +
    '</body></html>'
  );
}

/**
 * Starts the deterministic local fixture HTTP server.
 * Intended for local/CI testing only; never bundle into production images.
 */
export function startFixtureServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 4173;
  const sinkOrigin = options.sinkOrigin ?? 'http://127.0.0.1:4174';
  let dynamicCounter = 0;

  const server = createServer((req, res) => {
    const requestUrl = new URL(req.url ?? '/', `http://${host}:${port}`);
    const pathname = requestUrl.pathname;

    if (pathname === '/redirect-sink') {
      res.writeHead(302, {
        Location: `${sinkOrigin}/sink-landing`,
        'Content-Type': 'text/plain; charset=utf-8',
      });
      res.end('Redirecting to controlled sink');
      return;
    }

    if (pathname === '/slow') {
      const requestedDelay = Number(requestUrl.searchParams.get('delayMs') ?? '200');
      const delayMs = Number.isFinite(requestedDelay)
        ? Math.max(0, Math.min(2000, requestedDelay))
        : 200;
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(wrapHtml(`<h1>Slow page</h1><p>Delayed ${delayMs}ms</p>`));
      }, delayMs);
      return;
    }

    if (pathname === '/dynamic') {
      dynamicCounter += 1;
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        wrapHtml(
          `<h1>Dynamic</h1><p id="counter">${dynamicCounter}</p><p id="ts">${new Date().toISOString()}</p>`,
        ),
      );
      return;
    }

    if (pathname === '/headers') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(wrapHtml('<h1>Headers</h1><p>Security headers configured</p>'));
      return;
    }

    const body = Object.hasOwn(STATIC_PAGES, pathname)
      ? STATIC_PAGES[pathname]
      : undefined;

    res.writeHead(body ? 200 : 404, {
      'Content-Type': 'text/html; charset=utf-8',
    });
    res.end(wrapHtml(body ?? '<h1>Not found</h1>'));
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        origin: `http://${host}:${boundPort}`,
        close: () =>
          new Promise((resClose, rejClose) =>
            server.close((err) => (err ? rejClose(err) : resClose())),
          ),
      });
    });
  });
}

/**
 * Starts a controlled sink server that records all incoming requests
 * so tests can assert zero forbidden traffic reaches it.
 */
export function startSinkServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;
  const requests = [];

  const server = createServer((req, res) => {
    requests.push({
      method: req.method ?? 'GET',
      url: req.url ?? '/',
      headers: { ...req.headers },
    });
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('controlled-sink-ok');
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        origin: `http://${host}:${boundPort}`,
        requests,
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
  const started = await startFixtureServer({ host: '127.0.0.1', port: 4173 });
  console.log(`Fixture: ${started.origin}/good`);
}
