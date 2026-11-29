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
  '/gallery':
    '<nav aria-label="Main menu">' +
    '<ul style="list-style:none;display:flex;gap:16px;padding:0">' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/good">Home</a></li>' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/gallery">Gallery</a></li>' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/form">Contact</a></li>' +
    '</ul>' +
    '</nav>' +
    '<main>' +
    '<h1>Product Showcase</h1>' +
    '<button type="button" id="open-gallery">Open gallery</button>' +
    '<div id="gallery-dialog" role="dialog" aria-modal="true" aria-labelledby="gallery-title" hidden>' +
    '<h2 id="gallery-title">Product gallery</h2>' +
    '<p>High-resolution product preview.</p>' +
    '<button type="button" id="close-gallery">Close gallery</button>' +
    '</div>' +
    '</main>' +
    '<script>' +
    'const openBtn = document.getElementById("open-gallery");' +
    'const closeBtn = document.getElementById("close-gallery");' +
    'const dialog = document.getElementById("gallery-dialog");' +
    'function closeDialog() {' +
    '  if (!dialog.hidden) {' +
    '    dialog.hidden = true;' +
    '    openBtn.focus();' +
    '  }' +
    '}' +
    'openBtn.addEventListener("click", () => {' +
    '  dialog.hidden = false;' +
    '  closeBtn.focus();' +
    '});' +
    'closeBtn.addEventListener("click", closeDialog);' +
    'document.addEventListener("keydown", (e) => {' +
    '  if (e.key === "Escape" && !dialog.hidden) {' +
    '    closeDialog();' +
    '  }' +
    '});' +
    '</script>',
  '/gallery-broken':
    '<nav aria-label="Main menu">' +
    '<ul role="menubar">' +
    '<li role="none"><a role="menuitem" href="/good">Home</a></li>' +
    '</ul>' +
    '</nav>' +
    '<main>' +
    '<h1>Broken Product Showcase</h1>' +
    '<button type="button" id="open-gallery">Open gallery</button>' +
    '<div id="gallery-dialog" role="dialog" aria-labelledby="gallery-title" hidden>' +
    '<h2 id="gallery-title">Product gallery</h2>' +
    '<input type="text" placeholder="Filter without label">' +
    '<div role="button" onclick="document.getElementById(\'gallery-dialog\').hidden=true">Close</div>' +
    '</div>' +
    '</main>' +
    '<script>' +
    'const openBtn = document.getElementById("open-gallery");' +
    'const dialog = document.getElementById("gallery-dialog");' +
    'openBtn.addEventListener("click", () => { dialog.hidden = false; });' +
    '</script>',
  '/form':
    '<main>' +
    '<h1>Synthetic Contact Form</h1>' +
    '<form id="contact-form" novalidate>' +
    '<div>' +
    '<label for="email-input">Email address</label>' +
    '<input id="email-input" name="email" type="email" required>' +
    '</div>' +
    '<p id="form-error" role="alert" hidden>Please enter an email address.</p>' +
    '<button type="submit">Submit form</button>' +
    '</form>' +
    '</main>' +
    '<script>' +
    'const form = document.getElementById("contact-form");' +
    'const email = document.getElementById("email-input");' +
    'const errEl = document.getElementById("form-error");' +
    'form.addEventListener("submit", (e) => {' +
    '  e.preventDefault();' +
    '  if (!email.value.trim()) {' +
    '    email.setAttribute("aria-invalid", "true");' +
    '    email.setAttribute("aria-describedby", "form-error");' +
    '    errEl.hidden = false;' +
    '  } else {' +
    '    email.removeAttribute("aria-invalid");' +
    '    email.removeAttribute("aria-describedby");' +
    '    errEl.hidden = true;' +
    '  }' +
    '});' +
    '</script>',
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
