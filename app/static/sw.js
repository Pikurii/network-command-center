const CACHE_NAME = "ncc-pwa-v1";
const STATIC_ASSETS = [
  "/manifest.json",
  "/static/icons/icon-192.png",
  "/static/icons/icon-512.png",
  "/static/icons/icon-maskable-512.png",
  "/static/icons/apple-touch-icon.png",
];

const OFFLINE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Offline - Network Command Center</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #141415; color: #ededed; font-family: system-ui, -apple-system, sans-serif; padding: 24px; }
    .card { max-width: 380px; width: 100%; background: #19191b; border: 1px solid rgba(237,237,237,0.1); border-radius: 12px; padding: 24px; text-align: center; }
    h1 { font-size: 16px; margin: 0 0 8px; font-weight: 600; }
    p { font-size: 13px; color: #a1a1a6; margin: 0 0 18px; line-height: 1.5; }
    button { height: 36px; padding: 0 16px; border-radius: 8px; border: none; background: #ededed; color: #0f0f10; font-size: 13px; font-weight: 500; cursor: pointer; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Server Unreachable</h1>
    <p>Could not connect to Network Command Center. Check your Wi-Fi or VPN connection and try again.</p>
    <button type="button" onclick="location.reload()">Retry</button>
  </div>
</body>
</html>`;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Never cache live API telemetry, speedtest streams, or Prometheus metrics
  if (url.pathname.startsWith("/api/") || url.pathname === "/metrics") return;

  // Navigation requests: network-first with clean offline fallback
  if (req.mode === "navigate" || url.pathname === "/") {
    event.respondWith(
      fetch(req).catch(() =>
        new Response(OFFLINE_HTML, {
          status: 503,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        })
      )
    );
    return;
  }

  // Static PWA assets: cache-first with background refresh
  if (STATIC_ASSETS.includes(url.pathname)) {
    event.respondWith(
      caches.match(req).then((cached) => {
        const netFetch = fetch(req)
          .then((res) => {
            if (res && res.ok) {
              const copy = res.clone();
              caches.open(CACHE_NAME).then((c) => c.put(req, copy));
            }
            return res;
          })
          .catch(() => cached);
        return cached || netFetch;
      })
    );
  }
});
