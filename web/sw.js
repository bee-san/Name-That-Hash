// Service worker: the site downloads once, then loads from the cache, including offline.
// The cache name is filled in with the crate version and git commit by
// .github/workflows/pages.yml.
const CACHE = "nth-__VERSION__";
const PRECACHE = [
  "./",
  "./index.html",
  "./worker.js",
  "./pkg/name_that_hash.js",
  "./pkg/name_that_hash_bg.wasm",
  "./og.png",
];

async function precache() {
  const cache = await caches.open(CACHE);
  // cache: "reload" so a new deploy is not served from the HTTP cache
  await cache.addAll(PRECACHE.map((url) => new Request(url, { cache: "reload" })));
  await self.skipWaiting();
}

async function deleteOldCaches() {
  const keys = await caches.keys();
  const old = keys.filter((key) => key !== CACHE);
  await Promise.all(old.map((key) => caches.delete(key)));
  await self.clients.claim();
}

// Pages are fetched from the network first, so a new deploy is picked up on the next visit;
// the cache is the fallback when offline.
async function networkFirst(request) {
  try {
    const response = await fetch(request);
    const copy = response.clone();
    const cache = await caches.open(CACHE);
    await cache.put("./index.html", copy);
    return response;
  } catch {
    const cached = await caches.match("./index.html");
    return cached ?? Response.error();
  }
}

// Everything else is served from the cache, and cached the first time it is fetched.
async function cacheFirst(request) {
  const cached = await caches.match(request);
  if (cached) {
    return cached;
  }
  const response = await fetch(request);
  if (response.ok) {
    const copy = response.clone();
    const cache = await caches.open(CACHE);
    await cache.put(request, copy);
  }
  return response;
}

self.addEventListener("install", (event) => {
  event.waitUntil(precache());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(deleteOldCaches());
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) {
    return;
  }
  if (request.mode === "navigate") {
    event.respondWith(networkFirst(request));
    return;
  }
  event.respondWith(cacheFirst(request));
});
