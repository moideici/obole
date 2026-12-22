// Service worker : ajoute la preuve à chaque requête vers le site, pages comprises.
import { recevoir, signer } from "./obole.js";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => e.waitUntil(recevoir(e)));
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin === self.location.origin && !e.request.headers.has("obole-sans-preuve")) e.respondWith(signer(e.request, url));
});
