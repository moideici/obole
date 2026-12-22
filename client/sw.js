// Service worker : ajoute la preuve à chaque requête vers le site, pages comprises.
import { lireLien, prouver } from "./obole.js";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin === self.location.origin && !e.request.headers.has("obole-sans-preuve")) e.respondWith(signer(e.request, url));
});

async function signer(requete, url) {
  const cle = await lireLien();
  if (!cle) return fetch(requete);
  const avecCorps = !["GET", "HEAD"].includes(requete.method);
  const corps = avecCorps ? new Uint8Array(await requete.clone().arrayBuffer()) : undefined;
  const entetes = new Headers(requete.headers);
  entetes.set("obole-preuve", await prouver(cle, requete.method, url.pathname + url.search, corps));
  // Une navigation ne se recopie pas : on refait la requête, redirections laissées au navigateur.
  return fetch(url, { method: requete.method, headers: entetes, body: corps, credentials: "same-origin",
    redirect: requete.redirect, cache: requete.cache, signal: requete.signal });
}
