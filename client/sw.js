// Service worker : ajoute la preuve à chaque requête vers le site, pages comprises.
import { aSigner, recevoir, signer } from "./obole.js";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => e.waitUntil(recevoir(e)));
self.addEventListener("fetch", (e) => { if (aSigner(e.request)) e.respondWith(signer(e.request)); });
