// Client d'Obole pour le navigateur. Prototype de recherche, non audité.
// Spécification : spec/obole-v1.md, § 5 et 6.

const utf8 = new TextEncoder();
const joindre = (...morceaux) => {
  const o = new Uint8Array(morceaux.reduce((n, m) => n + m.length, 0));
  let i = 0;
  for (const m of morceaux) { o.set(m, i); i += m.length; }
  return o;
};
const be = (n, octets) => Uint8Array.from({ length: octets }, (_, i) => Math.floor(n / 256 ** (octets - 1 - i)) % 256);
const sha256 = async (o) => new Uint8Array(await crypto.subtle.digest("SHA-256", o));

export const versTexte = (o) => btoa(String.fromCharCode(...o)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
export const depuisTexte = (t) => Uint8Array.from(atob(t.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

const HMAC = { name: "HMAC", hash: "SHA-256", length: 256 };

// Dérive la clé de lien, non exportable : le JavaScript ne voit jamais ses octets.
// `exportable` ne sert qu'à l'emballer pour la passkey (connexion.js).
export async function deriverLien(secret, clePublique, chiffre, exportable = false) {
  const info = joindre(utf8.encode("obole/v1/lien"), await sha256(joindre(clePublique, chiffre)));
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    base, HMAC, exportable, ["sign"]);
}

// Preuve d'une requête. `date` et `alea` ne servent qu'aux tests.
export async function prouver(cle, methode, cible, corps = new Uint8Array(), date = Math.floor(Date.now() / 1000),
  alea = crypto.getRandomValues(new Uint8Array(16))) {
  const [m, c] = [utf8.encode(methode), utf8.encode(cible)];
  const tete = joindre(be(date, 5), alea);
  const mac = await crypto.subtle.sign("HMAC", cle, joindre(
    utf8.encode("obole/v1/preuve"), tete, be(m.length, 4), m, be(c.length, 4), c, await sha256(corps)));
  return versTexte(joindre(tete, new Uint8Array(mac)));
}

// --- Garde de la clé, en mémoire seulement ---
//
// Chromium écrit en clair sur le disque les clés rangées dans IndexedDB, même non
// exportables. La clé reste donc en mémoire : chaque page en garde une copie et la rend
// au service worker, que le navigateur arrête et relance sans prévenir.
// Quand le dernier onglet du site se ferme, la clé disparaît.

let cle = null;

const demander = (cible, message, attente) => new Promise((ok) => {
  const { port1, port2 } = new MessageChannel();
  const fin = (c) => { clearTimeout(minuterie); port1.close(); ok(c ?? null); };
  const minuterie = setTimeout(fin, attente, null);
  port1.onmessage = (e) => fin(e.data);
  cible.postMessage(message, [port2]);
});

// À appeler dans chaque page. Rend vrai si la session est déverrouillée.
export async function demarrer(sw = "/sw.js") {
  navigator.serviceWorker.addEventListener("message", (e) => {
    if (e.data?.obole === "rendre") e.ports[0].postMessage(cle);
    if (e.data?.obole === "oublier") cle = null;
  });
  navigator.serviceWorker.startMessages();
  await navigator.serviceWorker.register(sw, { type: "module" });
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller)
    await new Promise((ok) => navigator.serviceWorker.addEventListener("controllerchange", ok, { once: true }));
  cle ??= await demander(navigator.serviceWorker.controller, { obole: "donner" }, 1000);
  return cle !== null;
}

export async function garderLien(nouvelle) {
  cle = nouvelle;
  await demander(navigator.serviceWorker.controller, { obole: "garder", cle }, 1000);
}

export async function oublierLien() {
  cle = null;
  await demander(navigator.serviceWorker.controller, { obole: "oublier" }, 1000);
}

// Côté service worker.
async function retrouver(sauf) {
  if (cle) return cle;
  const pages = (await self.clients.matchAll({ type: "window", includeUncontrolled: true })).filter((p) => p.id !== sauf);
  if (!pages.length) return null;
  // La première page qui a la clé répond ; une page figée ne bloque pas les autres.
  const trouvee = await Promise.any(pages.map(async (p) => (await demander(p, { obole: "rendre" }, 300)) ?? Promise.reject())).catch(() => null);
  return (cle ??= trouvee);
}

export async function recevoir(e) {
  const repondre = (v) => e.ports[0].postMessage(v);
  if (e.data?.obole === "donner") repondre(await retrouver(e.source.id));
  if (e.data?.obole === "garder") { cle = e.data.cle; repondre(true); }
  if (e.data?.obole === "oublier") {
    cle = null;
    for (const p of await self.clients.matchAll({ includeUncontrolled: true })) p.postMessage({ obole: "oublier" });
    repondre(true);
  }
}

export async function signer(requete, url) {
  const lien = await retrouver();
  if (!lien) return fetch(requete);
  const avecCorps = !["GET", "HEAD"].includes(requete.method);
  const corps = avecCorps ? new Uint8Array(await requete.clone().arrayBuffer()) : undefined;
  const entetes = new Headers(requete.headers);
  entetes.set("obole-preuve", await prouver(lien, requete.method, url.pathname + url.search, corps));
  // Une navigation ne se recopie pas : on refait la requête, redirections laissées au navigateur.
  return fetch(url, { method: requete.method, headers: entetes, body: corps, credentials: "same-origin",
    redirect: requete.redirect, cache: requete.cache, signal: requete.signal });
}
