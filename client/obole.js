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

// Chaque copie est datée : la plus récente gagne, et une déconnexion compte comme une
// écriture. Une réponse en retard ou un onglet oublié ne ramène donc pas une vieille clé.
let etat = { cle: null, date: 0 };
const adopter = (e) => { if (e && e.date > etat.date) etat = e; };
const ecrire = (cle) => { etat = { cle, date: Math.max(Date.now(), etat.date + 1) }; };

const demander = (cible, message, attente) => new Promise((ok) => {
  const { port1, port2 } = new MessageChannel();
  const fin = (r) => { clearTimeout(minuterie); port1.close(); ok(r ?? null); };
  const minuterie = setTimeout(fin, attente, null);
  port1.onmessage = (e) => fin(e.data);
  cible.postMessage(message, [port2]);
});

// À appeler dans chaque page. Rend vrai si la session est déverrouillée.
export async function demarrer(sw = "/sw.js") {
  const conteneur = navigator.serviceWorker;
  conteneur.addEventListener("message", (e) => {
    if (e.data?.obole === "rendre") e.ports[0].postMessage(etat);
    if (e.data?.obole === "etat") adopter(e.data.etat);
  });
  conteneur.startMessages();
  await conteneur.register(sw, { type: "module" });
  const { active } = await conteneur.ready;
  if (!conteneur.controller) {
    // Première visite, ou rechargement forcé (Maj+F5) : la page demande à être prise en charge.
    const pris = new Promise((ok) => conteneur.addEventListener("controllerchange", ok, { once: true }));
    active.postMessage({ obole: "prendre" });
    await Promise.race([pris, new Promise((ok) => setTimeout(ok, 3000))]);
    if (!conteneur.controller) throw new Error("Service worker indisponible : recharge la page.");
  }
  adopter(await demander(conteneur.controller, { obole: "donner" }, 1000));
  return etat.cle !== null;
}

const publier = async (cle) => {
  ecrire(cle);
  await demander(navigator.serviceWorker.controller, { obole: "etat", etat }, 1000);
};
export const garderLien = (cle) => publier(cle);
export const oublierLien = () => publier(null);

// --- Côté service worker ---

const fenetres = () => self.clients.matchAll({ type: "window", includeUncontrolled: true });

async function retrouver() {
  if (!etat.date) {
    // Le navigateur vient de relancer le service worker : on demande à toutes les pages.
    const reponses = await Promise.all((await fenetres()).map((p) => demander(p, { obole: "rendre" }, 300)));
    reponses.forEach(adopter);
  }
  return etat;
}

export async function recevoir(e) {
  if (e.data?.obole === "prendre") await self.clients.claim();
  if (e.data?.obole === "donner") e.ports[0].postMessage(await retrouver());
  if (e.data?.obole === "etat") {
    adopter(e.data.etat);
    for (const p of await fenetres()) p.postMessage({ obole: "etat", etat });
    e.ports[0].postMessage(true);
  }
}

// Faut-il s'occuper de cette requête ? Sinon, le navigateur l'envoie lui-même, sans preuve.
//
// Un formulaire posté depuis un autre site arrive ici comme une navigation. Le refaire
// lui donnerait les cookies `SameSite` et l'origine du site : une porte ouverte aux
// requêtes forgées (CSRF). On n'accepte donc que celles qui viennent d'une page du site.
export function aSigner(requete) {
  const { origin } = self.location;
  if (new URL(requete.url).origin !== origin || requete.credentials === "omit" || requete.headers.has("obole-sans-preuve")) return false;
  if (requete.mode !== "navigate" || requete.method === "GET") return true;
  return requete.referrer.startsWith(`${origin}/`);
}

export async function signer(requete) {
  const { cle } = await retrouver();
  if (!cle) return fetch(requete);
  const avecCorps = !["GET", "HEAD"].includes(requete.method);
  const corps = avecCorps ? new Uint8Array(await requete.clone().arrayBuffer()) : undefined;
  // Une navigation ne se recopie pas : on refait la requête, redirections laissées au navigateur.
  const envoyer = async (url, methode, corps) => {
    const entetes = new Headers(requete.headers);
    const cible = url.split("#")[0].slice(self.location.origin.length);
    entetes.set("obole-preuve", await prouver(cle, methode, cible, corps));
    return fetch(url, { method: methode, headers: entetes, body: corps, credentials: requete.credentials,
      redirect: requete.redirect, cache: requete.cache, signal: requete.signal });
  };
  const r = await envoyer(requete.url, requete.method, corps);
  // Lecture redirigée par fetch : la preuve était celle de la première adresse, on la refait.
  // Jamais pour une écriture : on ne sait pas si elle a eu lieu, et un GET la ferait croire réussie.
  const suivie = !avecCorps && r.redirected && r.status === 401 && new URL(r.url).origin === self.location.origin;
  return suivie ? envoyer(r.url, requete.method) : r;
}
