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

// Dérive la clé de lien. Elle naît non exportable : le JavaScript ne voit jamais ses octets.
export async function deriverLien(secret, clePublique, chiffre) {
  const info = joindre(utf8.encode("obole/v1/lien"), await sha256(joindre(clePublique, chiffre)));
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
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

// La clé vit dans IndexedDB, partagée entre la page et le service worker.
const magasin = (mode, action) => new Promise((ok, ko) => {
  const o = indexedDB.open("obole", 1);
  o.onupgradeneeded = () => o.result.createObjectStore("cles");
  o.onerror = () => ko(o.error);
  o.onsuccess = () => {
    const t = o.result.transaction("cles", mode);
    const r = action(t.objectStore("cles"));
    t.oncomplete = () => { o.result.close(); ok(r.result); };
    t.onerror = () => { o.result.close(); ko(t.error); };
  };
});
export const lireLien = () => magasin("readonly", (s) => s.get("lien"));
export const garderLien = (cle) => magasin("readwrite", (s) => s.put(cle, "lien"));
export const oublierLien = () => magasin("readwrite", (s) => s.delete("lien"));
