// À charger sur la page de connexion seulement : c'est la seule partie qui a besoin de X-Wing.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { deriverLien, garderLien } from "./obole.js";

// `envoyer(clePublique)` fait la connexion et rend le chiffré renvoyé par le serveur.
// Avec `passkey: true`, la session se rouvre après un redémarrage par un geste (`deverrouiller`).
// `passkey: "nouvelle"` en crée une autre, à proposer si l'ancienne a été supprimée.
export async function lier(envoyer, { passkey = false } = {}) {
  // D'abord la passkey, tant que le clic compte encore. Un échec ne touche pas au coffre :
  // WebAuthn ne dit pas si la personne a annulé ou si la passkey a été supprimée.
  const coffre = passkey ? await ouvrirCoffre(passkey === "nouvelle" ? undefined : (await lire("coffre"))?.id) : null;
  const { publicKey, secretKey } = xwing.keygen();
  const chiffre = await envoyer(publicKey);
  const secret = xwing.decapsulate(chiffre, secretKey);
  await garderLien(await deriverLien(secret, publicKey, chiffre));
  if (coffre) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const emballee = await crypto.subtle.wrapKey("raw", await deriverLien(secret, publicKey, chiffre, true), coffre.cle, { name: "AES-GCM", iv });
    await ecrire("coffre", { id: coffre.id, sel: coffre.sel, iv, emballee });
  } else await effacerCoffre();
  secret.fill(0);
  secretKey.fill(0);
}

// Après un redémarrage : rend faux s'il n'y a rien à déverrouiller.
export async function deverrouiller() {
  const c = await lire("coffre");
  if (!c) return false;
  const { cle } = await ouvrirCoffre(c.id, c.sel);
  await garderLien(await crypto.subtle.unwrapKey("raw", c.emballee, cle, { name: "AES-GCM", iv: c.iv },
    { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]));
  return true;
}

export const effacerCoffre = () => magasin("readwrite", (s) => s.delete("coffre"));

// La passkey sert de fonction secrète (extension PRF) : symétrique, donc post-quantique.
// Sa signature classique n'est pas utilisée.
async function ouvrirCoffre(id, sel = crypto.getRandomValues(new Uint8Array(32))) {
  const alea = () => crypto.getRandomValues(new Uint8Array(32));
  if (!id) {
    const neuve = await navigator.credentials.create({ publicKey: {
      challenge: alea(), rp: { name: location.hostname }, user: { id: alea(), name: "Session", displayName: "Session" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { userVerification: "required" }, extensions: { prf: {} } } });
    if (!neuve.getClientExtensionResults().prf?.enabled) throw new Error("Cette passkey ne sait pas garder la session.");
    id = neuve.rawId;
  }
  const r = await navigator.credentials.get({ publicKey: {
    challenge: alea(), allowCredentials: [{ type: "public-key", id }], userVerification: "required", extensions: { prf: { eval: { first: sel } } } } });
  const sortie = r.getClientExtensionResults().prf?.results?.first;
  if (!sortie) throw new Error("Cette passkey ne sait pas garder la session.");
  const base = await crypto.subtle.importKey("raw", sortie, "HKDF", false, ["deriveKey"]);
  const cle = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("obole/v1/coffre") },
    base, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  return { id, sel, cle };
}

// Le disque ne reçoit que la clé emballée. La version 2 efface les clés en clair de la première.
const magasin = (mode, action) => new Promise((ok, ko) => {
  const o = indexedDB.open("obole", 2);
  o.onupgradeneeded = () => {
    if (o.result.objectStoreNames.contains("cles")) o.result.deleteObjectStore("cles");
    o.result.createObjectStore("coffres");
  };
  o.onerror = () => ko(o.error);
  o.onsuccess = () => {
    const t = o.result.transaction("coffres", mode);
    const r = action(t.objectStore("coffres"));
    t.oncomplete = () => { o.result.close(); ok(r.result); };
    t.onabort = () => { o.result.close(); ko(t.error); };
  };
});
const lire = (nom) => magasin("readonly", (s) => s.get(nom));
const ecrire = (nom, v) => magasin("readwrite", (s) => s.put(v, nom));
