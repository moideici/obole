// Les vols, dans un vrai Chromium. Le serveur de démo doit tourner.
// OBOLE_CHROME : chemin d'un navigateur, sinon Edge installé.
import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright-core";

const SITE = "http://localhost:8787";
const options = process.env.OBOLE_CHROME ? { executablePath: process.env.OBOLE_CHROME } : { channel: "msedge" };

const ouvrir = async (page, adresse = SITE) => { await page.goto(adresse); await page.waitForSelector("body[data-pret]"); };
const clic = async (page, bouton, attendu) => {
  await page.evaluate(() => { document.getElementById("etat").textContent = ""; });
  await page.click(bouton);
  await page.waitForFunction(() => document.getElementById("etat").textContent !== "", null, { timeout: 8000 });
  assert.equal(await page.textContent("#etat"), attendu, bouton);
};
async function avec(action, dossier) {
  const nav = dossier ? null : await chromium.launch(options);
  const contexte = dossier ? await chromium.launchPersistentContext(dossier, options) : await nav.newContext();
  try { await action(contexte, contexte.pages()[0] ?? (await contexte.newPage())); } finally { await contexte.close(); await nav?.close(); }
}

test("le cookie seul, ou une preuve rejouée, est refusé", () => avec(async (contexte, page) => {
  let preuve;
  contexte.on("request", (r) => { if (r.url().endsWith("/moi")) preuve = r.headers()["obole-preuve"] ?? preuve; });
  await ouvrir(page);
  await clic(page, "#moi", "Refusé");
  await clic(page, "#entrer", "Bonjour Camille");
  await clic(page, "#moi", "Bonjour Camille");
  await clic(page, "#vol", "Refusé");

  const [cookie] = await contexte.cookies(SITE);
  assert.ok(cookie.httpOnly && cookie.secure);
  const voleur = (h) => fetch(`${SITE}/moi`, { headers: { cookie: `${cookie.name}=${cookie.value}`, ...h } }).then((r) => r.status);
  assert.equal(await voleur({}), 401);
  assert.ok(preuve, "une preuve a été interceptée");
  assert.equal(await voleur({ "obole-preuve": preuve }), 401);
}));

test("un autre site ne peut pas faire agir la session", () => avec(async (contexte, page) => {
  // 127.0.0.1 et localhost sont deux sites différents pour le navigateur.
  const pirate = createServer((q, r) => {
    r.setHeader("content-type", "text/html");
    if (q.url.includes("discret")) r.setHeader("referrer-policy", "no-referrer");
    r.end(`<form method="post" action="${SITE}/sortie"><button id="go">Jouer</button></form>`);
  }).listen(8798, "127.0.0.1");
  try {
    await ouvrir(page);
    await clic(page, "#entrer", "Bonjour Camille");
    const piege = await contexte.newPage();
    for (const chemin of ["/", "/discret"]) {
      await piege.goto(`http://127.0.0.1:8798${chemin}`);
      await Promise.all([piege.waitForURL(`${SITE}/sortie`), piege.click("#go")]);
      assert.equal(await piege.textContent("body"), "Refusé", chemin);
    }
    await clic(page, "#moi", "Bonjour Camille");
    // Témoin : le même formulaire, posté par le site lui-même, passe.
    await page.evaluate(() => { document.body.insertAdjacentHTML("beforeend", '<form method="post" action="/sortie"><button id="go">x</button></form>'); });
    await Promise.all([page.waitForURL(`${SITE}/sortie`), page.click("#go")]);
    assert.equal(await page.textContent("body"), "À bientôt");
  } finally { pirate.close(); }
}));

test("redirections, adresses et rechargement forcé", () => avec(async (contexte, page) => {
  await ouvrir(page);
  await clic(page, "#entrer", "Bonjour Camille");
  const lire = (u, o) => page.evaluate(async ([u, o]) => (await fetch(u, o)).text(), [u, o]);
  assert.equal(await lire("/ancien"), "Bonjour Camille");
  assert.equal(await lire("/moi", { method: "POST", body: "x" }), "Bonjour Camille");
  assert.equal(await lire("/ancien", { method: "POST", body: "x" }), "Refusé", "une écriture redirigée ne paraît pas réussie");
  assert.equal(await (await page.goto(`${SITE}/ancien`)).text(), "Bonjour Camille", "navigation redirigée");
  await ouvrir(page);
  assert.equal(await lire("/moi?"), "Bonjour Camille");
  assert.equal(await lire("/moi#ancre"), "Bonjour Camille");
  assert.equal(await lire("/moi", { credentials: "omit" }), "Refusé");
  const second = await contexte.newPage();
  await ouvrir(second);
  const cdp = await contexte.newCDPSession(page);
  await cdp.send("Page.reload", { ignoreCache: true }); // Maj+F5
  await page.waitForSelector("body[data-pret]");
  await clic(page, "#moi", "Bonjour Camille");
}));

test("se reconnecter dans un onglet met les autres à jour", () => avec(async (contexte, page) => {
  await ouvrir(page);
  await clic(page, "#entrer", "Bonjour Camille");
  const second = await contexte.newPage();
  await ouvrir(second);
  await clic(page, "#entrer", "Bonjour Camille");
  const cdp = await contexte.newCDPSession(page);
  await cdp.send("ServiceWorker.enable");
  for (const devant of [page, second, page, second]) {
    await devant.bringToFront();
    await cdp.send("ServiceWorker.stopAllWorkers");
    await new Promise((r) => setTimeout(r, 300));
    await clic(page, "#moi", "Bonjour Camille");
  }
}));

test("la session survit aux onglets, aux navigations et à l'arrêt du service worker", () => avec(async (contexte, page) => {
  await ouvrir(page);
  await clic(page, "#entrer", "Bonjour Camille");
  const cdp = await contexte.newCDPSession(page);
  await cdp.send("ServiceWorker.enable");
  const arreter = async () => { await cdp.send("ServiceWorker.stopAllWorkers"); await new Promise((r) => setTimeout(r, 300)); };

  await arreter();
  await clic(page, "#moi", "Bonjour Camille");
  await arreter();
  const onglet = await contexte.newPage();
  await ouvrir(onglet);
  await clic(onglet, "#moi", "Bonjour Camille");
  await arreter();
  await ouvrir(page); // rechargement : l'autre onglet rend la clé
  await clic(page, "#moi", "Bonjour Camille");
  await page.close();
  assert.equal(await (await onglet.goto(`${SITE}/moi`)).text(), "Bonjour Camille", "navigation signée");
  await ouvrir(onglet);
  const second = await contexte.newPage();
  await ouvrir(second);
  await clic(onglet, "#sortir", "À bientôt");
  await clic(second, "#moi", "Refusé");
}));

// Rejoue ce que fait un logiciel voleur : tout le profil est copié et relancé ailleurs.
async function profilVole(avant, apres, connecter = (page) => clic(page, "#entrer", "Bonjour Camille")) {
  const base = mkdtempSync(join(tmpdir(), "obole-"));
  const [victime, copie] = [join(base, "victime"), join(base, "copie")];
  try {
    let cle;
    await avec(async (contexte, page) => {
      // Le test, lui, note la clé pour la chercher ensuite sur le disque.
      await page.addInitScript(() => {
        const d = crypto.subtle.deriveKey.bind(crypto.subtle);
        crypto.subtle.deriveKey = async (a, b, c, e, u) => {
          if (c.name === "HMAC") globalThis.octets = [...new Uint8Array(await crypto.subtle.exportKey("raw", await d(a, b, c, true, u)))];
          return d(a, b, c, e, u);
        };
      });
      await ouvrir(page);
      await avant?.(contexte, page);
      await connecter(page);
      cle = Buffer.from(await page.evaluate(() => globalThis.octets));
      assert.equal(cle.length, 32);
      await apres?.(page);
    }, victime);
    cpSync(victime, copie, { recursive: true });
    const sur = readdirSync(copie, { recursive: true, withFileTypes: true }).filter((f) => f.isFile())
      .some((f) => readFileSync(join(f.parentPath, f.name)).includes(cle));
    let vu;
    await avec(async (contexte, page) => {
      assert.equal((await contexte.cookies(SITE)).length, 1, "le voleur a bien le cookie");
      await ouvrir(page);
      vu = await page.evaluate(voler);
    }, copie);
    return { sur, page: vu };
  } finally { rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
}
// Le voleur essaie la clé rangée comme le faisait la première version, sinon le site tel quel.
async function voler() {
  const cle = await new Promise((ok) => {
    const o = indexedDB.open("ancien", 1);
    o.onupgradeneeded = () => o.result.createObjectStore("cles");
    o.onsuccess = () => { o.result.transaction("cles").objectStore("cles").get("lien").onsuccess = (e) => ok(e.target.result); };
  });
  if (!cle) return (await fetch("/moi")).text();
  const t = new TextEncoder(), be = (n, k) => Uint8Array.from({ length: k }, (_, i) => Math.floor(n / 256 ** (k - 1 - i)) % 256);
  const tete = [...be(Math.floor(Date.now() / 1000), 5), ...crypto.getRandomValues(new Uint8Array(16))];
  const vide = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array()));
  const m = Uint8Array.from([...t.encode("obole/v1/preuve"), ...tete, ...be(3, 4), ...t.encode("GET"), ...be(4, 4), ...t.encode("/moi"), ...vide]);
  const p = [...tete, ...new Uint8Array(await crypto.subtle.sign("HMAC", cle, m))];
  const preuve = btoa(String.fromCharCode(...p)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return (await fetch("/moi", { headers: { "obole-preuve": preuve, "obole-sans-preuve": "1" } })).text();
}

test("témoin : clé dans IndexedDB, le profil copié ouvre la session", async () => {
  const r = await profilVole(null, (page) => page.evaluate(async () => {
    const cle = await crypto.subtle.importKey("raw", Uint8Array.from(globalThis.octets), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    await new Promise((ok) => {
      const o = indexedDB.open("ancien", 1);
      o.onupgradeneeded = () => o.result.createObjectStore("cles");
      o.onsuccess = () => { const t = o.result.transaction("cles", "readwrite", { durability: "strict" }); t.objectStore("cles").put(cle, "lien"); t.oncomplete = ok; };
    });
  }));
  assert.deepEqual(r, { sur: true, page: "Bonjour Camille" });
});

test("profil copié : refusé, et la clé n'est nulle part sur le disque", async () => {
  assert.deepEqual(await profilVole(), { sur: false, page: "Refusé" });
});

const passkey = async (contexte, page) => {
  const cdp = await contexte.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal",
    hasResidentKey: true, hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true } });
  return cdp;
};

test("profil copié avec passkey : refusé aussi", async () => {
  assert.deepEqual(await profilVole(passkey, null, async (page) => { await page.check("#passkey"); await clic(page, "#entrer", "Bonjour Camille"); }),
    { sur: false, page: "Refusé" });
});

test("la passkey rouvre la session une fois la mémoire perdue", () => avec(async (contexte, page) => {
  const cdp = await passkey(contexte, page);
  await cdp.send("ServiceWorker.enable");
  const redemarrer = async () => {
    await page.goto("about:blank");
    await cdp.send("ServiceWorker.stopAllWorkers");
    await new Promise((r) => setTimeout(r, 300));
    await ouvrir(page);
  };
  await ouvrir(page);
  await clic(page, "#entrer", "Bonjour Camille");
  await redemarrer();
  await clic(page, "#moi", "Refusé");
  await clic(page, "#rouvrir", "Pas de passkey");
  await page.check("#passkey");
  await clic(page, "#entrer", "Bonjour Camille");
  await redemarrer();
  await clic(page, "#moi", "Refusé");
  // Un geste refusé ne détruit pas le coffre.
  await page.evaluate(() => { const g = navigator.credentials.get.bind(navigator.credentials); let n = 0;
    navigator.credentials.get = (o) => (n++ ? g(o) : Promise.reject(new DOMException("annulé", "NotAllowedError"))); });
  await page.check("#passkey");
  await clic(page, "#entrer", "annulé");
  await clic(page, "#rouvrir", "Bonjour Camille");
  await clic(page, "#moi", "Bonjour Camille");
}));
