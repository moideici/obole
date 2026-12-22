// Le scénario complet dans un vrai Chromium : on vole le cookie, il ne sert à rien.
// Le serveur de démo doit tourner. OBOLE_CHROME : chemin d'un navigateur, sinon Edge ou Chrome installé.
import test from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const SITE = "http://localhost:8787";

test("un cookie volé est refusé", async () => {
  const chemin = process.env.OBOLE_CHROME;
  const nav = await chromium.launch(chemin ? { executablePath: chemin } : { channel: "msedge" });
  try {
    const contexte = await nav.newContext();
    const page = await contexte.newPage();
    let preuve;
    contexte.on("request", (r) => { if (r.url().endsWith("/moi")) preuve = r.headers()["obole-preuve"] ?? preuve; });
    const etat = async (bouton, attendu) => {
      await page.click(bouton);
      await page.waitForFunction((t) => document.getElementById("etat").textContent === t, attendu, { timeout: 5000 });
      await page.evaluate(() => { document.getElementById("etat").textContent = ""; });
    };
    await page.goto(SITE);
    await page.waitForSelector("body[data-pret]");
    await etat("#moi", "Refusé");
    await etat("#entrer", "Bonjour Camille");
    await etat("#moi", "Bonjour Camille");
    await etat("#vol", "Refusé");

    // La navigation elle-même est signée par le service worker.
    assert.equal(await (await page.goto(`${SITE}/moi`)).text(), "Bonjour Camille");
    await page.goto(SITE);
    await page.waitForSelector("body[data-pret]");

    // Le voleur a le cookie, depuis une autre machine, et même une vraie preuve interceptée.
    const [cookie] = await contexte.cookies(SITE);
    assert.ok(cookie.httpOnly && cookie.secure);
    const voleur = (h) => fetch(`${SITE}/moi`, { headers: { cookie: `${cookie.name}=${cookie.value}`, ...h } }).then((r) => r.status);
    assert.equal(await voleur({}), 401);
    assert.ok(preuve, "une preuve a été interceptée");
    assert.equal(await voleur({ "obole-preuve": preuve }), 401, "rejeu");

    // La page ne peut pas sortir la clé.
    const sortie = await page.evaluate(() => new Promise((ok) => {
      indexedDB.open("obole", 1).onsuccess = (e) => {
        e.target.result.transaction("cles").objectStore("cles").get("lien").onsuccess = (r) =>
          crypto.subtle.exportKey("raw", r.target.result).then(() => ok("exportée"), () => ok("refusé"));
      };
    }));
    assert.equal(sortie, "refusé");

    await etat("#sortir", "À bientôt");
    await etat("#moi", "Refusé");
  } finally {
    await nav.close();
  }
});
