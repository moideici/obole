import { deverrouiller, effacerCoffre, lier } from "./connexion.js";
import { demarrer, depuisTexte, oublierLien, versTexte } from "./obole.js";

const $ = (id) => document.getElementById(id);
const dire = (texte, ok) => { $("etat").textContent = texte; $("etat").dataset.ok = ok; };
const montrer = async (r) => dire(await r.text(), r.ok);
const bouton = (id, action) => { $(id).onclick = () => action().catch((e) => dire(e.message, false)); };

await demarrer();

bouton("entrer", async () => {
  await lier(async (cle) => {
    const r = await fetch("/connexion", { method: "POST", body: versTexte(cle) });
    return depuisTexte(await r.text());
  }, { passkey: $("passkey").checked });
  await montrer(await fetch("/moi"));
});
bouton("moi", async () => montrer(await fetch("/moi")));
bouton("rouvrir", async () => ((await deverrouiller()) ? montrer(await fetch("/moi")) : dire("Pas de passkey", false)));
bouton("vol", async () => montrer(await fetch("/moi", { headers: { "obole-sans-preuve": "1" } })));
bouton("sortir", async () => { await montrer(await fetch("/sortie", { method: "POST" })); await oublierLien(); await effacerCoffre(); });
document.body.dataset.pret = "1";
