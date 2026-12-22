import { lier } from "./connexion.js";
import { depuisTexte, oublierLien, versTexte } from "./obole.js";

const $ = (id) => document.getElementById(id);
const dire = async (r) => { $("etat").textContent = await r.text(); $("etat").dataset.ok = r.ok; };

await navigator.serviceWorker.register("/sw.js", { type: "module" });
await navigator.serviceWorker.ready;
if (!navigator.serviceWorker.controller) await new Promise((ok) => navigator.serviceWorker.addEventListener("controllerchange", ok, { once: true }));

$("entrer").onclick = async () => {
  await oublierLien();
  await lier(async (cle) => {
    const r = await fetch("/connexion", { method: "POST", body: versTexte(cle) });
    return depuisTexte(await r.text());
  });
  await dire(await fetch("/moi"));
};
$("moi").onclick = async () => dire(await fetch("/moi"));
$("vol").onclick = async () => dire(await fetch("/moi", { headers: { "obole-sans-preuve": "1" } }));
$("sortir").onclick = async () => { await dire(await fetch("/sortie", { method: "POST" })); await oublierLien(); };
document.body.dataset.pret = "1";
