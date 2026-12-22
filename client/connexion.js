// À charger sur la page de connexion seulement : c'est la seule partie qui a besoin de X-Wing.
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { deriverLien, garderLien } from "./obole.js";

// `envoyer(clePublique)` fait la connexion et rend le chiffré renvoyé par le serveur.
export async function lier(envoyer) {
  const { publicKey, secretKey } = xwing.keygen();
  const chiffre = await envoyer(publicKey);
  const secret = xwing.decapsulate(chiffre, secretKey);
  await garderLien(await deriverLien(secret, publicKey, chiffre));
  secret.fill(0);
  secretKey.fill(0);
}
