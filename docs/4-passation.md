# Passation

## Fait
La v1 cookies, étape « cookie volé » comprise. Tests, vecteurs, preuves et démo passent.

## Reste
- **Copie du profil.** Pistes : combiner avec DBSC de Chrome (clé dans le TPM, mais ES256 ou RS256, non post-quantiques) ; ou l'extension PRF de WebAuthn, symétrique, qui demande un geste de la personne.
- Mode secret, fuzzing, relecture : `3-plan.md`.
- Pas de dépôt distant pour l'instant.

## Pièges
- Dépend de `../mercure/mercure-rs` par chemin : les deux dossiers restent côte à côte.
- `.cargo/config.toml` ne se transmet pas aux projets qui dépendent d'Obole.
- Un mandataire qui réécrit les URL casse les preuves : la cible signée est celle que voit le navigateur.
- La première page se charge avant le service worker, donc sans preuve : elle doit être publique.
- Un export du trousseau gardé en sauvegarde annule la destruction des clés.
- `client/vol.test.js` a besoin de la démo lancée. `OBOLE_CHROME` choisit le navigateur, Edge sinon.
