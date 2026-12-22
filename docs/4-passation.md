# Passation

## Fait
La v1 cookies, « cookie volé » et « profil copié » compris. Tests, vecteurs, preuves et démo passent.

## Reste
- DBSC de Chrome en complément (clé dans le TPM, mais ES256 ou RS256, non post-quantiques).
- La passkey n'a été essayée qu'avec l'authentificateur virtuel de Chromium, pas avec Windows Hello ni un téléphone.
- Le client n'a tourné que sous Chromium : ni Firefox, ni Safari.
- Mode secret, fuzzing, relecture : `3-plan.md`.
- Dépôts publics : `moideici/obole` et `moideici/mercure`.

## Pièges
- Le service worker refait les requêtes à la place du navigateur : tout ce que le navigateur vérifiait (origine, `SameSite`) doit être revérifié dans `aSigner`.
- Un site en `Referrer-Policy: no-referrer` voit ses propres formulaires partir sans preuve. Utiliser `same-origin`, ou `fetch`.
- Dépend de `../mercure/mercure-rs` par chemin : les deux dossiers restent côte à côte.
- `.cargo/config.toml` ne se transmet pas aux projets qui dépendent d'Obole.
- Un mandataire qui réécrit les URL casse les preuves : la cible signée est celle que voit le navigateur.
- La première page se charge avant le service worker, donc sans preuve : elle doit être publique.
- Un export du trousseau gardé en sauvegarde annule la destruction des clés.
- Chaque page doit appeler `demarrer()` : une page qui ne le fait pas ne garde pas la clé.
- Un onglet que le navigateur décharge pour économiser la mémoire perd sa copie de la clé.
- `scripts/navigateur.sh` lance la démo et les scénarios. `OBOLE_CHROME` choisit le navigateur.
