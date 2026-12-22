# Sécurité

## Menaces

| Menace | Réponse |
|---|---|
| Lire ou modifier un cookie, même avec un ordinateur quantique | AEGIS-256, clé de 256 bits, étiquette de 32 octets |
| Déplacer un cookie vers un autre site, nom ou usage | Contexte authentifié |
| Garder un vieux cookie, puis pirater le serveur | Clé détruite après la fenêtre |
| Voler le cookie seul (journaux, mandataire, extension) | Preuve par requête |
| Intercepter une preuve | Liée à la méthode, à la cible et au corps, valable 30 s, une fois avec `AntiRejeu` |
| Enregistrer la connexion pour la casser plus tard | X-Wing, clé éphémère du navigateur |

## Non couvert
- **Copie du profil du navigateur.** Vérifié le 22/12/2026 avec une clé factice : Chromium écrit les 32 octets d'une clé HMAC non exportable en clair dans `IndexedDB`.
- Script malveillant dans la page, ou logiciel malveillant actif : il signe en direct.
- Quelqu'un qui **modifie** la connexion : il peut remplacer la clé du navigateur. C'est TLS qui l'empêche.
- Serveur piraté : les cookies de la fenêtre en cours et les époques suivantes s'ouvrent, jusqu'au prochain `renouveler`.
- `AntiRejeu` est propre à un serveur. Avec plusieurs, une preuve peut servir une fois sur chacun pendant 30 s.
- La taille du cookie révèle celle des données.
- Pages mémoire : les clés sont effacées de la mémoire du programme, mais le système a pu les écrire dans le fichier d'échange.

## Preuves (CryptoVerif, modèle standard)

| Modèle | Ce qui est prouvé | Hypothèses |
|---|---|---|
| `expiration.ocv` | Un jeton d'une époque détruite reste secret et infalsifiable, même si l'adversaire reçoit le maillon suivant | HKDF pseudo-aléatoire, AEGIS-256 AEAD |
| `vol.ocv` | Avec le cookie, l'échange de connexion et les preuves passées, aucune requête nouvelle n'est acceptée pour la session de la victime | X-Wing IND-CCA2, HKDF et HMAC pseudo-aléatoires, AEGIS-256 AEAD |

`preuves/cryptoverif/temoins.sh` lance aussi trois versions cassées exprès (serveur piraté trop tôt, clé du navigateur volée, preuve non vérifiée) : elles échouent, comme attendu.

**Ce que les modèles ne couvrent pas :** la chaîne est modélisée sur trois maillons (la suite est la même étape répétée), le rejeu et les dates n'y sont pas, et le code Rust n'est pas lié aux modèles. Personne d'autre ne les a relus.

## Vérifications
- Chaque caractère d'un jeton remplacé par 69 autres, toutes les troncatures, 200 000 entrées quelconques : aucune acceptée, aucune panique.
- Vecteur 1 de la RFC 10032. Vecteurs d'Obole reproduits par `preuves/verifier.py`, sans aucun code commun, et par le client JavaScript avec une autre bibliothèque X-Wing.
- Aucune allocation sur le chemin rapide (compteur).
- Temps constant (dudect, 300 000 lots par test) : |t| ≤ 2,4 pour le jeton et la preuve, seuil 4,5 ; les témoins positif et négatif répondent bien. Ce n'est pas une preuve d'absence.
- Vol de cookie dans un vrai Chromium : cookie seul refusé, preuve rejouée refusée, export de la clé refusé.
