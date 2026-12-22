# Sécurité

## Menaces

| Menace | Réponse |
|---|---|
| Lire ou modifier un cookie, même avec un ordinateur quantique | AEGIS-256, clé de 256 bits, étiquette de 32 octets |
| Déplacer un cookie vers un autre site, nom ou usage | Contexte authentifié |
| Garder un vieux cookie, puis pirater le serveur | Clé détruite après la fenêtre |
| Voler le cookie seul (journaux, mandataire, extension) | Preuve par requête |
| Copier tout le profil du navigateur | Clé en mémoire seulement ; avec passkey, le disque n'a que la clé emballée |
| Intercepter une preuve | Liée à la méthode, à la cible et au corps, valable 30 s, une seule fois |
| Enregistrer la connexion pour la casser plus tard | X-Wing, clé éphémère du navigateur |
| Formulaire posté depuis un autre site (CSRF) | Le service worker ne signe que ce qui vient d'une page du site |
| Trousseau fabriqué, ou ancien trousseau remis en place | Empreinte de l'export, transmise à part |

## Non couvert
- Une **navigation GET** venue d'un autre site est signée et reçoit même les cookies `SameSite=Strict` : une requête GET ne doit rien modifier.
- Un serveur redémarré oublie les preuves déjà vues : elles repassent pendant 30 s au plus.
- L'identité Mercure d'un serveur volée ouvre aussi les exports suivants : `renouveler` ne suffit pas, il faut changer l'identité.
- Une redirection vers un autre site emporte l'en-tête de preuve (déjà utilisée) et déclenche un contrôle CORS.
- Lecture de la mémoire du navigateur, script malveillant dans la page, logiciel malveillant actif : la clé se vole ou s'utilise en direct. Le système peut aussi écrire la mémoire dans le fichier d'échange.
- Clé emballée volée **et** passkey compromise.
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

**Ce que les modèles ne couvrent pas :** la chaîne est modélisée sur trois maillons (la suite est la même étape répétée), le rejeu, les dates et la passkey n'y sont pas, et le code Rust n'est pas lié aux modèles. Personne d'autre ne les a relus.

## Relecture
Le 22/12/2026, un autre modèle a relu la branche. Il a trouvé une faille CSRF bloquante, une clé qui revenait après déconnexion, des maillons mal effacés et un import non authentifié. Une seconde passe a trouvé une régression dans ces corrections (écriture redirigée qui paraissait réussie). Tout est corrigé. Ce n'est pas un audit.

## Vérifications
- Mémoire rendue au système fouillée : aucun maillon de la chaîne n'y reste, avec un témoin.
- Chaque caractère d'un jeton remplacé par 69 autres, toutes les troncatures, 200 000 entrées quelconques : aucune acceptée, aucune panique.
- Vecteur 1 de la RFC 10032. Vecteurs d'Obole reproduits par `preuves/verifier.py`, sans aucun code commun, et par le client JavaScript avec une autre bibliothèque X-Wing.
- Aucune allocation sur le chemin rapide (compteur).
- Temps constant (dudect, 300 000 lots par test) : |t| ≤ 2,4 pour le jeton et la preuve, seuil 4,5 ; les témoins positif et négatif répondent bien. Ce n'est pas une preuve d'absence.
- Dans un vrai Chromium (`scripts/navigateur.sh`) : cookie seul refusé, preuve rejouée refusée, session conservée quand le service worker s'arrête, déconnexion dans tous les onglets, passkey virtuelle qui rouvre la session.
- Profil entier copié et relancé, avec et sans passkey : le cookie est là, la session est refusée, et les 32 octets de la clé n'apparaissent dans aucun fichier. **Témoin :** le même voleur ouvre la session si la clé est dans IndexedDB, comme dans la première version.
