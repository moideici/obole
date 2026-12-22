# Décisions

## 2026-12-22 — Pas de KEM ni de signature par requête
Pourquoi : le serveur scelle et rouvre ses propres cookies. Une clé symétrique de 256 bits résiste au quantique.
Écarté : ML-DSA dans le jeton (environ 3,3 Ko), Mercure (1,7 Ko et une décapsulation).

## 2026-12-22 — AEGIS-256, étiquette de 32 octets
Pourquoi : mesuré à 65 ns pour 256 o, contre 289 ns pour AES-256-GCM (821 ns avec une clé dérivée par jeton). La RFC 10032 autorise les nonces aléatoires sans limite pratique. L'étiquette longue donne environ 2^128 essais contre l'engagement de clé.
Écarté : AES-256-GCM (nonce de 96 bits trop court au hasard), XChaCha20-Poly1305 (1 841 ns).

## 2026-12-22 — Le contexte passe par SHA-256
Pourquoi : la RFC (§ 9.1.2) signale des attaques d'engagement quand l'adversaire choisit les données associées. Le condensat les ferme, et se calcule une seule fois.

## 2026-12-22 — Refuser de compiler sans AES matériel
Pourquoi : la bibliothèque choisit à la compilation. Sans l'option, 256 o passent de 65 à 5 237 ns, sans aucun signe.
Écarté : le repli silencieux. La feature `aes-logiciel` l'accepte explicitement.

## 2026-12-22 — L'époque est visible, sur un octet
Pourquoi : elle évite d'essayer toutes les clés. Elle ne dit que l'heure approximative d'émission.
Écarté : cacher l'époque. Le nom du cookie trahit déjà l'outil, l'indistinguabilité de Janus ne sert pas ici.

## 2026-12-22 — Un saut d'horloge est refusé
Pourquoi : la destruction est irréversible. Une horloge fausse en avance fermerait toutes les sessions.

## 2026-12-22 — La clé de lien est dans le cookie
Pourquoi : le serveur reste sans mémoire, et tous les serveurs qui ont le trousseau peuvent vérifier.
Écarté : une table de clés côté serveur, une signature post-quantique par requête.

## 2026-12-22 — Le mode « secret » passe après
Pourquoi : priorité aux cookies, décidée par la personne.

## 2026-12-22 — La clé du navigateur reste en mémoire
Pourquoi : Chromium écrit en clair les clés d'IndexedDB, même non exportables ; un profil copié ouvrait la session. Les pages gardent la clé et la rendent au service worker quand il redémarre.
Contrepartie : dernier onglet fermé, session verrouillée.
Écarté : IndexedDB (première version), sessionStorage (écrit sur le disque aussi, et en octets lisibles).

## 2026-12-22 — Passkey en option, par son extension PRF
Pourquoi : elle donne un secret symétrique, donc post-quantique, qui emballe la clé en AES-256-GCM. Sa signature classique n'est pas utilisée.
Écarté : l'imposer. Elle demande un geste, et toutes les passkeys n'ont pas cette extension.

## 2026-12-22 — `ouvrir` refuse les jetons liés
Pourquoi : un développeur pouvait ouvrir le cookie et oublier la preuve. `admettre` fait tout, anti-rejeu compris, et refuse les jetons non liés.
