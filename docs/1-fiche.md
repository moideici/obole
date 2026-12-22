# Fiche

## Problème
Un cookie de session est lu à chaque requête. Les formats post-quantiques existants signent (2 420 octets pour ML-DSA-44) ou encapsulent (1 088 pour ML-KEM-768) dans chaque message : trop gros et trop lents. Et un cookie volé marche partout.

## Public
Mes serveurs web en Rust, plus tard. Aujourd'hui : la recherche.

## Limites
Prototype non audité. Le navigateur doit avoir JavaScript et les service workers.

## Réussite
- Sceller ou ouvrir 256 o en moins de 0,5 µs, sans allocation : **atteint** (253 et 256 ns).
- Aucun jeton modifié, déplacé ou expiré ne s'ouvre : **testé et prouvé** (docs/5-securite.md).
