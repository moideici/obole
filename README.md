# Obole

**Des cookies de session scellés, post-quantiques, vérifiés en moins d'une microseconde, et inutiles une fois volés, même avec tout le profil du navigateur.**

> ⚠️ **Prototype de recherche.** Aucun audit, aucune relecture. **Pas de vraies sessions.**

Petit frère de [Janus](https://github.com/moideici/janus) et de Mercure. L'obole est la pièce qu'on donne à Charon pour passer.

| | Mesuré (Ryzen 7 260, un cœur) |
|---|---|
| Sceller 100 o / 256 o | 211 ns / 270 ns |
| Ouvrir 100 o / 256 o | 174 ns / 245 ns |
| **Admettre une requête entière** (cookie, preuve, anti-rejeu) | **819 ns** |
| Établir le lien, à la connexion | 83 µs |
| Cookie de 100 o de données | 292 caractères avec le lien, 250 sans |

## Trois idées
1. **Rien de lent dans une requête.** Le cookie est scellé en AEGIS-256, avec une clé de 256 bits : c'est déjà post-quantique. X-Wing (ML-KEM-768 et X25519) ne sert qu'à la connexion et au transport des clés entre serveurs.
2. **Expirer, c'est détruire la clé.** Une clé par époque, dans une chaîne à sens unique. Passé la fenêtre, personne ne peut plus ouvrir le cookie, serveur compris.
3. **Le cookie seul ne suffit pas.** Chaque requête porte un HMAC fait avec une clé que seul le navigateur possède. Le serveur ne retient pas cette clé : elle est scellée dans le cookie. Le navigateur ne l'écrit jamais en clair sur le disque.

## Ce qu'Obole n'arrête pas
- Un logiciel malveillant qui lit la **mémoire** du navigateur, ou qui agit à la place de la personne.
- Un script malveillant dans la page : il ne sort pas la clé, mais il agit tant que la page est ouverte.

## La contrepartie
La clé vit en mémoire. Quand le dernier onglet du site se ferme, il faut se reconnecter, ou rouvrir la session d'un geste avec une passkey (en option).

## Lancer
> Obole a besoin de Mercure, cherché dans `../mercure`, qui n'est pas encore public : sans lui, la partie Rust ne compile pas. La spécification, les preuves, `preuves/verifier.py` et le client JavaScript se lisent et se vérifient sans.

```bash
cargo test
cargo run --release --example banc
npm --prefix client install && npm --prefix client run build
cargo run --release --example demo        # http://localhost:8787
sh scripts/navigateur.sh                  # les vols, dans un vrai Chromium
```

## Utiliser
```rust
let mut t = Trousseau::generer(Reglages::default(), maintenant)?;      // époques de 1 h, 24 h au plus
let ctx = Contexte::nouveau("https://exemple.fr", "__Host-session", "web");
let (lien, chiffre) = CleLien::etablir(&cle_du_navigateur)?;           // à la connexion

let s = Session { id: Session::nouvel_id(), expiration, lien: Some(lien), donnees };
let cookie = t.sceller(&ctx, &s, maintenant, &mut tampon)?;

let s = t.admettre(&ctx, cookie, preuve, &Requete::nouvelle("GET", "/moi", b""), &rejeu, maintenant, &mut tampon)?;   // à chaque requête

t.avancer(maintenant)?;                                                // au moins une fois par époque
```
Le projet qui dépend d'Obole recopie `.cargo/config.toml` : sans instructions AES, tout est environ 80 fois plus lent, et la compilation est refusée.

## Contenu
| | |
|---|---|
| [`spec/obole-v1.md`](spec/obole-v1.md) | La spécification, en anglais |
| [`docs/2-decisions.md`](docs/2-decisions.md) | Les choix, et ce qui est écarté |
| [`docs/5-securite.md`](docs/5-securite.md) | Menaces, preuves, vérifications, limites |
| [`preuves/`](preuves/) | Modèles CryptoVerif, vérificateur Python indépendant |
| [`client/`](client/) | Client JavaScript, service worker, démo |

[MIT](LICENSE)
