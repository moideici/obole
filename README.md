# Obole

**Des cookies de session scellés, post-quantiques, ouverts en moins d'une demi-microseconde, et inutiles une fois volés seuls.**

> ⚠️ **Prototype de recherche.** Aucun audit, aucune relecture. **Pas de vraies sessions.**

Petit frère de [Janus](../janus) et [Mercure](../mercure). L'obole est la pièce qu'on donne à Charon pour passer.

| | Mesuré (Ryzen 7 260, un cœur) |
|---|---|
| Sceller 100 o / 256 o | 181 ns / 253 ns |
| Ouvrir 100 o / 256 o | 175 ns / 256 ns |
| Vérifier la preuve d'une requête | 446 ns |
| Établir le lien, à la connexion | 80 µs |
| Cookie de 100 o de données | 292 caractères avec le lien, 250 sans |

## Trois idées
1. **Rien de lent dans une requête.** Le cookie est scellé en AEGIS-256, avec une clé de 256 bits : c'est déjà post-quantique. X-Wing (ML-KEM-768 et X25519) ne sert qu'à la connexion et au transport des clés entre serveurs.
2. **Expirer, c'est détruire la clé.** Une clé par époque, dans une chaîne à sens unique. Passé la fenêtre, personne ne peut plus ouvrir le cookie, serveur compris.
3. **Le cookie seul ne suffit pas.** Chaque requête porte un HMAC fait avec une clé que seul le navigateur possède. Le serveur ne retient rien : cette clé est scellée dans le cookie.

## Ce qu'Obole n'arrête pas
- **La copie du profil du navigateur.** Chromium range la clé en clair dans IndexedDB, même « non exportable » (vérifié). Un logiciel voleur qui copie le cookie **et** ce dossier passe.
- Un script malveillant dans la page : il ne sort pas la clé, mais il agit tant que la page est ouverte.

## Lancer
```bash
cargo test
cargo run --release --example banc
npm --prefix client install && npm --prefix client run build
cargo run --release --example demo        # http://localhost:8787
```

## Utiliser
```rust
let mut t = Trousseau::generer(Reglages::default(), maintenant)?;      // époques de 1 h, 24 h au plus
let ctx = Contexte::nouveau("https://exemple.fr", "__Host-session", "web");
let (lien, chiffre) = CleLien::etablir(&cle_du_navigateur)?;           // à la connexion

let s = Session { id: Session::nouvel_id(), expiration, lien: Some(lien), donnees };
let cookie = t.sceller(&ctx, &s, maintenant, &mut tampon)?;

let s = t.ouvrir(&ctx, cookie, maintenant, &mut tampon)?;              // à chaque requête
s.lien.ok_or(Refus)?.verifier(preuve, &Requete::nouvelle("GET", "/moi", b""), maintenant, 30)?;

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
