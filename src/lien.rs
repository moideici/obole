//! Le lien : un cookie volé seul ne sert à rien.
//!
//! À la connexion, le navigateur envoie une clé publique X-Wing éphémère. Le serveur
//! encapsule, les deux dérivent la même clé `L`, et le serveur la range **dans le cookie**,
//! scellée : il n'a rien à retenir. Ensuite, chaque requête porte un HMAC calculé avec `L`.

use crate::{Refus, alea};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use mercure::xwing;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use mercure::xwing::TAILLE_PK;
/// Chiffré X-Wing : 1088 octets de ML-KEM-768 et 32 de X25519.
pub const TAILLE_CT: usize = 1120;
const PREUVE: usize = 5 + 16 + 32;
/// Longueur du texte d'une preuve.
pub const PREUVE_TEXTE: usize = 71;

#[derive(Clone)]
pub struct CleLien(Zeroizing<[u8; 32]>);

impl CleLien {
    pub(crate) fn depuis(octets: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*octets))
    }
    pub(crate) fn octets(&self) -> &[u8; 32] {
        &self.0
    }

    /// Côté serveur, à la connexion : la clé à sceller et le chiffré à renvoyer au navigateur.
    pub fn etablir(cle_navigateur: &[u8]) -> Result<(Self, [u8; TAILLE_CT]), Refus> {
        let mut graine = Zeroizing::new([0; 64]);
        alea(&mut graine[..]);
        Self::etablir_avec(cle_navigateur, &graine)
    }

    pub(crate) fn etablir_avec(cle_navigateur: &[u8], graine: &[u8; 64]) -> Result<(Self, [u8; TAILLE_CT]), Refus> {
        let pk: &[u8; TAILLE_PK] = cle_navigateur.try_into().map_err(|_| Refus)?;
        if !xwing::cle_publique_valide(pk) {
            return Err(Refus);
        }
        let (ss, ct) = xwing::encapsuler_derand(pk, graine);
        let ss = Zeroizing::new(ss);
        let echange = Sha256::new().chain_update(pk).chain_update(&ct).finalize();
        let mut cle = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(None, &ss[..])
            .expand_multi_info(&[b"obole/v1/lien", &echange], &mut cle[..])
            .expect("32 octets");
        Ok((Self(cle), ct.try_into().expect("1120 octets")))
    }

    fn mac(&self, r: &Requete, date: &[u8], alea: &[u8]) -> [u8; 32] {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("toute taille convient");
        m.update(b"obole/v1/preuve");
        m.update(date);
        m.update(alea);
        for champ in [r.methode, r.cible] {
            m.update(&(champ.len() as u32).to_be_bytes());
            m.update(champ.as_bytes());
        }
        m.update(&r.empreinte);
        m.finalize().into_bytes().into()
    }

    /// Fabrique une preuve (clients Rust et tests ; le navigateur utilise `client/obole.js`).
    pub fn prouver(&self, requete: &Requete, maintenant: u64) -> String {
        let mut a = [0; 16];
        alea(&mut a);
        self.prouver_avec(requete, maintenant, &a)
    }

    pub(crate) fn prouver_avec(&self, requete: &Requete, maintenant: u64, alea: &[u8; 16]) -> String {
        let mut p = [0; PREUVE];
        p[..5].copy_from_slice(&maintenant.to_be_bytes()[3..]);
        p[5..21].copy_from_slice(alea);
        let m = self.mac(requete, &p[..5], &p[5..21]);
        p[21..].copy_from_slice(&m);
        URL_SAFE_NO_PAD.encode(p)
    }

    /// Vérifie seulement la preuve, à `tolerance` secondes près, et rend sa marque pour
    /// [`AntiRejeu::nouvelle`]. Préférer [`Trousseau::admettre`](crate::Trousseau::admettre), qui fait tout.
    pub fn verifier(&self, preuve: &str, requete: &Requete, maintenant: u64, tolerance: u64) -> Result<[u8; 16], Refus> {
        if preuve.len() != PREUVE_TEXTE {
            return Err(Refus);
        }
        let mut p = [0; PREUVE];
        URL_SAFE_NO_PAD.decode_slice(preuve, &mut p).map_err(|_| Refus)?;
        let mut d = [0; 8];
        d[3..].copy_from_slice(&p[..5]);
        let bon = self.mac(requete, &p[..5], &p[5..21]).ct_eq(&p[21..]);
        if !bool::from(bon) || u64::from_be_bytes(d).abs_diff(maintenant) > tolerance {
            return Err(Refus);
        }
        Ok(p[21..37].try_into().expect("16 octets"))
    }
}

/// SHA-256 d'un corps vide : le cas de presque toutes les requêtes.
const CORPS_VIDE: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93,
    0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Ce que la preuve couvre.
pub struct Requete<'a> {
    methode: &'a str,
    cible: &'a str,
    empreinte: [u8; 32],
}

impl<'a> Requete<'a> {
    /// `cible` : chemin et paramètres, tels qu'ils arrivent (`/compte?page=2`).
    pub fn nouvelle(methode: &'a str, cible: &'a str, corps: &[u8]) -> Self {
        let empreinte = if corps.is_empty() { CORPS_VIDE } else { Sha256::digest(corps).into() };
        Self::avec_empreinte(methode, cible, empreinte)
    }
    /// Pour un corps lu en flux : donner son SHA-256.
    pub fn avec_empreinte(methode: &'a str, cible: &'a str, empreinte: [u8; 32]) -> Self {
        Self { methode, cible, empreinte }
    }
}

/// Mémoire des preuves déjà vues, bornée à deux fenêtres de temps. Propre à un serveur,
/// partageable entre ses fils d'exécution.
pub struct AntiRejeu {
    tolerance: u64,
    vues: Mutex<Vues>,
}

#[derive(Default)]
struct Vues {
    debut: u64,
    recentes: HashSet<[u8; 16]>,
    anciennes: HashSet<[u8; 16]>,
}

impl AntiRejeu {
    /// `tolerance` : écart d'horloge admis avec le navigateur, en secondes (30 convient).
    pub fn new(tolerance: u64) -> Self {
        Self { tolerance, vues: Mutex::default() }
    }

    pub(crate) fn tolerance(&self) -> u64 {
        self.tolerance
    }

    /// Vrai si la marque n'avait pas encore été vue.
    pub fn nouvelle(&self, marque: [u8; 16], maintenant: u64) -> bool {
        // Une preuve est acceptée de date − tolérance à date + tolérance, bornes comprises.
        let duree = 2 * self.tolerance + 1;
        let mut v = self.vues.lock().unwrap_or_else(PoisonError::into_inner);
        let ecoule = maintenant.saturating_sub(v.debut);
        if ecoule >= duree {
            v.anciennes = std::mem::take(&mut v.recentes);
            if ecoule >= 2 * duree {
                v.anciennes.clear();
            }
            v.debut = maintenant;
        }
        !v.anciennes.contains(&marque) && v.recentes.insert(marque)
    }
}

#[cfg(test)]
#[test]
fn empreinte_du_corps_vide() {
    assert_eq!(CORPS_VIDE, <[u8; 32]>::from(Sha256::digest(b"")));
}
