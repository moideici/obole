//! Obole : cookies de session scellés, post-quantiques, sous la microseconde.
//!
//! **Prototype de recherche, non audité : pas de vraies sessions.**
//!
//! - [`trousseau`] : les clés du serveur, une par époque, détruites avec le temps ;
//! - [`jeton`] : sceller et ouvrir un cookie ;
//! - [`lien`] : la clé partagée avec le navigateur, qui rend un cookie volé inutile.
//!
//! La spécification est dans `spec/obole-v1.md`.

#![forbid(unsafe_code)]

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(target_feature = "aes"),
    not(feature = "aes-logiciel")
))]
compile_error!(
    "obole : active les instructions AES (rustflags = [\"-C\", \"target-feature=+aes,+sse4.1\"], \
     voir .cargo/config.toml), ou accepte environ 80 fois plus lent avec la feature « aes-logiciel »"
);

pub mod jeton;
pub mod lien;
pub mod trousseau;

pub use jeton::{Contexte, Session, Tampon};
pub use lien::{AntiRejeu, CleLien, Requete};
pub use trousseau::{Reglages, Trousseau};

use std::fmt;

/// Refus d'un jeton ou d'une preuve. La raison n'est jamais donnée.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Refus;

impl fmt::Display for Refus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refusé")
    }
}
impl std::error::Error for Refus {}

/// Erreur côté serveur : elle ne dépend jamais d'une donnée reçue du client.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Erreur {
    /// Période nulle, ou fenêtre hors de 1..=200.
    Reglages,
    /// Plus de [`jeton::DONNEES_MAX`] octets de données.
    TropLong,
    /// Expiration passée, ou plus lointaine que la fenêtre du trousseau.
    Expiration,
    /// L'heure sort des époques préparées : appeler [`Trousseau::avancer`].
    EnRetard,
    /// L'heure a sauté de plus d'une fenêtre : avancer détruirait toutes les sessions.
    SautHorloge,
    /// Époque de renouvellement trop proche ou déjà planifiée.
    Renouvellement,
    /// Trousseau exporté illisible.
    Import,
    /// Clés de destinataires refusées par Mercure.
    Export,
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reglages => "réglages invalides",
            Self::TropLong => "données trop longues pour un cookie",
            Self::Expiration => "expiration hors de la fenêtre",
            Self::EnRetard => "trousseau en retard : appeler avancer",
            Self::SautHorloge => "saut d'horloge suspect : appeler forcer_avance si l'heure est bonne",
            Self::Renouvellement => "époque de renouvellement invalide",
            Self::Import => "trousseau illisible",
            Self::Export => "destinataires invalides",
        })
    }
}
impl std::error::Error for Erreur {}

pub(crate) fn alea(tampon: &mut [u8]) {
    getrandom::fill(tampon).expect("générateur du système indisponible");
}

#[cfg(test)]
mod vecteurs;
