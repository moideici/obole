//! Sceller et ouvrir un cookie.
//!
//! ```text
//! jeton = base64url( époque mod 256 (1) ‖ nonce (32) ‖ chiffré ‖ étiquette (32) )
//! clair = drapeau (1) ‖ expiration (5) ‖ id de session (16) ‖ [clé de lien (32)] ‖ données
//! ```

use crate::{AntiRejeu, Erreur, Refus, Requete, Trousseau, alea, lien::CleLien};
use aegis::aegis256::Aegis256;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Taille maximale du texte d'un jeton : un cookie tient en 4096 octets, nom et attributs compris.
pub const TEXTE_MAX: usize = 3800;
const BRUT_MAX: usize = TEXTE_MAX / 4 * 3;
const NONCE: usize = 32;
const ETIQUETTE: usize = 32;
const TETE: usize = 1 + 5 + 16;
const LIEN: usize = 32;
const SURCOUT: usize = 1 + NONCE + TETE + ETIQUETTE;
/// Données au plus dans un jeton (que la session soit liée ou non).
pub const DONNEES_MAX: usize = BRUT_MAX - SURCOUT - LIEN;
const EXPIRATION_MAX: u64 = (1 << 40) - 1;

/// À quoi sert le jeton. Un jeton ne s'ouvre que dans le contexte où il a été scellé.
#[derive(Clone, PartialEq, Eq)]
pub struct Contexte([u8; 32]);

impl Contexte {
    /// `site` : l'origine (`https://exemple.fr`) ; `nom` : le nom du cookie ; `usage` : libre.
    pub fn nouveau(site: &str, nom: &str, usage: &str) -> Self {
        let mut h = Sha256::new_with_prefix(b"obole/v1/contexte");
        for champ in [site, nom, usage] {
            h.update((champ.len() as u64).to_be_bytes());
            h.update(champ);
        }
        Self(h.finalize().into())
    }
}

/// Le contenu d'un jeton.
pub struct Session<'a> {
    /// Identifiant de session, conservé quand le jeton est renouvelé : c'est lui qu'on révoque.
    pub id: [u8; 16],
    /// Date d'expiration, en secondes Unix.
    pub expiration: u64,
    /// Clé partagée avec le navigateur. Une session liée ne passe que par [`Trousseau::admettre`].
    pub lien: Option<CleLien>,
    pub donnees: &'a [u8],
}

impl Session<'_> {
    pub fn nouvel_id() -> [u8; 16] {
        let mut id = [0; 16];
        alea(&mut id);
        id
    }
}

/// Mémoire de travail réutilisable : sceller et ouvrir n'allouent rien. Effacée à la destruction.
pub struct Tampon {
    brut: [u8; BRUT_MAX],
    texte: [u8; TEXTE_MAX],
}

impl Tampon {
    pub fn new() -> Self {
        Self { brut: [0; BRUT_MAX], texte: [0; TEXTE_MAX] }
    }
}
impl Default for Tampon {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Tampon {
    fn drop(&mut self) {
        self.brut.zeroize(); // `texte` ne contient que le jeton, déjà public
    }
}

impl Trousseau {
    /// Scelle une session. Le texte rendu se met tel quel dans un cookie.
    pub fn sceller<'t>(&self, contexte: &Contexte, session: &Session, maintenant: u64, tampon: &'t mut Tampon) -> Result<&'t str, Erreur> {
        let mut nonce = [0; NONCE];
        alea(&mut nonce);
        self.sceller_avec(contexte, session, maintenant, tampon, &nonce)
    }

    pub(crate) fn sceller_avec<'t>(
        &self, contexte: &Contexte, session: &Session, maintenant: u64, tampon: &'t mut Tampon, nonce: &[u8; NONCE],
    ) -> Result<&'t str, Erreur> {
        if session.donnees.len() > DONNEES_MAX {
            return Err(Erreur::TropLong);
        }
        let limite = maintenant.saturating_add(self.reglages().duree_max()).min(EXPIRATION_MAX);
        if session.expiration <= maintenant || session.expiration > limite {
            return Err(Erreur::Expiration);
        }
        let epoque = maintenant / u64::from(self.reglages().periode);
        let cle = self.cle(epoque).ok_or(Erreur::EnRetard)?;

        let b = &mut tampon.brut;
        b[0] = epoque as u8;
        b[1..33].copy_from_slice(nonce);
        let mut n = 33;
        let mut ecrire = |octets: &[u8]| {
            b[n..n + octets.len()].copy_from_slice(octets);
            n += octets.len();
        };
        ecrire(&[u8::from(session.lien.is_some())]);
        ecrire(&session.expiration.to_be_bytes()[3..]);
        ecrire(&session.id);
        if let Some(l) = &session.lien {
            ecrire(l.octets());
        }
        ecrire(session.donnees);

        let etiquette = Aegis256::<ETIQUETTE>::new(cle, nonce).encrypt_in_place(&mut b[33..n], &contexte.0);
        b[n..n + ETIQUETTE].copy_from_slice(&etiquette);
        let t = URL_SAFE_NO_PAD.encode_slice(&b[..n + ETIQUETTE], &mut tampon.texte).expect("tampon assez grand");
        Ok(std::str::from_utf8(&tampon.texte[..t]).expect("base64"))
    }

    /// Ouvre un jeton **non lié**. Un jeton modifié, d'un autre contexte, trop vieux ou expiré
    /// donne [`Refus`], et un jeton lié aussi : impossible d'oublier sa preuve.
    pub fn ouvrir<'t>(&self, contexte: &Contexte, jeton: &str, maintenant: u64, tampon: &'t mut Tampon) -> Result<Session<'t>, Refus> {
        self.dechiffrer(contexte, jeton, maintenant, tampon).and_then(|s| if s.lien.is_none() { Ok(s) } else { Err(Refus) })
    }

    /// Admet une requête d'une session **liée** : ouvre le jeton, vérifie la preuve du
    /// navigateur, et refuse une preuve déjà vue. Un jeton non lié est refusé.
    #[allow(clippy::too_many_arguments)]
    pub fn admettre<'t>(
        &self, contexte: &Contexte, jeton: &str, preuve: &str, requete: &Requete, rejeu: &AntiRejeu, maintenant: u64, tampon: &'t mut Tampon,
    ) -> Result<Session<'t>, Refus> {
        let s = self.dechiffrer(contexte, jeton, maintenant, tampon)?;
        let marque = s.lien.as_ref().ok_or(Refus)?.verifier(preuve, requete, maintenant, rejeu.tolerance())?;
        if rejeu.nouvelle(marque, maintenant) { Ok(s) } else { Err(Refus) }
    }

    fn dechiffrer<'t>(&self, contexte: &Contexte, jeton: &str, maintenant: u64, tampon: &'t mut Tampon) -> Result<Session<'t>, Refus> {
        if jeton.len() > TEXTE_MAX {
            return Err(Refus);
        }
        let n = URL_SAFE_NO_PAD.decode_slice(jeton, &mut tampon.brut).map_err(|_| Refus)?;
        if n < SURCOUT {
            return Err(Refus);
        }
        // L'unique époque de [actuelle − fenêtre, actuelle + 1] qui a cet octet de poids faible.
        // Le « + 1 » tolère un serveur voisin dont l'horloge avance un peu.
        let haute = maintenant / u64::from(self.reglages().periode) + 1;
        let age = u64::from((haute as u8).wrapping_sub(tampon.brut[0]));
        if age > u64::from(self.reglages().fenetre) + 1 {
            return Err(Refus);
        }
        let cle = haute.checked_sub(age).and_then(|e| self.cle(e)).ok_or(Refus)?;

        let (tete, reste) = tampon.brut[..n].split_at_mut(33);
        let (chiffre, etiquette) = reste.split_at_mut(n - 33 - ETIQUETTE);
        let nonce: &[u8; NONCE] = tete[1..].try_into().expect("32 octets");
        let etiquette: &[u8; ETIQUETTE] = (&*etiquette).try_into().expect("32 octets");
        Aegis256::<ETIQUETTE>::new(cle, nonce).decrypt_in_place(chiffre, etiquette, &contexte.0).map_err(|_| Refus)?;

        let clair: &'t [u8] = chiffre;
        let mut exp = [0; 8];
        exp[3..].copy_from_slice(&clair[1..6]);
        let expiration = u64::from_be_bytes(exp);
        if expiration <= maintenant {
            return Err(Refus);
        }
        let id = clair[6..TETE].try_into().expect("16 octets");
        let (lien, donnees) = match clair[0] {
            0 => (None, &clair[TETE..]),
            1 => {
                let (l, d) = clair[TETE..].split_at_checked(LIEN).ok_or(Refus)?;
                (Some(CleLien::depuis(l.try_into().expect("32 octets"))), d)
            }
            _ => return Err(Refus),
        };
        Ok(Session { id, expiration, lien, donnees })
    }
}
