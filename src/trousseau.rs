//! Le trousseau : une clé par époque, tirée d'une chaîne à sens unique.
//!
//! `C(e+1) = KDF(C(e), "chaine")` et `K(e) = KDF(C(e), "jeton")`. Le serveur ne garde
//! que le maillon de la plus vieille époque encore acceptée. Quand elle sort de la
//! fenêtre, le maillon avance et l'ancien est effacé : plus personne ne peut rouvrir
//! les jetons de cette époque, serveur compris.

use crate::{Erreur, alea};
use hkdf::Hkdf;
use mercure::format::{Destinataires, Ouverture};
use mercure::xwing::{Identite, TAILLE_PK};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Au plus 200 époques, pour qu'un octet suffise à désigner l'époque sans ambiguïté.
pub const FENETRE_MAX: u8 = 200;
const SEGMENTS_MAX: usize = 8;
const ENTETE_EXPORT: &[u8; 14] = b"obole/v1/cles\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reglages {
    /// Durée d'une époque, en secondes.
    pub periode: u32,
    /// Nombre d'époques pendant lesquelles un jeton reste ouvrable après la sienne.
    pub fenetre: u8,
}

impl Default for Reglages {
    /// Époques d'une heure, sessions de 24 h au plus.
    fn default() -> Self {
        Self { periode: 3600, fenetre: 24 }
    }
}

impl Reglages {
    fn valides(&self) -> bool {
        self.periode > 0 && (1..=FENETRE_MAX).contains(&self.fenetre)
    }
    /// Durée de vie maximale d'un jeton, en secondes.
    pub fn duree_max(&self) -> u64 {
        u64::from(self.periode) * u64::from(self.fenetre)
    }
}

/// Une chaîne, utilisée de `debut` jusqu'au début du segment suivant.
struct Segment {
    debut: u64,
    position: u64,
    /// Dans sa propre allocation : agrandir ou décaler la liste ne laisse pas de copie du secret.
    maillon: Box<Zeroizing<[u8; 32]>>,
}

impl Segment {
    fn neuf(debut: u64) -> Self {
        let mut maillon = Box::new(Zeroizing::new([0; 32]));
        alea(&mut maillon[..]);
        Self { debut, position: debut, maillon }
    }
    fn avancer_a(&mut self, epoque: u64) {
        while self.position < epoque {
            *self.maillon = deriver(&self.maillon, b"obole/v1/chaine", self.position);
            self.position += 1;
        }
    }
}

fn deriver(maillon: &[u8; 32], etiquette: &[u8], epoque: u64) -> Zeroizing<[u8; 32]> {
    let mut cle = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::from_prk(maillon)
        .expect("32 octets")
        .expand_multi_info(&[etiquette, &epoque.to_be_bytes()], &mut cle[..])
        .expect("32 octets");
    cle
}

pub struct Trousseau {
    reglages: Reglages,
    /// Époque du dernier `avancer`. Ne recule jamais.
    epoque: u64,
    segments: Vec<Segment>,
    /// Clés prêtes, de `premiere` à `epoque + 1`.
    premiere: u64,
    cles: Vec<Zeroizing<[u8; 32]>>,
}

impl Trousseau {
    pub fn generer(reglages: Reglages, maintenant: u64) -> Result<Self, Erreur> {
        if !reglages.valides() {
            return Err(Erreur::Reglages);
        }
        let epoque = maintenant / u64::from(reglages.periode);
        let mut t = Self { reglages, epoque, segments: vec![Segment::neuf(epoque)], premiere: 0, cles: vec![] };
        t.preparer();
        Ok(t)
    }

    #[cfg(test)]
    pub(crate) fn fixe(reglages: Reglages, maintenant: u64, maillon: [u8; 32]) -> Self {
        let mut t = Self::generer(reglages, maintenant).unwrap();
        *t.segments[0].maillon = Zeroizing::new(maillon);
        t.preparer();
        t
    }

    pub fn reglages(&self) -> Reglages {
        self.reglages
    }
    pub fn epoque(&self) -> u64 {
        self.epoque
    }

    /// À appeler régulièrement (au moins une fois par époque). Détruit les clés sorties
    /// de la fenêtre. Une horloge qui recule est sans effet ; un saut de plus d'une
    /// fenêtre est refusé, car il fermerait toutes les sessions sans retour possible.
    pub fn avancer(&mut self, maintenant: u64) -> Result<(), Erreur> {
        let e = maintenant / u64::from(self.reglages.periode);
        if e > self.epoque + u64::from(self.reglages.fenetre) {
            return Err(Erreur::SautHorloge);
        }
        self.aller_a(e);
        Ok(())
    }

    /// Comme [`avancer`](Self::avancer), sans limite de saut. Irréversible.
    pub fn forcer_avance(&mut self, maintenant: u64) {
        self.aller_a(maintenant / u64::from(self.reglages.periode));
    }

    fn aller_a(&mut self, epoque: u64) {
        if epoque > self.epoque {
            self.epoque = epoque;
            self.preparer();
        }
    }

    fn preparer(&mut self) {
        let basse = self.epoque.saturating_sub(u64::from(self.reglages.fenetre));
        while self.segments.len() > 1 && self.segments[1].debut <= basse {
            self.segments.remove(0);
        }
        self.segments[0].avancer_a(basse);
        self.premiere = self.segments[0].position;

        let mut cles = Vec::with_capacity((self.epoque + 2 - self.premiere) as usize);
        for (i, s) in self.segments.iter().enumerate() {
            let fin = self.segments.get(i + 1).map_or(u64::MAX, |n| n.debut).min(self.epoque + 2);
            let mut c = Segment { debut: s.debut, position: s.position, maillon: s.maillon.clone() };
            while c.position < fin {
                cles.push(deriver(&c.maillon, b"obole/v1/jeton", c.position));
                c.avancer_a(c.position + 1);
            }
        }
        self.cles = cles;
    }

    /// Prévoit un aléa neuf à partir de `epoque` : une clé volée avant cette date n'ouvre
    /// rien de ce qui suit. L'époque est au moins deux après l'actuelle, pour laisser le
    /// temps de distribuer le nouvel export à tous les serveurs.
    pub fn renouveler(&mut self, epoque: u64) -> Result<(), Erreur> {
        let dernier = self.segments.last().map_or(0, |s| s.debut);
        if epoque < self.epoque + 2 || epoque <= dernier || self.segments.len() == SEGMENTS_MAX {
            return Err(Erreur::Renouvellement);
        }
        self.segments.push(Segment::neuf(epoque));
        Ok(())
    }

    pub(crate) fn cle(&self, epoque: u64) -> Option<&[u8; 32]> {
        let i = usize::try_from(epoque.checked_sub(self.premiere)?).ok()?;
        self.cles.get(i).map(|c| &**c)
    }

    /// Exporte le trousseau dans un fichier Mercure (X-Wing) pour 1 à 8 serveurs.
    ///
    /// Transmettre son [`empreinte`](Self::empreinte) à part, par un canal sûr : la clé d'un
    /// serveur est publique, donc n'importe qui peut fabriquer un export pour lui.
    ///
    /// Un export gardé en sauvegarde annule la destruction des clés : le supprimer
    /// une fois importé.
    pub fn exporter(&self, serveurs: &[[u8; TAILLE_PK]]) -> Result<Vec<u8>, Erreur> {
        let mut o = Zeroizing::new(Vec::with_capacity(28 + 48 * SEGMENTS_MAX));
        o.extend_from_slice(ENTETE_EXPORT);
        o.extend_from_slice(&self.reglages.periode.to_be_bytes());
        o.push(self.reglages.fenetre);
        o.extend_from_slice(&self.epoque.to_be_bytes());
        o.push(self.segments.len() as u8);
        for s in &self.segments {
            o.extend_from_slice(&s.debut.to_be_bytes());
            o.extend_from_slice(&s.position.to_be_bytes());
            o.extend_from_slice(&s.maillon[..]);
        }
        mercure::format::chiffrer(&o, Destinataires::Cles(serveurs)).map_err(|_| Erreur::Export)
    }

    /// SHA-256 d'un export, à comparer à l'arrivée.
    pub fn empreinte(export: &[u8]) -> [u8; 32] {
        Sha256::digest(export).into()
    }

    /// Relit un export, seulement s'il a l'empreinte attendue : un export fabriqué par un
    /// autre, ou un ancien remis en place, est refusé. Appeler ensuite [`avancer`](Self::avancer).
    pub fn importer(export: &[u8], empreinte: &[u8; 32], serveur: &Identite) -> Result<Self, Erreur> {
        if Self::empreinte(export) != *empreinte {
            return Err(Erreur::Import);
        }
        let clair = mercure::format::dechiffrer(export, Ouverture::Identites(std::slice::from_ref(serveur)))
            .map_err(|_| Erreur::Import)?;
        Self::lire(&clair).ok_or(Erreur::Import)
    }

    fn lire(clair: &[u8]) -> Option<Self> {
        let r = clair.strip_prefix(ENTETE_EXPORT)?;
        let (tete, corps) = r.split_at_checked(14)?;
        let u64_de = |b: &[u8]| Some(u64::from_be_bytes(b.try_into().ok()?));
        let reglages = Reglages { periode: u32::from_be_bytes(tete[..4].try_into().ok()?), fenetre: tete[4] };
        let epoque = u64_de(&tete[5..13])?;
        let n = usize::from(tete[13]);
        // Une époque plus grande n'a pas de date représentable en secondes.
        if !reglages.valides() || epoque > u64::from(u32::MAX) * 256 {
            return None;
        }
        if !(1..=SEGMENTS_MAX).contains(&n) || corps.len() != 48 * n {
            return None;
        }
        let mut segments: Vec<Segment> = Vec::with_capacity(n);
        for b in corps.chunks_exact(48) {
            let (debut, position) = (u64_de(&b[..8])?, u64_de(&b[8..16])?);
            let suite = segments.last().is_none_or(|p| p.debut < debut && p.position < debut && position == debut);
            if position < debut || !suite {
                return None;
            }
            let mut maillon = Box::new(Zeroizing::new([0; 32]));
            maillon.copy_from_slice(&b[16..]);
            segments.push(Segment { debut, position, maillon });
        }
        // Le premier maillon est celui de la plus vieille époque de la fenêtre.
        let basse = epoque.saturating_sub(u64::from(reglages.fenetre));
        if segments[0].position != basse.max(segments[0].debut) || segments[0].debut > epoque {
            return None;
        }
        let mut t = Self { reglages, epoque, segments, premiere: 0, cles: vec![] };
        t.preparer();
        Some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: Reglages = Reglages { periode: 10, fenetre: 3 };

    #[test]
    fn les_vieilles_cles_disparaissent() {
        let mut t = Trousseau::generer(R, 1000).unwrap();
        let k100 = *t.cle(100).unwrap();
        for e in 101..=103 {
            t.avancer(e * 10).unwrap();
            assert_eq!(t.cle(100), Some(&k100), "encore dans la fenêtre");
        }
        t.avancer(1040).unwrap();
        assert_eq!(t.cle(100), None);
        assert_eq!(t.segments[0].position, 101, "le maillon a avancé");
        assert_eq!(t.cles.len(), 5);
        assert!(t.cle(105).is_some() && t.cle(106).is_none());
        // L'horloge recule : rien ne revient.
        t.avancer(1000).unwrap();
        assert_eq!((t.epoque, t.cle(100)), (104, None));
    }

    #[test]
    fn un_saut_d_horloge_ne_detruit_rien() {
        let mut t = Trousseau::generer(R, 1000).unwrap();
        assert_eq!(t.avancer(1040), Err(Erreur::SautHorloge));
        assert!(t.cle(100).is_some());
        t.forcer_avance(5000);
        assert!(t.cle(100).is_none() && t.cle(500).is_some());
    }

    #[test]
    fn renouvellement() {
        let mut a = Trousseau::generer(R, 1000).unwrap();
        let mut sans = Trousseau::lire(&brut(&a)).unwrap();
        assert_eq!(a.renouveler(101), Err(Erreur::Renouvellement));
        a.renouveler(102).unwrap();
        assert_eq!(a.renouveler(102), Err(Erreur::Renouvellement));
        for e in 101..=107 {
            a.avancer(e * 10).unwrap();
            sans.avancer(e * 10).unwrap();
            for k in 100..=e + 1 {
                if let (Some(x), Some(y)) = (a.cle(k), sans.cle(k)) {
                    assert_eq!(x == y, k < 102, "époque {k}");
                }
            }
        }
        assert_eq!(a.segments.len(), 1);
    }

    fn brut(t: &Trousseau) -> Vec<u8> {
        let moi = Identite::generer();
        let e = t.exporter(&[*moi.cle_publique()]).unwrap();
        mercure::format::dechiffrer(&e, Ouverture::Identites(&[moi])).unwrap().to_vec()
    }

    #[test]
    fn deux_serveurs_restent_d_accord() {
        let (s1, s2, intrus) = (Identite::generer(), Identite::generer(), Identite::generer());
        let mut a = Trousseau::generer(R, 1000).unwrap();
        a.avancer(1020).unwrap();
        a.renouveler(105).unwrap();
        let export = a.exporter(&[*s1.cle_publique(), *s2.cle_publique()]).unwrap();
        let e = Trousseau::empreinte(&export);
        assert!(Trousseau::importer(&export, &e, &intrus).is_err());
        let faux = Trousseau::generer(R, 1020).unwrap().exporter(&[*s2.cle_publique()]).unwrap();
        assert!(Trousseau::importer(&faux, &e, &s2).is_err(), "export d'un attaquant");
        let mut b = Trousseau::importer(&export, &e, &s2).unwrap();
        for e in 102..=110 {
            a.avancer(e * 10).unwrap();
            b.avancer(e * 10).unwrap();
            for k in 95..=112 {
                assert_eq!(a.cle(k), b.cle(k));
            }
        }
    }

    #[test]
    fn imports_malformes() {
        let mut a = Trousseau::generer(R, 1000).unwrap();
        a.renouveler(105).unwrap();
        let bon = brut(&a);
        assert!(Trousseau::lire(&bon).is_some());
        for n in 0..bon.len() {
            assert!(Trousseau::lire(&bon[..n]).is_none());
        }
        // Champs de contrôle : aucune valeur ne fait paniquer.
        for i in 0..28 + 16 {
            for v in 0..=255 {
                let mut m = bon.clone();
                m[i] = v;
                let _ = Trousseau::lire(&m);
            }
        }
        for r in [Reglages { periode: 0, fenetre: 3 }, Reglages { periode: 1, fenetre: 0 }, Reglages { periode: 1, fenetre: 201 }] {
            assert!(Trousseau::generer(r, 0).is_err());
        }
    }
}
