//! Tout ce qui ne doit pas passer.
use mercure::xwing::Identite;
use obole::{jeton, *};

const T: u64 = 1_800_000_000;
const JOUR: u64 = 86_400;

fn ctx() -> Contexte {
    Contexte::nouveau("https://exemple.fr", "session", "web")
}
fn lien() -> CleLien {
    CleLien::etablir(Identite::generer().cle_publique()).unwrap().0
}
fn sceller(t: &Trousseau, donnees: &[u8], lien: Option<CleLien>, quand: u64, duree: u64) -> String {
    let s = Session { id: [7; 16], expiration: quand + duree, lien, donnees };
    t.sceller(&ctx(), &s, quand, &mut Tampon::new()).unwrap().to_string()
}
fn ouvre(t: &Trousseau, j: &str, quand: u64) -> bool {
    t.ouvrir(&ctx(), j, quand, &mut Tampon::new()).is_ok()
}
fn admet(t: &Trousseau, j: &str, p: &str, rejeu: &AntiRejeu) -> bool {
    t.admettre(&ctx(), j, p, &Requete::nouvelle("GET", "/", b""), rejeu, T, &mut Tampon::new()).is_ok()
}

#[test]
fn aller_retour_toutes_tailles() {
    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    let mut b = Tampon::new();
    for n in (0..200).chain([jeton::DONNEES_MAX - 1, jeton::DONNEES_MAX]) {
        let d: Vec<u8> = (0..n).map(|k| (k * 31 + 7) as u8).collect();
        for l in [None, Some(lien())] {
            let j = sceller(&t, &d, l.clone(), T, 60);
            assert!(j.len() <= jeton::TEXTE_MAX);
            let r = Requete::nouvelle("GET", "/", b"");
            let s = match &l {
                None => t.ouvrir(&ctx(), &j, T, &mut b),
                Some(l) => t.admettre(&ctx(), &j, &l.prouver(&r, T), &r, &AntiRejeu::new(30), T, &mut b),
            }
            .unwrap();
            assert_eq!((s.donnees, s.id, s.expiration), (&d[..], [7; 16], T + 60));
            assert_eq!(s.lien.is_some(), l.is_some());
        }
    }
    let trop = vec![0; jeton::DONNEES_MAX + 1];
    let s = Session { id: [0; 16], expiration: T + 1, lien: None, donnees: &trop };
    assert_eq!(t.sceller(&ctx(), &s, T, &mut b), Err(Erreur::TropLong));
}

#[test]
fn chaque_caractere_modifie_est_refuse() {
    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ .";
    // Trois longueurs, pour couvrir les bits de fin inutilisés du base64.
    for d in [&b"a"[..], b"ab", b"abc"] {
        let l = lien();
        let bon = sceller(&t, d, Some(l.clone()), T, 60);
        // Même preuve, mémoire neuve à chaque essai : seul le jeton est mis en cause.
        let preuve = l.prouver(&Requete::nouvelle("GET", "/", b""), T);
        let passe = |j: &str| ouvre(&t, j, T) || admet(&t, j, &preuve, &AntiRejeu::new(30));
        assert!(passe(&bon));
        for i in 0..bon.len() {
            for &c in ALPHABET {
                let mut m = bon.clone().into_bytes();
                if m[i] != c {
                    m[i] = c;
                    assert!(!passe(std::str::from_utf8(&m).unwrap()), "position {i}");
                }
            }
            assert!(!passe(&bon[..i]));
        }
        for suffixe in ["A", "AAAA", "=", "\n"] {
            assert!(!passe(&format!("{bon}{suffixe}")));
        }
    }
}

#[test]
fn entrees_quelconques_sans_panique() {
    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    let l = lien();
    let r = Requete::nouvelle("GET", "/", b"");
    let mut graine = 1u64;
    let mut suivant = || {
        graine ^= graine << 13;
        graine ^= graine >> 7;
        graine ^= graine << 17;
        graine
    };
    for _ in 0..200_000 {
        let n = (suivant() % 300) as usize;
        let s: String = (0..n).map(|_| char::from(b"AZaz09-_"[(suivant() % 8) as usize])).collect();
        assert!(!ouvre(&t, &s, T));
        assert!(l.verifier(&s, &r, T, 30).is_err());
    }
    assert!(!ouvre(&t, &"A".repeat(100_000), T));
    assert!(!ouvre(&t, "é", T));
}

#[test]
fn deplace_ou_expire() {
    let mut t = Trousseau::generer(Reglages::default(), T).unwrap();
    let j = sceller(&t, b"x", None, T, JOUR);
    for c in [("https://autre.fr", "session", "web"), ("https://exemple.fr", "admin", "web"), ("https://exemple.fr", "session", "api"), ("https://exemple.frsession", "", "web")] {
        assert!(t.ouvrir(&Contexte::nouveau(c.0, c.1, c.2), &j, T, &mut Tampon::new()).is_err());
    }
    assert!(!ouvre(&Trousseau::generer(Reglages::default(), T).unwrap(), &j, T), "autre trousseau");

    // Il s'ouvre jusqu'à la dernière seconde, puis plus jamais, même si l'horloge recule.
    for h in 0..=24 {
        t.avancer(T + h * 3600).unwrap();
        assert!(ouvre(&t, &j, T + h * 3600 - u64::from(h == 24)));
    }
    assert!(!ouvre(&t, &j, T + JOUR));
    t.avancer(T + 25 * 3600).unwrap();
    assert!(!ouvre(&t, &j, T), "la clé est détruite");

    let mut b = Tampon::new();
    for (exp, quand, e) in [(T, T, Erreur::Expiration), (T + JOUR + 1, T, Erreur::Expiration), (T + 60 * JOUR + 5, T + 60 * JOUR, Erreur::EnRetard)] {
        let s = Session { id: [0; 16], expiration: exp, lien: None, donnees: b"" };
        assert_eq!(t.sceller(&ctx(), &s, quand, &mut b), Err(e));
    }
}

#[test]
fn preuve_liee_a_la_requete() {
    let (l, autre) = (lien(), lien());
    let r = Requete::nouvelle("POST", "/virement", b"montant=10");
    let p = l.prouver(&r, T);
    assert_eq!(p.len(), lien::PREUVE_TEXTE);
    for d in [T - 30, T, T + 30] {
        assert!(l.verifier(&p, &r, d, 30).is_ok());
    }
    assert!(l.verifier(&p, &r, T + 31, 30).is_err() && l.verifier(&p, &r, T - 31, 30).is_err());
    assert!(autre.verifier(&p, &r, T, 30).is_err(), "cookie volé, sans la clé");
    for (m, c, b) in [("GET", "/virement", &b"montant=10"[..]), ("POST", "/virement2", b"montant=10"), ("POST", "/virement", b"montant=99"), ("POST/", "virement", b"montant=10")] {
        assert!(l.verifier(&p, &Requete::nouvelle(m, c, b), T, 30).is_err());
    }
    for i in 0..p.len() {
        let mut m = p.clone().into_bytes();
        m[i] = if m[i] == b'A' { b'B' } else { b'A' };
        assert!(l.verifier(std::str::from_utf8(&m).unwrap(), &r, T, 30).is_err());
    }
}

#[test]
fn rejeu() {
    let l = lien();
    let r = Requete::nouvelle("POST", "/virement", b"");
    let vues = AntiRejeu::new(30);
    // La preuve la plus durable : datée de 30 s dans le futur, acceptée pendant 61 s.
    let p = l.prouver(&r, T + 30);
    assert!(vues.nouvelle([1; 16], T - 60));
    assert!(vues.nouvelle(l.verifier(&p, &r, T, 30).unwrap(), T));
    for d in T..=T + 60 {
        assert!(!vues.nouvelle(l.verifier(&p, &r, d, 30).unwrap(), d));
    }
    assert!(l.verifier(&p, &r, T + 61, 30).is_err());
}

#[test]
fn cles_de_navigateur_invalides() {
    let bonne = *Identite::generer().cle_publique();
    assert!(CleLien::etablir(&bonne[1..]).is_err());
    let mut m = bonne;
    m[..3].fill(0xff); // coefficients ML-KEM ≥ q
    assert!(CleLien::etablir(&m).is_err());
}

#[test]
fn la_preuve_ne_s_oublie_pas() {
    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    let (l, rejeu) = (lien(), AntiRejeu::new(30));
    let (lie, libre) = (sceller(&t, b"x", Some(l.clone()), T, 60), sceller(&t, b"x", None, T, 60));
    let p = l.prouver(&Requete::nouvelle("GET", "/", b""), T);
    assert!(!ouvre(&t, &lie, T), "un jeton lié ne s'ouvre pas sans preuve");
    assert!(!admet(&t, &libre, &p, &rejeu), "un jeton non lié ne passe pas pour lié");
    assert!(!admet(&t, &lie, "", &rejeu));
    assert!(!admet(&t, &lie, &lien().prouver(&Requete::nouvelle("GET", "/", b""), T), &rejeu));
    assert!(admet(&t, &lie, &p, &rejeu));
    assert!(!admet(&t, &lie, &p, &rejeu), "rejeu");
}
