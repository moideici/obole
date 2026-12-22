//! Vecteurs de test déterministes. Régénérer : `OBOLE_ECRIRE=1 cargo test vecteurs`.

use crate::*;
use aegis::aegis256::Aegis256;
use mercure::xwing::Identite;

fn hex(o: &[u8]) -> String {
    o.iter().map(|b| format!("{b:02x}")).collect()
}
fn suite<const N: usize>(debut: u8) -> [u8; N] {
    std::array::from_fn(|i| debut.wrapping_add(i as u8))
}

#[test]
fn aegis_rfc_10032() {
    let mut k = [0; 32];
    k[..2].copy_from_slice(&[0x10, 0x01]);
    let mut n = [0; 32];
    n[..3].copy_from_slice(&[0x10, 0x00, 0x02]);
    let mut m = [0; 16];
    let t = Aegis256::<32>::new(&k, &n).encrypt_in_place(&mut m, &[]);
    assert_eq!(hex(&m), "754fc3d8c973246dcc6d741412a4b236");
    assert_eq!(hex(&t), "1181a1d18091082bf0266f66297d167d2e68b845f61a3b0527d31fc7b7b89f13");
}

fn produire() -> String {
    const T: u64 = 1_800_000_000;
    let reglages = Reglages { periode: 3600, fenetre: 24 };
    let maillon: [u8; 32] = suite(0);
    let mut t = Trousseau::fixe(reglages, T, maillon);
    let ctx = Contexte::nouveau("https://exemple.fr", "session", "web");
    let graine_nav: [u8; 32] = suite(0x40);
    let graine_srv: [u8; 64] = suite(0x80);
    let nav = Identite::depuis_graine(&graine_nav);
    let (lien, ct) = CleLien::etablir_avec(nav.cle_publique(), &graine_srv).unwrap();

    let mut jetons = vec![];
    for (nom, avance, lie, donnees) in [
        ("vide", 0u64, false, &b""[..]),
        ("simple", 0, false, b"utilisateur=42"),
        ("lie", 0, true, b"utilisateur=42"),
        ("dix-heures-plus-tard", 36_000, true, b"utilisateur=42"),
    ] {
        let quand = T + avance;
        t.avancer(quand).unwrap();
        let s = Session { id: suite(0xa0), expiration: quand + 7200, lien: lie.then(|| lien.clone()), donnees };
        let mut tampon = Tampon::new();
        let j = t.sceller_avec(&ctx, &s, quand, &mut tampon, &suite(0xc0)).unwrap();
        jetons.push(format!(
            "    {{ \"nom\": \"{nom}\", \"date\": {quand}, \"expiration\": {}, \"lie\": {lie}, \"donnees\": \"{}\",\n      \"jeton\": \"{j}\" }}",
            quand + 7200, hex(donnees)
        ));
    }
    let mut preuves = vec![];
    for (m, c, corps) in [("GET", "/moi", &b""[..]), ("POST", "/virement?de=1", b"montant=10")] {
        let p = lien.prouver_avec(&Requete::nouvelle(m, c, corps), T, &suite(0xe0));
        preuves.push(format!(
            "    {{ \"methode\": \"{m}\", \"cible\": \"{c}\", \"corps\": \"{}\", \"date\": {T},\n      \"preuve\": \"{p}\" }}",
            hex(corps)
        ));
    }
    format!(
        "{{\n  \"trousseau\": {{ \"periode\": 3600, \"fenetre\": 24, \"debut\": {}, \"maillon\": \"{}\" }},\n  \
         \"contexte\": {{ \"site\": \"https://exemple.fr\", \"nom\": \"session\", \"usage\": \"web\" }},\n  \
         \"id\": \"{}\",\n  \"nonce\": \"{}\",\n  \"alea_preuve\": \"{}\",\n  \
         \"lien\": {{ \"graine_navigateur\": \"{}\", \"graine_serveur\": \"{}\",\n    \"cle_publique\": \"{}\",\n    \"chiffre\": \"{}\",\n    \"cle\": \"{}\" }},\n  \
         \"jetons\": [\n{}\n  ],\n  \"preuves\": [\n{}\n  ]\n}}\n",
        T / 3600, hex(&maillon), hex(&suite::<16>(0xa0)), hex(&suite::<32>(0xc0)), hex(&suite::<16>(0xe0)),
        hex(&graine_nav), hex(&graine_srv), hex(nav.cle_publique()), hex(&ct), hex(lien.octets()),
        jetons.join(",\n"), preuves.join(",\n")
    )
}

#[test]
fn vecteurs_reproduits() {
    let chemin = concat!(env!("CARGO_MANIFEST_DIR"), "/vecteurs/vecteurs.json");
    let v = produire();
    if std::env::var_os("OBOLE_ECRIRE").is_some() {
        std::fs::write(chemin, &v).unwrap();
    }
    assert_eq!(std::fs::read_to_string(chemin).unwrap(), v);
}
