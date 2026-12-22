//! Temps constant, façon dudect : cargo run --release --example dudect
//!
//! Deux classes d'entrées mêlées au hasard, puis test t de Welch ; |t| > 4,5 = fuite.
//! Un témoin (comparaison naïve) doit être détecté, sinon le test ne vaut rien.
//! Une classe : étiquette fausse dès le premier octet. L'autre : fausse au dernier.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B};
use mercure::xwing::Identite;
use obole::*;
use std::{hint::black_box, time::Instant};

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let s = |x: &[f64]| {
        let m = x.iter().sum::<f64>() / x.len() as f64;
        (m, x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (x.len() - 1) as f64 / x.len() as f64)
    };
    let ((ma, va), (mb, vb)) = (s(a), s(b));
    (ma - mb) / (va + vb).sqrt()
}

/// L'entrée de la classe est copiée dans un tampon commun, hors chronomètre :
/// sinon on mesure la différence d'adresse entre deux tampons, pas le contenu.
fn tester(nom: &str, entrees: [&[u8]; 2], mut f: impl FnMut(&[u8])) {
    let mut commun = entrees[0].to_vec();
    const LOT: u32 = 32; // l'horloge de Windows a un grain de 100 ns
    let mut hasard = 88172645463325252u64;
    let mut m: Vec<(bool, f64)> = Vec::new();
    for _ in 0..300_000 {
        hasard ^= hasard << 13;
        hasard ^= hasard >> 7;
        hasard ^= hasard << 17;
        let classe = hasard >> 40 & 1 == 1;
        // Les deux entrées sont lues, quelle que soit la classe.
        commun.copy_from_slice(black_box(entrees[usize::from(!classe)]));
        commun.copy_from_slice(black_box(entrees[usize::from(classe)]));
        let t = Instant::now();
        for _ in 0..LOT {
            f(black_box(&commun));
        }
        m.push((classe, t.elapsed().as_nanos() as f64));
    }
    let mut tri: Vec<f64> = m.iter().map(|x| x.1).collect();
    tri.sort_by(f64::total_cmp);
    let pire = [0.5, 0.7, 0.9, 0.99].map(|p| {
        let max = tri[(tri.len() as f64 * p) as usize];
        let de = |c| m.iter().filter(|x| x.0 == c && x.1 <= max).map(|x| x.1).collect::<Vec<_>>();
        welch(&de(false), &de(true)).abs()
    }).into_iter().fold(0.0, f64::max);
    let moyenne = |c| {
        let max = tri[tri.len() * 9 / 10];
        let v: Vec<f64> = m.iter().filter(|x| x.0 == c && x.1 <= max).map(|x| x.1).collect();
        v.iter().sum::<f64>() / v.len() as f64 / f64::from(LOT)
    };
    println!("{nom:38} |t| = {pire:7.2}  écart {:+.3} ns  {}", moyenne(true) - moyenne(false), if pire > 4.5 { "FUITE" } else { "aucune fuite détectée" });
}

/// Le même texte, avec un octet faux à la position `i` des octets décodés.
fn fausser(texte: &str, i: usize) -> String {
    let mut o = B.decode(texte).unwrap();
    o[i] ^= 0x55;
    B.encode(o)
}

fn main() {
    const T: u64 = 1_800_000_000;
    let bon = [7u8; 32];
    let (mut debut, mut fin) = (bon, bon);
    debut[0] ^= 1;
    fin[31] ^= 1;
    tester("témoin positif : comparaison naïve", [&debut, &fin], |x| {
        black_box(x.iter().zip(&bon).all(|(a, b)| black_box(a) == b));
    });
    tester("témoin négatif : même entrée", [&debut, &debut.clone()], |x| {
        black_box(x.iter().zip(&bon).all(|(a, b)| black_box(a) == b));
    });

    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    let ctx = Contexte::nouveau("s", "n", "u");
    let mut b = Tampon::new();
    let s = Session { id: [1; 16], expiration: T + 60, lien: None, donnees: &[3; 100] };
    let j = t.sceller(&ctx, &s, T, &mut b).unwrap().to_string();
    let n = B.decode(&j).unwrap().len();
    let (x, y) = (fausser(&j, n - 32), fausser(&j, n - 1));
    let mut ouvrir = |nom: &str, a: &str, c: &str| {
        tester(nom, [a.as_bytes(), c.as_bytes()], |e| {
            black_box(t.ouvrir(&ctx, std::str::from_utf8(e).unwrap(), T, &mut b).is_ok());
        });
    };
    ouvrir("jeton, même entrée", &x, &x.clone());
    ouvrir("jeton, faux au début ou à la fin", &x, &y);

    let (l, _) = CleLien::etablir(Identite::generer().cle_publique()).unwrap();
    let r = Requete::nouvelle("GET", "/", b"");
    let p = l.prouver(&r, T);
    let (x, y) = (fausser(&p, 21), fausser(&p, 52));
    let verifier = |nom: &str, a: &str, c: &str| {
        tester(nom, [a.as_bytes(), c.as_bytes()], |e| {
            black_box(l.verifier(std::str::from_utf8(e).unwrap(), &r, T, 30).is_ok());
        });
    };
    verifier("preuve, même entrée", &x, &x.clone());
    verifier("preuve, fausse au début ou à la fin", &x, &y);
}
