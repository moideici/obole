//! Banc : cargo run --release --example banc
use mercure::xwing::Identite;
use obole::*;
use std::{hint::black_box, time::Instant};

fn mesurer(nom: &str, n: u32, mut f: impl FnMut()) {
    let mut v: Vec<f64> = (0..31)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_nanos() as f64 / f64::from(n)
        })
        .collect();
    v.sort_by(f64::total_cmp);
    println!("{nom:44} {:8.0} ns   (p90 {:.0})", v[15], v[27]);
}

fn main() {
    const T: u64 = 1_800_000_000;
    let t = Trousseau::generer(Reglages::default(), T).unwrap();
    let ctx = Contexte::nouveau("https://exemple.fr", "session", "web");
    let nav = Identite::generer();
    let (lien, _) = CleLien::etablir(nav.cle_publique()).unwrap();
    let (mut a, mut b) = (Tampon::new(), Tampon::new());
    for n in [0usize, 100, 256, 1024] {
        let d = vec![1; n];
        let s = Session { id: [1; 16], expiration: T + 60, lien: Some(lien.clone()), donnees: &d };
        let libre = Session { id: s.id, expiration: s.expiration, lien: None, donnees: &d };
        mesurer(&format!("sceller, {n} o"), 20_000, || {
            black_box(t.sceller(&ctx, &s, T, &mut a).unwrap());
        });
        let j = t.sceller(&ctx, &libre, T, &mut a).unwrap();
        mesurer(&format!("ouvrir,  {n} o ({} caractères)", j.len()), 20_000, || {
            black_box(t.ouvrir(&ctx, black_box(j), T, &mut b).unwrap());
        });
    }
    let r = || Requete::nouvelle("GET", "/compte?page=2", b"");
    let p = lien.prouver(&r(), T);
    let s = Session { id: [1; 16], expiration: T + 60, lien: Some(lien.clone()), donnees: &[1; 100] };
    let j = t.sceller(&ctx, &s, T, &mut a).unwrap();
    // Une preuve par appel, préparées d'avance : c'est une requête réelle, anti-rejeu compris.
    let preuves: Vec<String> = (0..31 * 20_000).map(|_| lien.prouver(&r(), T)).collect();
    let (rejeu, mut suite) = (AntiRejeu::new(30), preuves.iter());
    mesurer("admettre une requête complète, 100 o", 20_000, || {
        black_box(t.admettre(&ctx, j, suite.next().unwrap(), &r(), &rejeu, T, &mut b).unwrap());
    });
    mesurer("vérifier une preuve", 20_000, || {
        black_box(lien.verifier(&p, &r(), T, 30).unwrap());
    });
    mesurer("établir un lien (à la connexion)", 200, || {
        black_box(CleLien::etablir(nav.cle_publique()).unwrap());
    });
}
