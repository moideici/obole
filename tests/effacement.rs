//! Aucun bloc rendu au système ne contient un maillon de la chaîne.
use mercure::{format::{self, Ouverture}, xwing::Identite};
use obole::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::Relaxed};

struct Fouille;
static ARME: AtomicBool = AtomicBool::new(false);
static TROUVES: AtomicUsize = AtomicUsize::new(0);
static SECRET: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];

// SAFETY : délègue tout à System ; ne lit qu'un bloc encore alloué, dans ses bornes.
unsafe impl GlobalAlloc for Fouille {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // À zéro : la fouille ne lit jamais d'octet non initialisé.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARME.load(Relaxed) && l.size() >= 32 {
            let bloc = unsafe { std::slice::from_raw_parts(p, l.size()) };
            if bloc.windows(32).any(|f| f.iter().zip(&SECRET).all(|(a, b)| *a == b.load(Relaxed))) {
                TROUVES.fetch_add(1, Relaxed);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Fouille = Fouille;

/// Cherche le `n`-ième maillon du trousseau, lu dans un export.
fn viser(t: &Trousseau, n: usize) {
    ARME.store(false, Relaxed);
    let moi = Identite::generer();
    let e = t.exporter(&[*moi.cle_publique()]).unwrap();
    let clair = format::dechiffrer(&e, Ouverture::Identites(&[moi])).unwrap();
    for (s, o) in SECRET.iter().zip(&clair[28 + 48 * n + 16..]) {
        s.store(*o, Relaxed);
    }
    drop(clair);
    ARME.store(true, Relaxed);
}

#[test]
fn maillons_effaces() {
    let r = Reglages { periode: 10, fenetre: 3 };
    // Témoin : un secret rendu sans effacement est bien vu.
    let t = Trousseau::generer(r, 1000).unwrap();
    viser(&t, 0);
    drop(SECRET.iter().map(|o| o.load(Relaxed)).collect::<Vec<u8>>());
    assert!(TROUVES.swap(0, Relaxed) > 0);
    drop(t);
    assert_eq!(TROUVES.swap(0, Relaxed), 0, "destruction du trousseau");

    for vise in 0..3 {
        let mut t = Trousseau::generer(r, 1000).unwrap();
        for e in [102, 104] {
            t.renouveler(e).unwrap();
        }
        viser(&t, vise);
        for e in [106, 108, 110, 112] {
            t.renouveler(e).unwrap(); // agrandit la liste
        }
        for e in 101..=120 {
            t.avancer(e * 10).unwrap(); // retire les segments un à un
        }
        drop(t);
        assert_eq!(TROUVES.swap(0, Relaxed), 0, "maillon {vise}");
    }
}
