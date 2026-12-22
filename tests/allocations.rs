//! Sceller, ouvrir et vérifier n'allouent rien.
use mercure::xwing::Identite;
use obole::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Compteur;
static N: AtomicUsize = AtomicUsize::new(0);
// SAFETY : délègue tout à System.
unsafe impl GlobalAlloc for Compteur {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        N.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Compteur = Compteur;

#[test]
fn chemin_rapide_sans_allocation() {
    let t = Trousseau::generer(Reglages::default(), 1_800_000_000).unwrap();
    let c = Contexte::nouveau("https://exemple.fr", "session", "web");
    let (l, _) = CleLien::etablir(Identite::generer().cle_publique()).unwrap();
    let p = l.prouver(&Requete::nouvelle("GET", "/", b""), 1_800_000_000);
    let (mut a, mut b) = (Tampon::new(), Tampon::new());
    let avant = N.load(Relaxed);
    for _ in 0..100 {
        let s = Session { id: [1; 16], expiration: 1_800_000_060, lien: Some(l.clone()), donnees: b"x" };
        let j = t.sceller(&c, &s, 1_800_000_000, &mut a).unwrap();
        let s = t.ouvrir(&c, j, 1_800_000_000, &mut b).unwrap();
        s.lien.unwrap().verifier(&p, &Requete::nouvelle("GET", "/", b""), 1_800_000_000, 30).unwrap();
    }
    assert_eq!(N.load(Relaxed) - avant, 0);
}
