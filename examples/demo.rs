//! Démo, sessions fictives : `npm --prefix client run build`, puis
//! `cargo run --release --example demo`, puis http://localhost:8787
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B};
use obole::*;
use std::collections::HashMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server};

const DUREE: u64 = 3600;

fn heure() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn entete<'a>(r: &'a Request, nom: &'static str) -> Option<&'a str> {
    r.headers().iter().find(|h| h.field.equiv(nom)).map(|h| h.value.as_str())
}
fn h(nom: &str, valeur: &str) -> Header {
    Header::from_bytes(nom, valeur).unwrap()
}

struct Site {
    trousseau: Trousseau,
    contexte: Contexte,
    rejeu: AntiRejeu,
    /// Sessions déconnectées, gardées jusqu'à leur expiration.
    revoquees: HashMap<[u8; 16], u64>,
    tampon: Tampon,
}

impl Site {
    /// Cookie valide, non révoqué, et preuve de la clé du navigateur.
    fn session(&mut self, r: &Request, corps: &[u8]) -> Result<([u8; 16], u64, String), Refus> {
        let t = heure();
        let cookie = entete(r, "Cookie").and_then(|c| c.split("; ").find_map(|c| c.strip_prefix("__Host-obole="))).ok_or(Refus)?;
        let preuve = entete(r, "Obole-Preuve").ok_or(Refus)?;
        let requete = Requete::nouvelle(r.method().as_str(), r.url(), corps);
        let s = self.trousseau.admettre(&self.contexte, cookie, preuve, &requete, &self.rejeu, t, &mut self.tampon)?;
        if self.revoquees.contains_key(&s.id) {
            return Err(Refus);
        }
        Ok((s.id, s.expiration, String::from_utf8_lossy(s.donnees).into_owned()))
    }

    fn connexion(&mut self, corps: &[u8]) -> Result<(String, String), Refus> {
        // Un vrai site vérifie ici le mot de passe ou la passkey.
        let (lien, chiffre) = CleLien::etablir(&B.decode(corps).map_err(|_| Refus)?)?;
        let t = heure();
        let s = Session { id: Session::nouvel_id(), expiration: t + DUREE, lien: Some(lien), donnees: b"Camille" };
        let j = self.trousseau.sceller(&self.contexte, &s, t, &mut self.tampon).map_err(|_| Refus)?;
        Ok((format!("__Host-obole={j}; Path=/; Max-Age={DUREE}; Secure; HttpOnly; SameSite=Lax"), B.encode(chiffre)))
    }
}

fn main() {
    let serveur = Server::http("127.0.0.1:8787").expect("port 8787 libre");
    let mut site = Site {
        trousseau: Trousseau::generer(Reglages::default(), heure()).unwrap(),
        contexte: Contexte::nouveau("http://localhost:8787", "__Host-obole", "demo"),
        rejeu: AntiRejeu::new(30),
        revoquees: HashMap::new(),
        tampon: Tampon::new(),
    };
    println!("http://localhost:8787");
    let dossier = concat!(env!("CARGO_MANIFEST_DIR"), "/client/");
    for mut r in serveur.incoming_requests() {
        let t = heure();
        if let Err(e) = site.trousseau.avancer(t) {
            eprintln!("{e}");
        }
        site.revoquees.retain(|_, fin| *fin > t);
        let mut corps = vec![];
        if r.as_reader().take(1 << 16).read_to_end(&mut corps).is_err() {
            continue;
        }
        let fichier = |chemin: &str, genre: &str| match std::fs::read(format!("{dossier}{chemin}")) {
            Ok(o) => Response::from_data(o).with_header(h("Content-Type", genre)),
            Err(_) => Response::from_string("lancer d'abord : npm run build").with_status_code(404),
        };
        let texte = |t: &str| Response::from_string(t).with_header(h("Content-Type", "text/plain; charset=utf-8"));
        let refus = || texte("Refusé").with_status_code(401);
        let rep = match (r.method(), r.url().trim_end_matches('?')) {
            (Method::Get, "/") => fichier("demo.html", "text/html; charset=utf-8"),
            (Method::Get, "/demo.js") => fichier("dist/demo.js", "text/javascript"),
            (Method::Get, "/sw.js") => fichier("dist/sw.js", "text/javascript"),
            (_, "/ancien") => texte("").with_status_code(307).with_header(h("Location", "/moi")),
            (Method::Post, "/connexion") => match site.connexion(&corps) {
                Ok((cookie, chiffre)) => texte(&chiffre).with_header(h("Set-Cookie", &cookie)),
                Err(_) => refus(),
            },
            (Method::Get | Method::Post, "/moi") => match site.session(&r, &corps) {
                Ok((_, _, nom)) => texte(&format!("Bonjour {nom}")),
                Err(_) => refus(),
            },
            (Method::Post, "/sortie") => match site.session(&r, &corps) {
                Ok((id, fin, _)) => {
                    site.revoquees.insert(id, fin);
                    texte("À bientôt").with_header(h("Set-Cookie", "__Host-obole=; Path=/; Max-Age=0; Secure"))
                }
                Err(_) => refus(),
            },
            _ => texte("Introuvable").with_status_code(404),
        };
        let _ = r.respond(rep.with_header(h("Cache-Control", "no-store")));
    }
}
