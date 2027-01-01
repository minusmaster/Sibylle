//! Dérivation déterministe et chiffrement sans oracle.
//!
//! Aucune fonction ne sait si le mot de passe maître est « bon » : toute saisie
//! donne une sortie conforme aux règles du profil.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
/// Tous les symboles ASCII imprimables, espace compris (secrets statiques).
const ALL_SYMBOLS: &str = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
pub const DEFAULT_SYMBOLS: &str = "!#$%&*+-=?@_";
pub const MIN_LENGTH: usize = 4;
pub const MAX_LENGTH: usize = 128;

pub type Secret = Zeroizing<String>;

/// Ce que l'utilisateur fournit : mot de passe maître et, au choix, secret de clé (sinon vide).
#[derive(Clone, Copy)]
pub struct Master<'a> {
    pub password: &'a str,
    pub key: &'a [u8],
}

/// Paramètres Argon2id, copiés dans chaque profil : les changer change la sortie.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Kdf {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Kdf {
    /// Second choix recommandé par la RFC 9106 (64 Mio, 3 passes, 4 voies).
    fn default() -> Self {
        Kdf { memory_kib: 65536, iterations: 3, parallelism: 4 }
    }
}

impl Kdf {
    fn params(&self) -> Result<Params, String> {
        // Plafond de 4 Gio : un fichier modifié ne doit pas épuiser la mémoire.
        if self.memory_kib > 4 * 1024 * 1024 || self.iterations > 1000 || self.parallelism > 64 {
            return Err("Paramètres Argon2id trop élevés".into());
        }
        Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|e| format!("Paramètres Argon2id invalides : {e}"))
    }

    pub fn validate(&self) -> Result<(), String> {
        self.params().map(drop)
    }

    fn derive(&self, master: Master, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let mut key = Zeroizing::new([0u8; 32]);
        // Paramètre « secret » (K) d'Argon2 : vide, il ne change rien au résultat.
        Argon2::new_with_secret(master.key, Algorithm::Argon2id, Version::V0x13, self.params()?)
            .map_err(|e| format!("Argon2id : {e}"))?
            .hash_password_into(master.password.as_bytes(), salt, key.as_mut())
            .map_err(|e| format!("Argon2id : {e}"))?;
        Ok(key)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rules {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    /// Symboles autorisés ; vide = aucun.
    pub symbols: String,
}

impl Default for Rules {
    fn default() -> Self {
        Rules { length: 20, lower: true, upper: true, digits: true, symbols: DEFAULT_SYMBOLS.into() }
    }
}

impl Rules {
    fn classes(&self) -> Vec<&str> {
        [
            (self.lower, LOWER),
            (self.upper, UPPER),
            (self.digits, DIGITS),
            (!self.symbols.is_empty(), self.symbols.as_str()),
        ]
        .into_iter()
        .filter_map(|(on, class)| on.then_some(class))
        .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_LENGTH..=MAX_LENGTH).contains(&self.length) {
            return Err(format!("Longueur attendue : {MIN_LENGTH} à {MAX_LENGTH}"));
        }
        self.validate_alphabet()
    }

    fn validate_alphabet(&self) -> Result<(), String> {
        if self.classes().is_empty() {
            return Err("Choisis au moins une classe de caractères".into());
        }
        let s = self.symbols.as_bytes();
        if s.iter().enumerate().any(|(i, c)| !ALL_SYMBOLS.as_bytes().contains(c) || s[..i].contains(c)) {
            return Err("Symboles : ASCII uniquement, sans lettre, chiffre ni doublon".into());
        }
        Ok(())
    }

    fn alphabet(&self) -> Vec<u8> {
        self.classes().concat().into_bytes()
    }

    /// Chaque classe autorisée est-elle présente ?
    fn covers(&self, text: &[u8]) -> bool {
        self.classes().iter().all(|class| text.iter().any(|c| class.as_bytes().contains(c)))
    }

    /// Plus petit jeu de classes qui contient `secret`.
    fn describing(secret: &str) -> Result<Self, String> {
        if secret.is_empty() || secret.len() > MAX_LENGTH || !secret.bytes().all(|c| (b' '..=b'~').contains(&c)) {
            return Err(format!("Secret attendu : 1 à {MAX_LENGTH} caractères ASCII, sans accent"));
        }
        let has = |class: &str| secret.chars().any(|c| class.contains(c));
        Ok(Rules {
            length: secret.len(),
            lower: has(LOWER),
            upper: has(UPPER),
            digits: has(DIGITS),
            symbols: if has(ALL_SYMBOLS) { ALL_SYMBOLS.into() } else { String::new() },
        })
    }
}

/// Secret statique chiffré sans tag d'authentification : un tag permettrait de
/// tester hors ligne chaque mot de passe maître contre le fichier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sealed {
    pub rules: Rules,
    pub salt: [u8; 16],
    pub data: String,
}

/// Flux HKDF-SHA256 (extensions successives, numérotées par bloc).
struct Stream {
    hkdf: Hkdf<Sha256>,
    info: Vec<u8>,
    block: Zeroizing<[u8; 32]>,
    counter: u32,
    pos: usize,
}

impl Stream {
    fn new(key: &[u8; 32], info: Vec<u8>) -> Self {
        let hkdf = Hkdf::from_prk(key).expect("clé de 32 octets");
        Stream { hkdf, info, block: Zeroizing::new([0; 32]), counter: 0, pos: 32 }
    }

    fn byte(&mut self) -> u8 {
        if self.pos == self.block.len() {
            self.hkdf
                .expand_multi_info(&[&self.info, &self.counter.to_be_bytes()], self.block.as_mut())
                .expect("32 octets < limite HKDF");
            self.counter += 1;
            self.pos = 0;
        }
        self.pos += 1;
        self.block[self.pos - 1]
    }

    /// Entier uniforme dans 0..n (n <= 256), par rejet pour éviter le biais du modulo.
    fn below(&mut self, n: usize) -> usize {
        let limit = 256 - 256 % n;
        loop {
            let b = self.byte() as usize;
            if b < limit {
                return b % n;
            }
        }
    }
}

/// Concatène des champs préfixés par leur longueur : ("ab","c") != ("a","bc").
fn encode(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend((f.len() as u32).to_be_bytes());
        out.extend(*f);
    }
    out
}

fn into_secret(mut bytes: Zeroizing<Vec<u8>>) -> Secret {
    Zeroizing::new(String::from_utf8(std::mem::take(&mut *bytes)).expect("alphabet ASCII"))
}

/// Mot de passe reproductible pour (site, login, compteur, règles, maître).
/// Le site ignore la casse et les espaces autour ; le login respecte la casse.
pub fn derive(
    master: Master,
    site: &str,
    login: &str,
    counter: u32,
    rules: &Rules,
    kdf: &Kdf,
) -> Result<Secret, String> {
    rules.validate()?;
    let site = site.trim().to_lowercase();
    let salt =
        Sha256::digest(encode(&[b"sibylle/v1/site", site.as_bytes(), login.trim().as_bytes(), &counter.to_be_bytes()]));
    let key = kdf.derive(master, &salt)?;
    let alphabet = rules.alphabet();
    let info = encode(&[b"sibylle/v1/password", &(rules.length as u32).to_be_bytes(), &alphabet]);
    let mut stream = Stream::new(&key, info);
    // Tirage entier recommencé tant qu'une classe manque : uniforme sur les sorties valides.
    let mut out = Zeroizing::new(vec![0u8; rules.length]);
    loop {
        for c in out.iter_mut() {
            *c = alphabet[stream.below(alphabet.len())];
        }
        if rules.covers(&out) {
            return Ok(into_secret(out));
        }
    }
}

/// Décale chaque caractère dans l'alphabet, puis recommence jusqu'à retomber sur
/// un texte qui contient toutes les classes. C'est une bijection sur les textes
/// valides : un mauvais maître donne donc toujours un texte valide.
fn shift(master: Master, sealed: &Sealed, text: &str, forward: bool, kdf: &Kdf) -> Result<Secret, String> {
    let alphabet = sealed.rules.alphabet();
    let n = alphabet.len();
    let invalid = || "Secret statique illisible dans le fichier".to_string();
    let mut idx = Zeroizing::new(Vec::with_capacity(text.len()));
    for c in text.bytes() {
        idx.push(alphabet.iter().position(|a| *a == c).ok_or_else(invalid)?);
    }
    // Garantit aussi la fin de la boucle : l'orbite repasse par le texte de départ.
    if text.is_empty() || !sealed.rules.covers(text.as_bytes()) {
        return Err(invalid());
    }
    let key = kdf.derive(master, &sealed.salt)?;
    let mut stream = Stream::new(&key, encode(&[b"sibylle/v1/static", &alphabet]));
    let mut pad = Zeroizing::new(Vec::with_capacity(text.len()));
    for _ in 0..text.len() {
        let p = stream.below(n);
        pad.push(if forward { p } else { (n - p) % n });
    }
    let mut out = Zeroizing::new(vec![0u8; text.len()]);
    loop {
        for ((i, p), c) in idx.iter_mut().zip(pad.iter()).zip(out.iter_mut()) {
            *i = (*i + p) % n;
            *c = alphabet[*i];
        }
        if sealed.rules.covers(&out) {
            return Ok(into_secret(out));
        }
    }
}

pub fn seal(master: Master, secret: &str, kdf: &Kdf) -> Result<Sealed, String> {
    let mut sealed = Sealed { rules: Rules::describing(secret)?, salt: [0; 16], data: String::new() };
    loop {
        getrandom::fill(&mut sealed.salt).map_err(|e| format!("Aléa système indisponible : {e}"))?;
        let mut data = shift(master, &sealed, secret, true, kdf)?;
        // Un décalage nul écrirait le secret en clair : on retire un sel.
        if *data != secret {
            sealed.data = std::mem::take(&mut *data);
            return Ok(sealed);
        }
        data.zeroize();
    }
}

/// Ne signale jamais un mauvais mot de passe maître. Une erreur ne dépend que du
/// fichier (contenu abîmé, paramètres invalides), jamais de la saisie.
pub fn open(master: Master, sealed: &Sealed, kdf: &Kdf) -> Result<Secret, String> {
    sealed.rules.validate_alphabet()?;
    shift(master, sealed, &sealed.data, false, kdf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Sans clé de sécurité, comme la plupart des appels ci-dessous.
    fn m(password: &str) -> Master<'_> {
        Master { password, key: &[] }
    }

    /// Paramètres minimaux : les tests portent sur la logique, pas sur le coût.
    const FAST: Kdf = Kdf { memory_kib: 8, iterations: 1, parallelism: 1 };

    fn gen(master: &str, rules: &Rules) -> String {
        derive(m(master), "github.com", "franck", 1, rules, &FAST).unwrap().to_string()
    }

    fn assert_format(out: &str, rules: &Rules) {
        assert_eq!(out.len(), rules.length);
        let alphabet = rules.alphabet();
        assert!(out.bytes().all(|c| alphabet.contains(&c)), "hors alphabet : {out}");
        assert!(rules.covers(out.as_bytes()), "classe absente : {out}");
    }

    #[test]
    fn deterministic() {
        let r = Rules::default();
        assert_eq!(gen("maître", &r), gen("maître", &r));
        assert_eq!(
            *derive(m("m"), " GitHub.com ", "a", 1, &r, &FAST).unwrap(),
            *derive(m("m"), "github.com", "a ", 1, &r, &FAST).unwrap()
        );
    }

    /// Valeur recalculée par une implémentation Python indépendante : si ce test casse, tous les mots de passe des utilisateurs changent.
    #[test]
    fn golden_vector() {
        let out = derive(m("correct horse"), "example.org", "alice", 1, &Rules::default(), &Kdf::default()).unwrap();
        assert_eq!(*out, "IYHXYt%-V1A7#7QnyUJ&");
    }

    /// Même vérification, avec un secret de clé (paramètre K d'Argon2).
    #[test]
    fn golden_vector_with_key() {
        let master = Master { password: "correct horse", key: &[7; 16] };
        let out = derive(master, "example.org", "alice", 1, &Rules::default(), &Kdf::default()).unwrap();
        assert_eq!(*out, "4Nc8nSf5#=$88QBmjmn=");
    }

    #[test]
    fn key_is_needed_but_never_reported() {
        let with = Master { password: "bon", key: &[7; 16] };
        let sealed = seal(with, "monwifi1", &FAST).unwrap();
        assert_eq!(*open(with, &sealed, &FAST).unwrap(), "monwifi1");
        for key in [&[][..], &[8; 16]] {
            let out = open(Master { password: "bon", key }, &sealed, &FAST).unwrap();
            assert_ne!(*out, "monwifi1");
            assert_format(&out, &sealed.rules);
        }
    }

    #[test]
    fn avalanche() {
        let r = Rules { length: 64, ..Rules::default() };
        let base = gen("motdepasse0", &r);
        for i in 1..50 {
            let other = gen(&format!("motdepasse{i}"), &r);
            assert_format(&other, &r);
            let same = base.bytes().zip(other.bytes()).filter(|(a, b)| a == b).count();
            assert!(same < 10, "{same} positions communes sur 64");
        }
    }

    #[test]
    fn every_input_matters() {
        let r = Rules::default();
        let d = |s, l, c, r: &Rules, k: &Kdf| derive(m("m"), s, l, c, r, k).unwrap().to_string();
        let all = [
            d("ab", "c", 1, &r, &FAST),
            d("a", "bc", 1, &r, &FAST),
            d("ab", "C", 1, &r, &FAST),
            d("ab", "c", 2, &r, &FAST),
            d("ab", "c", 1, &Rules { digits: false, ..r.clone() }, &FAST),
            d("ab", "c", 1, &r, &Kdf { iterations: 2, ..FAST }),
        ];
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), all.len());
    }

    #[test]
    fn strict_format() {
        for bits in 1..16u8 {
            for length in [4, 5, 8, 20, 128] {
                let rules = Rules {
                    length,
                    lower: bits & 1 != 0,
                    upper: bits & 2 != 0,
                    digits: bits & 4 != 0,
                    symbols: if bits & 8 != 0 { "!-".into() } else { String::new() },
                };
                for m in 0..20 {
                    assert_format(&gen(&m.to_string(), &rules), &rules);
                }
            }
        }
    }

    #[test]
    fn invalid_rules_rejected() {
        let r = Rules::default();
        let none = Rules { lower: false, upper: false, digits: false, symbols: String::new(), ..r.clone() };
        assert!(none.validate().is_err());
        for symbols in ["é", "a", "!!", "1"] {
            assert!(Rules { symbols: symbols.into(), ..r.clone() }.validate().is_err(), "{symbols}");
        }
        for length in [3, 129] {
            assert!(Rules { length, ..r.clone() }.validate().is_err());
        }
        assert!(Kdf { memory_kib: u32::MAX, ..FAST }.validate().is_err());
    }

    #[test]
    fn uniform_characters() {
        let r = Rules { length: 128, lower: false, upper: false, digits: true, symbols: String::new() };
        let mut count = [0u32; 10];
        for m in 0..200 {
            gen(&m.to_string(), &r).bytes().for_each(|c| count[(c - b'0') as usize] += 1);
        }
        assert!(count.iter().all(|c| (2300..2820).contains(c)), "{count:?}");
    }

    #[test]
    fn static_round_trip() {
        for secret in ["1", "4821", "monwifi1", "aB3!", "Phrase avec espaces 42 ~", &"x".repeat(128)] {
            let sealed = seal(m("bon"), secret, &FAST).unwrap();
            assert_ne!(sealed.data, secret);
            assert_eq!(*open(m("bon"), &sealed, &FAST).unwrap(), secret);
        }
        for bad in ["", "clé", "a\nb", &"x".repeat(129)] {
            assert!(seal(m("bon"), bad, &FAST).is_err());
        }
    }

    /// Un mauvais maître : jamais d'erreur, même longueur, mêmes classes, résultat stable.
    #[test]
    fn wrong_master_is_indistinguishable() {
        for secret in ["4821", "monwifi1", "aB3!", "Freebox-A1b2 C3d4"] {
            let sealed = seal(m("bon"), secret, &FAST).unwrap();
            let mut seen = HashSet::new();
            for i in 0..300 {
                let master = format!("mauvais{i}");
                let out = open(m(&master), &sealed, &FAST).expect("aucune erreur permise");
                assert_format(&out, &sealed.rules);
                assert_eq!(*out, *open(m(&master), &sealed, &FAST).unwrap());
                seen.insert(out.to_string());
            }
            assert!(seen.len() > 280, "sorties trop répétitives : {}", seen.len());
        }
    }

    #[test]
    fn damaged_file_errors_whatever_the_master() {
        let mut sealed = seal(m("bon"), "4821", &FAST).unwrap();
        sealed.data = "48x1".into();
        assert_eq!(open(m("bon"), &sealed, &FAST).unwrap_err(), open(m("faux"), &sealed, &FAST).unwrap_err());
    }
}
