//! Secret de clé : 16 octets aléatoires mêlés au mot de passe maître. Chaque clé
//! de sécurité enregistrée permet de le retrouver, le code de secours aussi.

use crate::fido;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type KeySecret = Zeroizing<[u8; 16]>;

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRing {
    salt: [u8; 32],
    /// Empreinte du secret, pour reconnaître un code de secours étranger. Sans risque :
    /// 128 bits aléatoires ne se devinent pas, et elle ne dit rien du mot de passe maître.
    check: [u8; 8],
    keys: Vec<Enrolled>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Enrolled {
    id: Vec<u8>,
    /// Secret masqué par la réponse de cette clé.
    wrapped: [u8; 16],
}

fn digest<const N: usize>(label: &str, secret: &KeySecret) -> [u8; N] {
    let hash = Sha256::new().chain_update(label).chain_update(**secret).finalize();
    std::array::from_fn(|i| hash[i])
}

/// Masque ou démasque (XOR) le secret avec la réponse de la clé.
fn mask(data: &[u8; 16], hmac: &[u8; 32]) -> KeySecret {
    let mut out = Zeroizing::new([0u8; 16]);
    Hkdf::<Sha256>::new(None, hmac).expand(b"sibylle/v1/key", out.as_mut()).expect("16 octets < limite HKDF");
    out.iter_mut().zip(data).for_each(|(o, d)| *o ^= d);
    out
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|e| format!("Aléa système indisponible : {e}"))?;
    Ok(out)
}

impl KeyRing {
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Attend un toucher de l'une des clés enregistrées.
    pub fn unlock(&self) -> Result<KeySecret, String> {
        let ids: Vec<&[u8]> = self.keys.iter().map(|k| k.id.as_slice()).collect();
        let (i, hmac) = fido::hmac(&ids, &self.salt)?;
        self.verify(mask(&self.keys[i].wrapped, &hmac))
    }

    pub fn verify(&self, secret: KeySecret) -> Result<KeySecret, String> {
        if digest("sibylle/v1/check", &secret) != self.check {
            return Err("Ce secret n'est pas celui de cette installation de Sibylle.".into());
        }
        Ok(secret)
    }
}

/// Enregistre la clé branchée (deux touchers). `secret` vient du code de secours ;
/// sans lui, un nouveau secret est créé.
pub fn enroll(ring: Option<KeyRing>, secret: Option<KeySecret>, pin: &str) -> Result<(KeyRing, KeySecret), String> {
    let secret = match secret {
        Some(secret) => secret,
        None if ring.is_some() => return Err("Le code de secours est nécessaire pour ajouter une clé.".into()),
        None => Zeroizing::new(random()?),
    };
    let mut ring = match ring {
        Some(ring) => ring,
        None => KeyRing { salt: random()?, check: digest("sibylle/v1/check", &secret), keys: Vec::new() },
    };
    let secret = ring.verify(secret)?;
    let id = fido::register(pin)?;
    let (_, hmac) = fido::hmac(&[&id], &ring.salt)?;
    ring.keys.push(Enrolled { id, wrapped: *mask(&secret, &hmac) });
    Ok((ring, secret))
}

/// Base32 de Crockford : ni I, ni L, ni O, ni U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Code de secours : secret + 4 octets de contrôle, en 8 groupes de 4 caractères.
pub fn to_code(secret: &KeySecret) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 20]);
    bytes[..16].copy_from_slice(&**secret);
    bytes[16..].copy_from_slice(&digest::<4>("sibylle/v1/code", secret));
    let mut out = Zeroizing::new(String::with_capacity(40));
    for i in 0..32 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let value = (0..5).fold(0, |v, b| (v << 1) | (bytes[(i * 5 + b) / 8] >> (7 - (i * 5 + b) % 8) & 1));
        out.push(ALPHABET[value as usize] as char);
    }
    out
}

pub fn from_code(code: &str) -> Result<KeySecret, String> {
    let error = || "Code de secours incorrect : vérifie chaque caractère.".to_string();
    let mut bytes = Zeroizing::new([0u8; 20]);
    let mut count = 0;
    for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let value = ALPHABET.iter().position(|a| *a as char == c).ok_or_else(error)?;
        if count == 32 {
            return Err(error());
        }
        for b in 0..5 {
            let bit = count * 5 + b;
            bytes[bit / 8] |= ((value >> (4 - b) & 1) as u8) << (7 - bit % 8);
        }
        count += 1;
    }
    let mut secret = Zeroizing::new([0u8; 16]);
    secret.copy_from_slice(&bytes[..16]);
    if count != 32 || digest::<4>("sibylle/v1/code", &secret) != bytes[16..] {
        return Err(error());
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code() {
        for seed in 0..=255u8 {
            let secret = Zeroizing::new(std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 17)));
            let code = to_code(&secret);
            assert_eq!(code.len(), 39);
            assert_eq!(*from_code(&code).unwrap(), *secret);
            assert_eq!(
                *from_code(&code.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l")).unwrap(),
                *secret
            );
            // Une seule faute de frappe est toujours signalée.
            let wrong = if code.starts_with('A') { "B" } else { "A" };
            assert!(from_code(&format!("{wrong}{}", &code[1..])).is_err());
        }
        for bad in ["", "ABCD", "é", &"0".repeat(33)] {
            assert!(from_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn two_keys_share_one_secret() {
        let secret: KeySecret = Zeroizing::new([7; 16]);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let (wa, wb) = (*mask(&secret, &a), *mask(&secret, &b));
        assert_ne!(wa, wb);
        assert_eq!(*mask(&wa, &a), *secret);
        assert_eq!(*mask(&wb, &b), *secret);
        let ring = KeyRing { salt: [0; 32], check: digest("sibylle/v1/check", &secret), keys: Vec::new() };
        assert!(ring.verify(mask(&wa, &a)).is_ok());
        assert!(ring.verify(mask(&wa, &b)).is_err());
    }
}
