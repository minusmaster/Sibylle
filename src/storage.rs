//! Métadonnées locales. Le mot de passe maître n'entre jamais dans ce module.

use crate::crypto::{self, Kdf, Master, Rules, Sealed, Secret};
use crate::key::{KeyRing, KeySecret};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Kind {
    Derived { rules: Rules, counter: u32 },
    Static(Sealed),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub login: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Dernière copie, en secondes Unix (tri « récents »).
    #[serde(default)]
    pub last_used: u64,
    /// Une clé de sécurité est exigée en plus du mot de passe maître.
    #[serde(default)]
    pub key: bool,
    pub kdf: Kdf,
    pub kind: Kind,
}

impl Profile {
    /// Le secret de clé n'est pris en compte que si le profil l'exige.
    pub fn reveal(&self, password: &str, key: Option<&KeySecret>) -> Result<Secret, String> {
        let master = self.master(password, key)?;
        match &self.kind {
            Kind::Derived { rules, counter } => {
                crypto::derive(master, &self.name, &self.login, *counter, rules, &self.kdf)
            }
            Kind::Static(sealed) => crypto::open(master, sealed, &self.kdf),
        }
    }

    pub fn master<'a>(&self, password: &'a str, key: Option<&'a KeySecret>) -> Result<Master<'a>, String> {
        match (self.key, key) {
            (false, _) => Ok(Master { password, key: &[] }),
            (true, Some(key)) => Ok(Master { password, key: &**key }),
            (true, None) => Err("Ce site exige la clé de sécurité".into()),
        }
    }

    /// Rang de recherche (petit = meilleur), ou None. Chaque mot doit correspondre,
    /// en sous-chaîne ou, à défaut, lettres dans l'ordre (« gthb » trouve « github »).
    pub fn matches(&self, query: &str) -> Option<usize> {
        let text = format!("{} {} {}", self.name, self.login, self.tags.join(" ")).to_lowercase();
        query.to_lowercase().split_whitespace().try_fold(0, |rank, word| {
            if let Some(pos) = text.find(word) {
                return Some(rank + pos);
            }
            let mut chars = text.chars();
            word.chars().all(|w| chars.any(|c| c == w)).then_some(rank + 1000)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub clipboard_seconds: u32,
    /// Inactivité avant effacement du mot de passe maître saisi.
    pub idle_seconds: u32,
    pub sort_recent: bool,
    /// Valeurs des nouveaux profils et du mode rapide.
    pub kdf: Kdf,
    pub rules: Rules,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            clipboard_seconds: 15,
            idle_seconds: 60,
            sort_recent: false,
            kdf: Kdf::default(),
            rules: Rules::default(),
        }
    }
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store { dir }
    }

    pub fn load_profiles(&self) -> Result<Vec<Profile>, String> {
        read(&self.dir.join("profiles.json"))
    }

    pub fn save_profiles(&self, profiles: &[Profile]) -> Result<(), String> {
        write(&self.dir, "profiles.json", &profiles)
    }

    pub fn load_keys(&self) -> Result<Option<KeyRing>, String> {
        read(&self.dir.join("keys.json"))
    }

    pub fn save_keys(&self, keys: &KeyRing) -> Result<(), String> {
        write(&self.dir, "keys.json", keys)
    }

    pub fn load_config(&self) -> Result<Config, String> {
        let config: Config = read(&self.dir.join("config.json"))?;
        config.kdf.validate()?;
        config.rules.validate()?;
        if config.clipboard_seconds == 0 || config.idle_seconds == 0 {
            return Err("config.json : les délais doivent être supérieurs à 0".into());
        }
        Ok(config)
    }

    pub fn save_config(&self, config: &Config) -> Result<(), String> {
        write(&self.dir, "config.json", config)
    }
}

/// Fichier absent = valeur par défaut ; fichier illisible = erreur, jamais écrasé en silence.
fn read<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{} : {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{} : {e}", path.display())),
    }
}

/// Écriture atomique (fichier temporaire, fsync, renommage), droits 0600.
fn write<T: Serialize + ?Sized>(dir: &Path, name: &str, value: &T) -> Result<(), String> {
    let path = dir.join(name);
    let run = || -> std::io::Result<()> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // Un lien symbolique (dotfiles) est suivi, pas remplacé.
        let target = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let tmp = target.with_extension("json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        fs::rename(&tmp, &target)?;
        File::open(target.parent().unwrap_or(dir))?.sync_all()
    };
    run().map_err(|e| format!("{} : {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn profile(name: &str, kind: Kind) -> Profile {
        let kdf = Kdf { memory_kib: 8, iterations: 1, parallelism: 1 };
        Profile {
            name: name.into(),
            login: "franck".into(),
            tags: vec!["perso".into()],
            last_used: 0,
            key: false,
            kdf,
            kind,
        }
    }

    fn temp_store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("sibylle-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    #[test]
    fn round_trip_private_and_without_secrets() {
        let store = temp_store("rt");
        assert!(store.load_profiles().unwrap().is_empty());
        let derived = profile("GitHub", Kind::Derived { rules: Rules::default(), counter: 3 });
        let sealed =
            crypto::seal(Master { password: "maitre-secret", key: &[] }, "wifi-tres-secret", &derived.kdf).unwrap();
        let list = vec![derived, profile("Wifi", Kind::Static(sealed))];
        store.save_profiles(&list).unwrap();
        assert_eq!(store.load_profiles().unwrap(), list);
        assert_eq!(*list[1].reveal("maitre-secret", None).unwrap(), "wifi-tres-secret");
        let path = store.dir.join("profiles.json");
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("maitre-secret") && !text.contains("wifi-tres-secret"));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(&store.dir).unwrap();
    }

    #[test]
    fn key_requirement() {
        let old = r#"{"name":"a","login":"b","kdf":{"memory_kib":8,"iterations":1,"parallelism":1},
            "kind":{"type":"derived","rules":{"length":20,"lower":true,"upper":true,"digits":true,"symbols":""},"counter":1}}"#;
        let mut p: Profile = serde_json::from_str(old).unwrap();
        assert!(!p.key, "un profil d'avant les clés n'en exige pas");
        let secret = KeySecret::new([7; 16]);
        let without = p.reveal("m", None).unwrap();
        assert_eq!(*without, *p.reveal("m", Some(&secret)).unwrap());
        p.key = true;
        assert!(p.reveal("m", None).is_err());
        assert_ne!(*without, *p.reveal("m", Some(&secret)).unwrap());
    }

    #[test]
    fn damaged_file_is_an_error() {
        let store = temp_store("bad");
        fs::create_dir_all(&store.dir).unwrap();
        fs::write(store.dir.join("profiles.json"), "[{").unwrap();
        assert!(store.load_profiles().is_err());
        fs::write(store.dir.join("config.json"), r#"{"idle_seconds":0}"#).unwrap();
        assert!(store.load_config().is_err());
        fs::write(store.dir.join("config.json"), r#"{"clipboard_seconds":30}"#).unwrap();
        assert_eq!(store.load_config().unwrap().clipboard_seconds, 30);
        fs::remove_dir_all(&store.dir).unwrap();
    }

    #[test]
    fn fuzzy_search() {
        let p = profile("GitHub", Kind::Derived { rules: Rules::default(), counter: 1 });
        assert_eq!(p.matches(""), Some(0));
        assert!(p.matches("hub").unwrap() < p.matches("gthb").unwrap());
        assert!(p.matches("git perso").is_some());
        assert!(p.matches("gitlab").is_none());
    }
}
