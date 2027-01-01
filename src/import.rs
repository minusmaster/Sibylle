//! Lecture des exports en clair d'autres gestionnaires : Enpass (JSON), Bitwarden
//! (JSON) et tout CSV avec en-têtes (KeePassXC, 1Password, navigateurs…).

use crate::crypto::{self, Kdf, Rules, Secret};
use crate::key::KeySecret;
use crate::storage::{Kind, Profile};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub login: String,
    tags: Vec<String>,
    password: Secret,
}

#[derive(Default)]
pub struct Parsed {
    pub entries: Vec<Entry>,
    /// Éléments sans mot de passe (cartes, notes…) ou à la corbeille.
    pub ignored: usize,
    /// Comptes repris dont le code à usage unique (2FA) est laissé de côté.
    pub totp: usize,
    /// Comptes repris dont une note ou un autre champ secret est laissé de côté.
    pub extras: usize,
}

impl Parsed {
    fn add(&mut self, name: &str, login: &str, url: &str, tags: Vec<String>, password: Secret) -> bool {
        let name = if name.trim().is_empty() { host(url) } else { name.trim() };
        if password.is_empty() || name.is_empty() {
            self.ignored += 1;
            return false;
        }
        self.entries.push(Entry { name: name.into(), login: login.trim().into(), tags, password });
        true
    }
}

impl Entry {
    /// Avec `password`, garde le mot de passe actuel, chiffré ; sans, Sibylle en calculera un
    /// nouveau. `with_key` : exiger la clé, dont `key` est alors le secret s'il faut chiffrer.
    pub fn to_profile(
        &self,
        password: Option<&str>,
        with_key: bool,
        key: Option<&KeySecret>,
        kdf: &Kdf,
        rules: &Rules,
    ) -> Result<Profile, String> {
        let mut profile = Profile {
            name: self.name.clone(),
            login: self.login.clone(),
            tags: self.tags.clone(),
            last_used: 0,
            key: with_key,
            kdf: kdf.clone(),
            kind: Kind::Derived { rules: rules.clone(), counter: 1 },
        };
        if let Some(password) = password {
            profile.kind = Kind::Static(crypto::seal(profile.master(password, key)?, &self.password, kdf)?);
        }
        Ok(profile)
    }
}

/// « https://www.exemple.fr:443/x » → « exemple.fr »
fn host(url: &str) -> &str {
    let rest = url.trim().split_once("://").map_or(url.trim(), |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("");
    host.strip_prefix("www.").unwrap_or(host)
}

pub fn parse(bytes: &[u8]) -> Result<Parsed, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Ce fichier n'est pas un texte UTF-8")?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let parsed = if text.starts_with('{') { parse_json(text)? } else { parse_csv(text)? };
    if parsed.entries.is_empty() {
        return Err("Aucun mot de passe trouvé dans ce fichier".into());
    }
    Ok(parsed)
}

#[derive(Deserialize)]
struct Head {
    encrypted: Option<bool>,
}

#[derive(Deserialize)]
struct Export<F, I> {
    folders: Option<Vec<F>>,
    items: Vec<I>,
}

#[derive(Deserialize)]
struct EnpassFolder {
    uuid: String,
    title: String,
}

#[derive(Deserialize)]
struct EnpassItem {
    title: String,
    trashed: Option<u8>,
    note: Option<Secret>,
    folders: Option<Vec<String>>,
    fields: Option<Vec<EnpassField>>,
}

#[derive(Deserialize)]
struct EnpassField {
    #[serde(rename = "type")]
    kind: String,
    value: Option<Secret>,
    deleted: Option<u8>,
    sensitive: Option<u8>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: Option<String>,
    name: String,
}

#[derive(Deserialize)]
struct BitwardenItem {
    /// Obligatoire : c'est ce qui distingue Bitwarden d'Enpass.
    #[serde(rename = "type")]
    _kind: u8,
    name: String,
    notes: Option<Secret>,
    #[serde(rename = "folderId")]
    folder: Option<String>,
    fields: Option<Vec<serde::de::IgnoredAny>>,
    login: Option<BitwardenLogin>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    username: Option<String>,
    password: Option<Secret>,
    totp: Option<Secret>,
}

fn filled(value: &Option<Secret>) -> bool {
    value.as_ref().is_some_and(|v| !v.trim().is_empty())
}

fn parse_json(text: &str) -> Result<Parsed, String> {
    if matches!(serde_json::from_str(text), Ok(Head { encrypted: Some(true) })) {
        return Err("Cet export est chiffré : exporte-le en JSON non chiffré".into());
    }
    let mut out = Parsed::default();
    if let Ok(export) = serde_json::from_str::<Export<BitwardenFolder, BitwardenItem>>(text) {
        let folders = export.folders.unwrap_or_default();
        for item in export.items {
            let Some(login) = item.login else {
                out.ignored += 1;
                continue;
            };
            let tag = folders.iter().find(|f| f.id.is_some() && f.id == item.folder).map(|f| f.name.clone());
            let totp = filled(&login.totp);
            let extra = filled(&item.notes) || item.fields.is_some_and(|f| !f.is_empty());
            let user = login.username.unwrap_or_default();
            if out.add(&item.name, &user, "", tag.into_iter().collect(), login.password.unwrap_or_default()) {
                out.totp += usize::from(totp);
                out.extras += usize::from(extra);
            }
        }
        return Ok(out);
    }
    // Le détail de l'erreur pourrait citer une valeur du fichier : on ne l'affiche pas.
    let export: Export<EnpassFolder, EnpassItem> = serde_json::from_str(text)
        .map_err(|_| "JSON non reconnu : seuls les exports Enpass et Bitwarden sont lus dans ce format")?;
    let folders = export.folders.unwrap_or_default();
    for item in export.items {
        if item.trashed.unwrap_or(0) != 0 {
            out.ignored += 1;
            continue;
        }
        let mut extra = filled(&item.note);
        let (mut user, mut email, mut url, mut password) = Default::default();
        let mut totp = false;
        for field in item.fields.unwrap_or_default() {
            if field.deleted.unwrap_or(0) != 0 || !filled(&field.value) {
                continue;
            }
            let slot: &mut Secret = match field.kind.as_str() {
                "username" => &mut user,
                "email" => &mut email,
                "url" => &mut url,
                "password" => &mut password,
                "totp" => {
                    totp = true;
                    continue;
                }
                _ => {
                    extra |= field.sensitive == Some(1);
                    continue;
                }
            };
            if slot.is_empty() {
                *slot = field.value.unwrap_or_default();
            } else {
                extra |= field.kind == "password";
            }
        }
        let ids = item.folders.unwrap_or_default();
        let tags = folders.iter().filter(|f| ids.contains(&f.uuid)).map(|f| f.title.clone()).collect();
        if out.add(&item.title, if user.is_empty() { &email } else { &user }, &url, tags, password) {
            out.totp += usize::from(totp);
            out.extras += usize::from(extra);
        }
    }
    Ok(out)
}

fn parse_csv(text: &str) -> Result<Parsed, String> {
    let first = text.lines().next().unwrap_or("");
    let separator = if first.contains(',') { ',' } else { ';' };
    let mut rows = csv_rows(text, separator)?.into_iter();
    let header: Vec<String> = rows.next().unwrap_or_default().iter().map(|h| h.trim().to_lowercase()).collect();
    // L'ordre des noms compte : le premier présent l'emporte.
    let column = |names: &[&str]| names.iter().find_map(|n| header.iter().position(|h| h == n));
    let name = column(&["title", "name"]);
    let user = column(&["username", "login_username", "login", "user name"]);
    let email = column(&["email"]);
    let password = column(&["password", "login_password"])
        .ok_or("Colonnes non reconnues : il faut au moins une colonne « password »")?;
    let url = column(&["url", "login_uri", "website", "web site"]);
    let tags = column(&["tags", "group", "grouping", "folder", "category"]);
    let totp = column(&["totp", "login_totp", "otpauth", "otpurl", "one-time password"]);
    let notes = column(&["notes", "note", "extra"]);
    if name.is_none() && url.is_none() {
        return Err("Colonnes non reconnues : il faut une colonne « title », « name » ou « url »".into());
    }
    let mut out = Parsed::default();
    for row in rows {
        let cell = |index: Option<usize>| index.and_then(|i| row.get(i)).map_or("", |c| c.trim());
        let user = if cell(user).is_empty() { cell(email) } else { cell(user) };
        let tags = cell(tags)
            .split([',', ';'])
            .map(|t| t.trim().trim_start_matches("Root").trim_start_matches('/').to_string())
            .filter(|t| !t.is_empty())
            .collect();
        // Le mot de passe est repris tel quel, espaces compris.
        let secret = row.get(password).cloned().unwrap_or_default();
        if out.add(cell(name), user, cell(url), tags, secret) {
            out.totp += usize::from(!cell(totp).is_empty());
            out.extras += usize::from(!cell(notes).is_empty());
        }
    }
    Ok(out)
}

/// RFC 4180 : champs entre guillemets, guillemets doublés, retours à la ligne dans un champ.
fn csv_rows(text: &str, separator: char) -> Result<Vec<Vec<Secret>>, String> {
    let mut rows = Vec::new();
    let mut row: Vec<Secret> = Vec::new();
    let mut cell = Zeroizing::new(String::new());
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' if quoted => quoted = false,
            '"' if cell.is_empty() => quoted = true,
            c if quoted => cell.push(c),
            '\r' if chars.peek() == Some(&'\n') => {}
            c if c == separator => row.push(std::mem::take(&mut cell)),
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            c => cell.push(c),
        }
    }
    if quoted {
        return Err("CSV incomplet : un guillemet n'est pas refermé".into());
    }
    row.push(cell);
    rows.push(row);
    rows.retain(|r| r.iter().any(|c| !c.is_empty()));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Kdf = Kdf { memory_kib: 8, iterations: 1, parallelism: 1 };

    fn summary(p: &Parsed) -> Vec<(&str, &str, &str, String)> {
        p.entries.iter().map(|e| (&*e.name, &*e.login, &**e.password, e.tags.join("|"))).collect()
    }

    #[test]
    fn enpass() {
        let p = parse(include_bytes!("../tools/exemples/enpass.json")).unwrap();
        assert_eq!(
            summary(&p),
            [
                ("GitHub", "franck", "Abc\"def-1", "Travail".into()),
                ("Impots", "moi@exemple.fr", "ancien mot", String::new()),
                ("Accentué", "a", "clé-secrète", String::new()),
            ]
        );
        assert_eq!((p.ignored, p.totp, p.extras), (2, 1, 1));
    }

    #[test]
    fn bitwarden() {
        let json = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Perso"}],"items":[
            {"type":1,"name":"Site","folderId":"f1","notes":null,"fields":[{"name":"x","value":"y","type":0}],
             "login":{"uris":[{"match":null,"uri":"https://site.fr"}],"username":"u","password":"p","totp":"abc"}},
            {"type":1,"name":"Sans","folderId":null,"login":{"username":null,"password":null,"totp":null}},
            {"type":2,"name":"Note","secureNote":{"type":0}}]}"#;
        let p = parse(json.as_bytes()).unwrap();
        assert_eq!(summary(&p), [("Site", "u", "p", "Perso".into())]);
        assert_eq!((p.ignored, p.totp, p.extras), (2, 1, 1));
        assert!(parse(br#"{"encrypted":true,"data":"x"}"#).err().unwrap().contains("chiffré"));
    }

    #[test]
    fn csv_variants() {
        let one = |text: &str| {
            let p = parse(text.as_bytes()).unwrap();
            let (n, l, s, t) = summary(&p).remove(0);
            format!("{n}/{l}/{s}/{t}")
        };
        // KeePassXC, Chrome, Firefox (sans nom), Bitwarden, point-virgule.
        assert_eq!(one("\u{feff}\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\r\n\"Root/Web\",\"A, B\",\"u\",\"p\"\"q\nr \",\"\",\"\"\r\n"), "A, B/u/p\"q\nr /Web");
        assert_eq!(one("name,url,username,password,note\nX,https://x.fr,u,p,n"), "X/u/p/");
        assert_eq!(
            one("\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://www.x.fr:8443/a\",\"u\",\"p\",\"\""),
            "x.fr/u/p/"
        );
        assert_eq!(one("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nF,,login,N,,,0,https://n.fr,u,p,"), "N/u/p/F");
        assert_eq!(one("type,name,url,email,username,password\nlogin,P,,e@x.fr,,p"), "P/e@x.fr/p/");
        assert_eq!(one("title;username;password\nT;u;p"), "T/u/p/");
    }

    #[test]
    fn unusable_files_are_refused() {
        for bad in ["", "{", "{\"items\":[]}", "a,b\n1,2", "password\nx", "title,password\n\"x,y", "title,password\nx,"]
        {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn conversion() {
        let p = parse(include_bytes!("../tools/exemples/enpass.json")).unwrap();
        let kept = p.entries[0].to_profile(Some("maitre"), false, None, &FAST, &Rules::default()).unwrap();
        assert_eq!(*kept.reveal("maitre", None).unwrap(), "Abc\"def-1");
        assert!(kept.reveal("faux", None).is_ok());
        // Un mot de passe accentué ne peut pas être conservé, mais le site peut être repris.
        assert!(p.entries[2].to_profile(Some("maitre"), false, None, &FAST, &Rules::default()).is_err());
        let new = p.entries[2].to_profile(None, false, None, &FAST, &Rules::default()).unwrap();
        assert!(matches!(new.kind, Kind::Derived { counter: 1, .. }));
    }
}
