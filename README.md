<img src="data/fr.omint.sibylle.svg" width="128" alt="">

# Sibylle

Gestionnaire de mots de passe déterministe pour Wayland, inspiré de Mistikee. Les mots de passe
ne sont pas stockés : ils sont recalculés à partir du mot de passe maître. Sibylle ne dit jamais si
celui-ci est faux ; toute saisie donne un résultat plausible.

## Compiler et installer

| Système | Paquets |
|---|---|
| Arch | `sudo pacman -S --needed base-devel rust gtk4 libadwaita libfido2` |
| Debian 13, Ubuntu 26.04, Mint 27 | `sudo apt install build-essential pkg-config cargo libgtk-4-dev libadwaita-1-dev libfido2-dev` |
| Ubuntu 24.04 | les mêmes sans `cargo`, et Rust 1.85 ou plus par [rustup](https://rustup.rs) |

```sh
cargo test
cargo build --release
./install.sh               # retrait : ./install.sh --uninstall (les profils sont conservés)
```

`install.sh` pose la commande dans `~/.local/bin` et l'entrée de menu. Dans une session Omarchy v4,
il ajoute aussi un bouton clé dans la barre (clic : fenêtre compacte, clic droit : dérivation
rapide), le raccourci `SUPER + ALT + P` et la règle de fenêtre flottante. Il faut `jq` pour le
bouton. Les fichiers modifiés sont sauvegardés à côté, en `.bak-sibylle-<date>`.

## Hyprland

`sibylle --launcher` ouvre une fenêtre compacte qui se ferme après la copie. `sibylle --quick` ouvre
la dérivation rapide. Les deux options se combinent. Hors Omarchy, prends le bloc
qui correspond à ta version.

**Configuration Lua** (`hyprland.lua`, vérifiée avec Hyprland 0.57.2, qui ignore `hyprland.conf`) :

```lua
hl.bind("SUPER + ALT + P", hl.dsp.exec_cmd("sibylle --launcher"))
hl.window_rule({ match = { class = "^(fr\\.omint\\.sibylle)$" }, float = true, center = true, size = { 440, 560 }, no_screen_share = true })
```

**`hyprland.conf`, à partir de 0.53** :

```ini
bind = SUPER ALT, P, exec, sibylle --launcher
windowrule = match:class ^(fr\.omint\.sibylle)$, float on, center on, size 440 560, no_screen_share on
```

**`hyprland.conf`, avant 0.53** :

```ini
bind = SUPER ALT, P, exec, sibylle --launcher
windowrulev2 = float, class:^(fr\.omint\.sibylle)$
windowrulev2 = center, class:^(fr\.omint\.sibylle)$
windowrulev2 = size 440 560, class:^(fr\.omint\.sibylle)$
```

## Importer

Menu ☰, « Importer d'une autre application ». Formats lus :

- **Enpass** : export JSON ;
- **Bitwarden** : export JSON non chiffré ou CSV ;
- **KeePassXC, 1Password, Proton Pass, Dashlane, LastPass, navigateurs** : export CSV avec en-têtes.

Deux choix : garder les mots de passe actuels (chiffrés avec le mot de passe maître), ou ne reprendre
que les sites et identifiants, pour lesquels Sibylle calcule de nouveaux mots de passe à changer sur
chaque site. Les codes à usage unique (2FA), notes, cartes et autres champs ne sont **pas** repris,
ni les mots de passe accentués ou de plus de 128 caractères : le compte rendu en donne la liste ou le
nombre. L'export contient tout en clair : supprime-le après vérification.

## Clé de sécurité

Facultatif : une YubiKey ou autre clé FIDO2 (extension `hmac-secret`) peut être exigée **en plus** du
mot de passe maître. Menu ☰, « Clé de sécurité » : tape son code PIN si elle en a un, touche-la deux
fois, puis **note le code de secours sur papier**. Ensuite, tu choisis site par site ; l'interrupteur
est activé d'office pour les nouveaux sites. Les sites existants ne changent pas. L'activer ou le
couper sur un site change son mot de passe calculé.

- Une seconde clé s'ajoute avec le code de secours et donne les mêmes mots de passe.
- Sans clé, le code de secours la remplace. Sans clé ni code, ces mots de passe sont perdus.
- Rien n'est effacé dans la clé, et le jeton créé n'y occupe aucun emplacement.
- Toute personne qui a le code de secours se passe de la clé, mais pas du mot de passe maître.
- Sous Linux, l'accès à la clé passe par les règles udev de systemd ou du paquet `libfido2`.

## Clavier

| Touche | Action |
|---|---|
| texte, puis `↑` `↓` | rechercher (`gthb` trouve `github`), choisir |
| `Entrée` | passer au mot de passe maître, puis dériver et copier |
| `Échap` | effacer les saisies, puis fermer (ferme directement en mode launcher) |
| `Ctrl+N` / `Ctrl+E` / `Ctrl+D` | ajouter un site / modifier / onglet Rapide |

## Historique du presse-papiers

Sibylle marque chaque copie comme secrète (`x-kde-passwordManagerHint`). Le presse-papiers
d'Omarchy v4 en tient compte. `cliphist` avec wl-clipboard 2.2 **n'en tient pas compte** et
archive le mot de passe. Remplace alors `wl-paste --watch cliphist store` par :

```sh
wl-paste --watch sh -c 'wl-paste -l | grep -qx x-kde-passwordManagerHint || cliphist store'
```

## Fichiers

Dans `~/.config/sibylle/`, droits 0600. **Sauvegarde `profiles.json`** : sans lui, il faut retrouver
les règles et versions de chaque service, et les secrets statiques sont perdus. `keys.json` contient
les clés enregistrées : sauvegarde-le aussi, ou garde le code de secours.

`config.json` est facultatif. Valeurs par défaut :

```json
{
  "clipboard_seconds": 15,
  "idle_seconds": 60,
  "sort_recent": false,
  "kdf": { "memory_kib": 65536, "iterations": 3, "parallelism": 4 },
  "rules": { "length": 20, "lower": true, "upper": true, "digits": true, "symbols": "!#$%&*+-=?@_" }
}
```

`kdf` et `rules` servent aux nouveaux profils, qui en gardent une copie : les changer ne modifie
pas les profils existants. En revanche, cela **change les résultats de la dérivation rapide**.

## Cryptographie

- **Mot de passe généré** : `Argon2id(maître, SHA-256(site, login, version))`, puis HKDF-SHA256.
  Les caractères sont tirés sans biais, et chaque classe autorisée est présente. Le site ignore la
  casse ; le login la respecte.
- **Secret statique** : chaque caractère est décalé dans son alphabet par un flux
  Argon2id + HKDF, avec un sel aléatoire. Il n'y a volontairement ni AES-GCM ni ChaCha20-Poly1305 :
  leur tag d'authentification permettrait de tester hors ligne chaque mot de passe maître contre
  le fichier, même si l'interface cachait l'erreur.
- **Clé de sécurité** : un secret aléatoire de 128 bits entre dans Argon2id (paramètre « secret »).
  `keys.json` le garde masqué par la réponse `hmac-secret` de chaque clé, avec une empreinte qui
  détecte une mauvaise clé ou un mauvais code. Ce n'est pas un oracle : elle ne dit rien du mot de
  passe maître, et 128 bits aléatoires ne se devinent pas.

### Limites

- Sans tag, une modification du fichier n'est pas détectée.
- Le fichier révèle les services, les logins, la longueur et les classes de caractères des secrets.
- Un secret statique lisible (« maison-2024 ») reste reconnaissable parmi des sorties aléatoires :
  il sert alors d'oracle à qui possède le fichier. Un code aléatoire n'a pas ce défaut. C'est le
  principal risque d'un import qui garde des mots de passe choisis à la main : un seul suffit.
- Un seul mot de passe de service volé en clair suffit pour tester des mots de passe maîtres.
  C'est inhérent à la dérivation déterministe : choisis une phrase longue,
  ou exige la clé de sécurité : ces deux attaques demandent alors aussi son secret.
- Sibylle efface ses propres copies en mémoire. GTK garde la saisie dans une mémoire protégée, mais le
  mot de passe affiché avec l'œil passe par des tampons de rendu que Sibylle ne peut pas effacer.
