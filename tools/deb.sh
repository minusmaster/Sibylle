#!/bin/bash
# Construit target/sibylle_VERSION_amd64.deb à partir du binaire compilé. Lancé dans le conteneur par « tools/dev.sh deb ».
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
d=$t/debian/sibylle; umask 022
install -Dm755 -s target/release/sibylle "$d/usr/bin/sibylle"
install -Dm644 data/fr.omint.sibylle.desktop -t "$d/usr/share/applications"
install -Dm644 data/fr.omint.sibylle.svg -t "$d/usr/share/icons/hicolor/scalable/apps"
install -Dm644 README.md -t "$d/usr/share/doc/sibylle"
install -Dm644 /dev/stdin "$d/usr/share/doc/sibylle/copyright" <<C
Sources : https://github.com/minusmaster/Sibylle
Licence : GPL-3.0 ou ultérieure, texte dans /usr/share/common-licenses/GPL-3
C
echo 'Source: sibylle' > "$t/debian/control"
depends=$(cd "$t" && dpkg-shlibdeps -O "$d/usr/bin/sibylle" | sed -n 's/^shlibs:Depends=//p')
mkdir "$d/DEBIAN"
cat > "$d/DEBIAN/control" <<C
Package: sibylle
Version: $version
Architecture: amd64
Section: utils
Priority: optional
Maintainer: Omint <omint@users.noreply.github.com>
Homepage: https://github.com/minusmaster/Sibylle
Installed-Size: $(du -sk --exclude=DEBIAN "$d" | cut -f1)
Depends: $depends
Description: Gestionnaire de mots de passe déterministe pour Wayland
 Recalcule les mots de passe à partir d'un seul mot de passe maître, sans les
 stocker, avec une clé de sécurité FIDO2 facultative.
C
dpkg-deb --root-owner-group -Zxz --build "$d" "target/sibylle_${version}_amd64.deb"
