#!/bin/bash
# Installe Sibylle pour l'utilisateur courant : commande, entrée de menu et, dans une
# session Omarchy, bouton de la barre, raccourci SUPER + ALT + P et fenêtre flottante.
# usage : ./install.sh [--uninstall]     (relançable sans doublon)
set -eu
cd "$(dirname "$0")"
config=${XDG_CONFIG_HOME:-$HOME/.config}
bin=$HOME/.local/bin/sibylle
desktop=${XDG_DATA_HOME:-$HOME/.local/share}/applications/fr.omint.sibylle.desktop
icon=${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps/fr.omint.sibylle.svg
bar=$config/omarchy/shell.json
binds=$config/hypr-omarchy/bindings.lua
[ -f "$binds" ] || binds=$config/hypr/bindings.lua
begin='-- BEGIN sibylle' end='-- END sibylle'
stamp=$(date +%Y%m%d-%H%M%S)
binds_changed=

# Remplace le contenu de $1 par l'entrée standard, après sauvegarde datée. Le fichier
# n'est écrit que si le nouveau contenu est complet ; un lien symbolique est conservé.
replace() {
    local new
    new=$(mktemp)
    cat > "$new"
    [ -s "$new" ] || { echo "Contenu vide, $1 non modifié" >&2; rm "$new"; exit 1; }
    cp -L "$1" "$1.bak-sibylle-$stamp"
    cat "$new" > "$1"
    rm "$new"
}

# La barre surveille shell.json et se met à jour seule ; Hyprland, on le relance.
reload() {
    if [ -n "$binds_changed" ]; then
        hyprctl -i 0 reload >/dev/null 2>&1 || echo "Hyprland à recharger : hyprctl reload"
    fi
}

if [ "${1:-}" = --uninstall ]; then
    if [ -f "$bar" ] && jq -e '[.bar.layout[]?[]?|select(.id?=="sibylle")]|length>0' "$bar" >/dev/null; then
        new=$(jq '.bar.layout |= map_values(map(select(.id? != "sibylle")))' "$bar")
        replace "$bar" <<< "$new"
    fi
    if [ -f "$binds" ] && grep -qxF -- "$begin" "$binds" && grep -qxF -- "$end" "$binds"; then
        new=$(sed "/^$begin\$/,/^$end\$/d" "$binds")
        replace "$binds" <<< "$new"
        binds_changed=1
    fi
    rm -f "$bin" "$desktop" "$icon"
    reload
    echo "Sibylle retirée. Profils conservés dans $config/sibylle."
    exit
fi
[ $# -eq 0 ] || { sed -n '4p' "$0"; exit 1; }

[ -x target/release/sibylle ] || { echo "Compile d'abord : cargo build --release" >&2; exit 1; }
install -Dm755 target/release/sibylle "$bin"
# Chemin absolu : ~/.local/bin n'est pas toujours dans le PATH du bureau.
mkdir -p "$(dirname "$desktop")"
install -Dm644 data/fr.omint.sibylle.svg "$icon"
touch "${icon%/scalable/*}" # un icon-theme.cache plus récent que le dossier masquerait l'icône
sed "s|^Exec=sibylle|Exec=$bin|" data/fr.omint.sibylle.desktop > "$desktop"

if [ ! -f "$bar" ]; then
    echo "Pas de barre Omarchy : bouton non installé."
elif ! command -v jq >/dev/null; then
    echo "jq absent : bouton non installé."
elif ! jq -e '[.bar.layout[]?[]?|select(.id?=="sibylle")]|length>0' "$bar" >/dev/null; then
    # Icône clé (Nerd Font), à droite de la zone de notification si elle existe.
    new=$(jq '
        {id: "sibylle", type: "command", text: "\udb80\udf0b", fontSize: 14,
         tooltip: "Sibylle : mots de passe\nClic : rechercher et copier\nClic droit : dérivation rapide",
         onClick: "~/.local/bin/sibylle --launcher", onRightClick: "~/.local/bin/sibylle --launcher --quick"} as $button
        | .bar.layout.right |= ((. // []) as $r
            | (([$r[].id? // "" | endswith(".tray")] | index(true)) // -1) as $i
            | $r[:$i + 1] + [$button] + $r[$i + 1:])' "$bar")
    replace "$bar" <<< "$new"
fi

if [ ! -f "$binds" ]; then
    echo "Pas de bindings.lua Omarchy : voir le README pour le raccourci."
elif ! grep -qxF -- "$begin" "$binds"; then
    { cat "$binds"; cat <<LUA; } | replace "$binds"

$begin
o.bind("SUPER + ALT + P", "Passwords (Sibylle)", "~/.local/bin/sibylle --launcher")
o.window("^fr\\\\.omint\\\\.sibylle\$", { float = true, center = true, size = { 440, 560 }, no_screen_share = true })
$end
LUA
    binds_changed=1
fi
reload
echo "Sibylle installée : $bin"
