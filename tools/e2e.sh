#!/bin/bash
# Lance un scénario de scenarios.sh dans un sway sans écran, isolé (HOME et runtime dir dans /tmp).
N=$1; export HOME=/tmp/e2e-$N XDG_RUNTIME_DIR=/tmp/e2e-$N/run; rm -rf $HOME; mkdir -p $HOME/.config/sibylle $XDG_RUNTIME_DIR; chmod 700 $XDG_RUNTIME_DIR
export WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 GSK_RENDERER=cairo LIBGL_ALWAYS_SOFTWARE=1 XDG_CACHE_HOME=$HOME/.cache
export ADW_DEBUG_COLOR_SCHEME=prefer-dark
install -Dm644 /w/data/fr.omint.sibylle.svg $HOME/.local/share/icons/hicolor/scalable/apps/fr.omint.sibylle.svg
unset DISPLAY
printf 'xwayland disable\noutput HEADLESS-1 resolution 900x800\nfor_window [app_id="fr.omint.sibylle"] floating enable\n' > $HOME/sway.cfg

sway -c $HOME/sway.cfg > $HOME/sway.log 2>&1 & SW=$!
sleep 1.5; export WAYLAND_DISPLAY=$(basename $(ls $XDG_RUNTIME_DIR/wayland-? | head -1)); export SWAYSOCK=$(ls $XDG_RUNTIME_DIR/sway-ipc*)
wl-paste --watch ${WATCH:-cliphist store} 2>/dev/null &
[ $N = launcher ] && { export H2=$HOME/h2; XDG_CACHE_HOME=$H2 wl-paste --watch sh -c "wl-paste -l | grep -qx x-kde-passwordManagerHint || cliphist store" & }
M=/cache/target/release/sibylle; C=$HOME/.config/sibylle
cat > $C/config.json <<J
{"clipboard_seconds": ${CLIP:-4}, "idle_seconds": ${IDLE:-60}}
J
J1='{"name":"GitHub","login":"franck","tags":["dev"],"kdf":{"memory_kib":65536,"iterations":3,"parallelism":4},"kind":{"type":"derived","rules":{"length":20,"lower":true,"upper":true,"digits":true,"symbols":"!#$%&*+-=?@_"},"counter":1}}'
J2='{"name":"A&B <Banque>","login":"client42","tags":[],"kdf":{"memory_kib":65536,"iterations":3,"parallelism":4},"kind":{"type":"derived","rules":{"length":8,"lower":false,"upper":false,"digits":true,"symbols":""},"counter":2}}'
J3='{"name":"example.org","login":"alice","tags":["test"],"kdf":{"memory_kib":65536,"iterations":3,"parallelism":4},"kind":{"type":"derived","rules":{"length":20,"lower":true,"upper":true,"digits":true,"symbols":"!#$%&*+-=?@_"},"counter":1}}'
prof(){ echo "[$J1,$J2,$J3]" > $C/profiles.json; }
clip(){ timeout 2 wl-paste -n 2>&1 | head -c 80; }
alive(){ kill -0 $P 2>/dev/null && echo vivant || echo arrêté; }
visible(){ swaymsg -t get_tree | jq '[..|objects|select(.app_id?=="fr.omint.sibylle")]|length'; }
shot(){ grim /w/target/shots/$N-$1.png; }
ids(){ swaymsg -t get_tree | jq -c "[..|objects|select(.app_id?)|[.app_id,.type,.rect.width,.rect.height]]"; }
w(){ wtype -s 250 "$@"; sleep .3; }
run(){ $M "$@" > $HOME/app.log 2>&1 & P=$!; sleep 2.5; }
. /w/tools/scenarios.sh
$N
echo "--- journal :"; grep -v -iE "dconf|portal|settings" $HOME/app.log | head
kill $P $SW 2>/dev/null; wait $SW 2>/dev/null
