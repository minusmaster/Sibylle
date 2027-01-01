#!/bin/bash
# Compilation et essais dans un conteneur sur uas-dev, depuis le poste ou depuis uas-dev.
# usage : tools/dev.sh start | build | deb | test | ref | e2e [scénario…] | stop
set -eu
on() { if [ "$(hostname)" = uas-dev ]; then bash -c "$1"; else ssh uas-dev "$1"; fi; }
in_box() { on "docker exec ${2:-} sibylle-dev sh -c '$1'"; }
P=/srv/projects/sibylle
case ${1:-} in
start)
    on "docker build -q -t sibylle-build - < $P/tools/Dockerfile
        # uhid et hidraw3-4 (pas les claviers du serveur) : fausse clé FIDO2 du scénario « cle » (tools/fausse-cle.py).
        major=\$(awk '/hidraw/{print \$1}' /proc/devices)
        docker run -d --name sibylle-dev --device /dev/uhid --device-cgroup-rule \"c \$major:3 rwm\" --device-cgroup-rule \"c \$major:4 rwm\" -v $P:/w -v sibylle-cache:/cache -w /w -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target sibylle-build sleep infinity" ;;
build)
    in_box 'cargo fmt && cargo build --release --locked && install -D /cache/target/release/sibylle target/release/sibylle; r=$?; chown -R 1000:1000 /w; exit $r' ;;
deb)
    in_box 'tools/deb.sh; r=$?; chown -R 1000:1000 target; exit $r' ;;
test)
    in_box 'export CARGO_TARGET_DIR=/cache/target-test; cargo test --locked && cargo clippy --locked --all-targets -- -D warnings' ;;
ref)
    on "docker run --rm -i python:3-slim sh -c 'pip install -q argon2-cffi 2>/dev/null; python -I -' < $P/tools/reference.py" ;;
e2e)
    shift
    [ $# -gt 0 ] || set -- launcher normal normalclear quick static damaged second idle edit bump empty nothing importer cle limites
    # Une seule connexion ssh : sshd en refuse une dizaine ouvertes à la fois.
    in_box "mkdir -p target/shots /tmp/out; rm -f /tmp/out/*
        for n in $*; do
            idle=60; [ \$n = idle ] && idle=3
            IDLE=\$idle timeout 110 dbus-run-session bash tools/e2e.sh \$n > /tmp/out/\$n 2>&1 &
        done; wait
        for n in $*; do echo \"=== \$n\"; grep -vE \"^\$|a11y|kill: usage|Broken pipe\" /tmp/out/\$n; done
        rm -f core.*; chown -R 1000:1000 /w" ;;
stop) on 'docker rm -f sibylle-dev && docker volume rm sibylle-cache' ;;
*) sed -n '2,3p' "$0"; exit 1 ;;
esac
