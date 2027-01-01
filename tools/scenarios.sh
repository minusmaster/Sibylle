launcher(){ prof; run --launcher; echo "ids=$(ids)"; shot 1; w "exmpl"; shot 2; w -k Return; w "correct horse"; w -k Return; sleep 1
 echo "clip=$(clip) (attendu IYHXYt%-V1A7#7QnyUJ&)"; echo "fenêtres=$(visible) processus=$(alive)"; sleep 4
 echo "après délai clip=[$(clip)] processus=$(alive)"; echo "cliphist brut=[$(cliphist list)] filtré=[$(XDG_CACHE_HOME=$H2 cliphist list 2>&1)]"
 echo -n normal | wl-copy; sleep .5; echo "filtré, copie ordinaire=[$(XDG_CACHE_HOME=$H2 cliphist list 2>&1)]"; stat -c %a $C/profiles.json; }
normal(){ prof; run; w -k Down; shot 1; w -k Return; w "correct horse"; w -k Return; sleep .9; echo "ids=$(ids) clip=$(clip)"; shot 2
 echo -n autre | wl-copy; sleep 4; echo "copie tierce conservée: $(clip)"; w -k Escape; echo "après 1 Échap: $(visible)"; w -k Escape; sleep .5; echo "après 2 Échap: $(visible) $(alive)"; }
normalclear(){ prof; run; w -k Return; w "x"; w -k Return; sleep .9; echo "clip=$(clip)"; sleep 4; wl-paste -n | wc -c; echo "types: $(wl-paste -l) $(alive)"; echo -n apres | wl-copy; sleep .5; echo "clip=$(clip) historique: $(cliphist list | tr "\n" " ")"; ls /w/core* 2>&1 | head -2; }
quick(){ run --quick; w "Example.org"; w -k Return; w "alice"; w -k Return; w "correct horse"; w -k Tab -k Tab -k space; sleep .8; shot 1; w -M shift -k Tab -m shift -k space; sleep .8; echo "clip=$(clip)"; echo "fichiers: $(ls $C)"; }
idle(){ prof; run; w -k Return; w "secret-maitre"; shot 1; sleep 4.5; shot 2; w -k Return; sleep 1; echo "copie après inactivité (attendu vide): [$(clip)]"; }
damaged(){ echo '[{' > $C/profiles.json; run; w -k Return; sleep .5; echo "$(alive); fichier: $(cat $C/profiles.json)"; }
second(){ prof; run; $M --launcher; sleep .8; echo "ids=$(ids) $(alive)"; $M --bidon; echo "code option inconnue=$?"; }
edit(){ prof; run; w "github"; w -M ctrl e -m ctrl; sleep .5; shot 1; w "2"; w -k Return; sleep .6; shot 2; jq -c '.[]|[.name,.kind.counter]' $C/profiles.json; }
static(){ run; w -M ctrl n -m ctrl; sleep .4; w "Wifi"; for i in 1 2 3; do w -k Tab; done; w -k space; w -k Tab; w "maison-2024"; w -k Tab; w -k Tab; w "bon"; w -k Tab; w -k Tab; w "bom"; w -k Return; sleep .3; shot 1; echo "saisies différentes: $(ls $C)"
 w -M ctrl a -m ctrl; w "bon"; w -k Return; sleep 1.2; shot 2; jq -c '.[].kind|[.type,.data]' $C/profiles.json; grep -c maison $C/profiles.json
 w -k Return; w "bon"; w -k Return; sleep .9; echo "bon maître: $(clip)"; w -M ctrl a -m ctrl; w "faux"; w -k Return; sleep .9; echo "mauvais maître: $(clip) (attendu : autre que maison-2024)"; shot 3; }
bump(){ prof; run; w "github"; w -k Tab; w -k Tab; w -k space; sleep .4; shot 1; w -k Tab; w -k space; sleep .5; shot 2; jq -c '.[]|[.name,.kind.counter]' $C/profiles.json; }
empty(){ run --launcher; shot 1; w -k Return; sleep .5; w "GitHub"; w -k Tab; w "franck"; shot 2; w -k Return; sleep .6; shot 3; w -k Return; w "x"; w -k Return; sleep .35; shot 4; echo "clip=$(clip)"; sleep .5; echo "fenêtres=$(visible)"; }
nothing(){ prof; run; w "gitlab"; shot 1; w -k Return; sleep .5; shot 2; w -k Return; sleep .5; jq -c '[.[].name]' $C/profiles.json; }
importer(){ cp /w/tools/exemples/enpass.json $HOME/; run; shot 1; w -k Tab; w -k Return; sleep 1.5; w "$HOME/enpass.json"; sleep .5; shot 2; w -k Return; sleep 1; shot 3; w "maitre"; w -k Tab; w -k Tab; w "maitre"; w -k Return; sleep 2.5; shot 4; jq -c '.[]|[.name,.login,.tags,.kind.type]' $C/profiles.json; w -k Return; w "github"; w -k Return; w "maitre"; w -k Return; sleep .9; echo "clip=$(clip) (attendu Abc\"def-1)"; }
fausse(){ pkill -f fausse-cle.py; rm -f /dev/hidraw[34]; sleep .3; [ -z "$1" ] || { python3 /w/tools/fausse-cle.py "$@" 2>> $HOME/cle.log 9>&- & sleep 1.2; }; }
copie(){ echo -n vide | wl-copy; w -M ctrl a -m ctrl; w "m"; w -k Return; }
# Une fausse clé est visible de tous les scénarios : chacun son tour.
seul(){ exec 9> /tmp/cle.lock; flock 9; }
cle(){ seul; prof; fausse A 1234; run
 w -k F10; sleep .3; w -k Tab; w -k Return; sleep .5; w "1234"; w -k Return; sleep 2; shot 1; w -k Return; sleep .4
 CODE=$(python3 /w/tools/secours.py A $C/keys.json)
 w -M ctrl n -m ctrl; sleep .4; w "Banque"; shot 2; w -k Return; sleep .4; jq -c '.[]|[.name,.key]' $C/profiles.json
 w "Banque"; w -k Return; copie; shot 3; sleep 1.2; P1=$(clip); echo "1. clé A : $P1"
 fausse; copie; sleep .3; shot 4; w "$CODE"; w -k Return; sleep .9; P2=$(clip); echo "2. code de secours : $([ "$P1" = "$P2" ] && echo identique || echo "DIFFÉRENT $P2")"
 fausse B; copie; sleep .6; shot 5; w "0${CODE:1}"; w -k Return; sleep .4; shot 6; w -k Return; sleep .3; w -k Escape; sleep .3; echo "3. clé inconnue, code faux : $(clip) (attendu : vide)"
 w -k F10; sleep .3; w -k Tab; w -k Return; sleep .5; w -k Tab -k Tab; w "$CODE"; w -k Return; sleep 2.2; shot 7; w -k Return; sleep .4; jq -c '.keys|length' $C/keys.json
 w -M ctrl a -m ctrl; w "Banque"; w -k Return; copie; sleep 1.8; P3=$(clip); echo "4. clé B : $([ "$P1" = "$P3" ] && echo identique || echo "DIFFÉRENT $P3")"
 N1=$(grep -c toucher $HOME/cle.log); w -k Escape; w "github"; w -k Return; copie; sleep .9; echo "5. site sans clé : $(clip), touchers en plus : $(( $(grep -c toucher $HOME/cle.log) - N1 ))"
 fausse; grep -v "^toucher" $HOME/cle.log; }
limites(){ seul; prof; fausse A 1234; run
 w -k F10; sleep .3; w -k Tab; w -k Return; sleep .5; w "9999"; w -k Return; sleep 1; shot 1; w -k Return; echo "PIN faux : $(ls $C | tr "\n" " ")(attendu : sans keys.json)"
 w -M ctrl a -m ctrl; w "1234"; w -k Return; sleep 2; w -k Return; sleep .4; ls $C | grep keys
 w -M ctrl n -m ctrl; sleep .4; w "Wifi"; for i in 1 2 3; do w -k Tab; done; w -k space; w -k Tab; w -k Tab; w "maison-2024"; w -k Tab; w -k Tab; w "bon"; w -k Tab; w -k Tab; w "bon"; shot 2; w -k Return; sleep 1.8; shot 3; jq -c '.[]|select(.name=="Wifi")|[.key,.kind.type]' $C/profiles.json
 w -M ctrl a -m ctrl; w "Wifi"; w -k Return
 for m in bon faux; do echo -n vide | wl-copy; w -M ctrl a -m ctrl; w $m; w -k Return; sleep 1.3; echo "maître $m + clé : $(clip)"; done; shot 4
 TOUCH=8 fausse A; echo -n vide | wl-copy; w -M ctrl a -m ctrl; w "bon"; w -k Return; sleep .5; w -k Escape; sleep .5; shot 5; echo "annulé : $(clip) ; $(tail -1 $HOME/cle.log)"
 w -M ctrl a -m ctrl; w "bon"; w -k Return; sleep .6; shot 6; w -k Escape; echo "nouvel essai immédiat : $(grep -c toucher <(tail -3 $HOME/cle.log)) demande(s) de toucher"; sleep .3; fausse; }
