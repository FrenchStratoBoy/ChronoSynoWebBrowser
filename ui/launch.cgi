#!/bin/sh
# Lancement de ChronoSynoWebBrowser depuis DSM.
# 1. Verifie que l'appelant a une session DSM valide (authenticate.cgi de DSM) ;
# 2. emet un ticket a usage unique (var/tickets/<ticket>, valable 60 s), que l'application
#    echange contre un cookie de lancement : sans lui, l'application refuse tout acces ;
# 3. renvoie {"ticket": "...", "config": <var/launch.json>}.
# Seul parametre lu : SynoToken (lu par authenticate.cgi, protection CSRF de DSM).
# Nom technique du paquet, deduit de l'emplacement reel du script (<paquet>/ui/launch.cgi).
UI_REAL=$(cd "$(dirname "$0")" 2>/dev/null && pwd -P)
PKG_NAME=$(basename "$(dirname "$UI_REAL")")
case "$PKG_NAME" in
    ""|*[!A-Za-z0-9._-]*) PKG_NAME="chronosynowebbrowser" ;;
esac
PKG_VAR="/var/packages/$PKG_NAME/var"
F="$PKG_VAR/launch.json"
DIR="$PKG_VAR/tickets"

reply() {
    printf 'Status: %s\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\r\n%s' "$1" "$2"
    exit 0
}

DSM_USER=$(/usr/syno/synoman/webman/modules/authenticate.cgi 2>/dev/null)
[ -n "$DSM_USER" ] || reply "401 Unauthorized" '{"error":"dsm_auth"}'
[ -r "$F" ] || reply "404 Not Found" '{"error":"config"}'

umask 077
mkdir -p "$DIR" 2>/dev/null
TICKET=$(od -An -N32 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
[ ${#TICKET} -eq 64 ] || reply "500 Internal Server Error" '{"error":"ticket"}'
: > "$DIR/$TICKET" 2>/dev/null || reply "500 Internal Server Error" '{"error":"ticket"}'

printf 'Status: 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\r\n'
printf '{"ticket":"%s","config":' "$TICKET"
cat "$F"
printf '}'
