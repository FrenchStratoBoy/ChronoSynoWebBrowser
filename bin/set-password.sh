#!/bin/sh
# Change le mot de passe de ChronoSynoWebBrowser (a lancer en SSH : sudo ...).
. "$(dirname "$0")/common.sh"
PY=$(find_python) || { echo "Python 3 introuvable." >&2; exit 1; }
"$PY" "$APP" --config "$CONFIG" --set-password || exit 1
# Lance en root : rendre les fichiers au compte du paquet (proprietaire du dossier var).
OWNER=$(stat -c %U "$PKG_VAR" 2>/dev/null)
if [ "$(id -u)" = "0" ] && [ -n "$OWNER" ] && [ "$OWNER" != "root" ]; then
    chown "$OWNER" "$PKG_VAR"/*.json "$PKG_VAR"/vault.json.ancien-* 2>/dev/null
fi
echo "Redemarrez le paquet depuis le Centre de paquets pour appliquer le changement."
