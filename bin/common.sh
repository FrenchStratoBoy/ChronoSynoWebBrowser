#!/bin/sh
# Variables et fonctions communes aux scripts de ChronoSynoWebBrowser.
# Le nom technique du paquet (ex. chronosynowebbrowser) est deduit de l'installation.

PKG_DEST="${SYNOPKG_PKGDEST:-$(cd "$(dirname "$0")/.." && pwd -P)}"
PKG_NAME="${SYNOPKG_PKGNAME:-$(basename "$PKG_DEST")}"
PKG_VAR="${SYNOPKG_PKGVAR:-/var/packages/$PKG_NAME/var}"
APP="$PKG_DEST/app/chronosyno.py"
CONFIG="$PKG_VAR/config.json"

# Python 3 est fourni par DSM 7 (/usr/bin/python3). Les paquets Python 3.x
# du Centre de paquets servent de solution de repli.
find_python() {
    for p in /usr/bin/python3 /bin/python3 /usr/local/bin/python3 \
             /var/packages/Python3.11/target/usr/bin/python3 \
             /var/packages/Python3.9/target/usr/bin/python3; do
        if [ -x "$p" ] && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' 2>/dev/null; then
            echo "$p"
            return 0
        fi
    done
    return 1
}
