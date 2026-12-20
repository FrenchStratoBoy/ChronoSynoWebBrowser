# ChronoSynoWebBrowser

Basic web browser for Synology DSM 7: it opens, from the NAS, the web interfaces of the
devices on your local network (router, cameras, printers, UPS, home automation...).
The NAS loads the device pages itself, so they also work remotely through the NAS
(VPN or DSM reverse proxy).

- DSM 7.0 or later, `noarch` package, uses the Python 3 shipped with DSM (no dependency).
- Only private network addresses are allowed (10.x, 172.16-31.x, 192.168.x, 100.64/10,
  local IPv6): the package is not a proxy to the Internet.
- The application only opens from the DSM main menu (one-time launch ticket checked
  against the DSM session), then asks for its own password.
- Bookmarks bar, network scan, encrypted password vault (`vault.json`).

The user interface is currently in French.

## Install

Available from the SynoCommunity package source (package `chronosynowebbrowser`).
The installation wizard asks for the access password (8 characters minimum).

## Forgotten password

```sh
sudo /var/packages/chronosynowebbrowser/target/bin/set-password.sh
```

## Remote access

Do not forward port 8765 on your router. Use a VPN, or the DSM reverse proxy
(Control Panel > Login Portal > Advanced > Reverse Proxy) to `http://localhost:8765`,
with the WebSocket custom header and `X-Forwarded-Proto: https`.
Then set the public address in the application (Settings > External access).

## Upgrading from the standalone package (ChronoSynoWebBrowser before SynoCommunity)

1. Stop the old `ChronoSynoWebBrowser` package (Package Center > Stop). Do not uninstall it yet.
2. Install `chronosynowebbrowser`. If the old data is readable, settings, bookmarks and
   saved passwords are imported and the old password stays valid.
3. Check the application, then uninstall the old package.

If the import was not possible (see the package log), copy the files over SSH:

```sh
sudo synopkg stop chronosynowebbrowser
sudo cp /var/packages/ChronoSynoWebBrowser/var/config.json /var/packages/chronosynowebbrowser/var/
sudo cp /var/packages/ChronoSynoWebBrowser/var/bookmarks.json /var/packages/chronosynowebbrowser/var/
sudo cp /var/packages/ChronoSynoWebBrowser/var/vault.json /var/packages/chronosynowebbrowser/var/
sudo chown sc-chronosynowebbrowser /var/packages/chronosynowebbrowser/var/*.json
sudo synopkg start chronosynowebbrowser
```

---

# ChronoSynoWebBrowser (français)

Navigateur web basique pour Synology DSM 7 : il ouvre, depuis le NAS, les interfaces web
des appareils du réseau local (box, routeur, caméras, imprimantes, onduleur, domotique…).

- DSM 7.0 ou ultérieur, paquet `noarch`, Python 3 intégré à DSM, sans dépendance.
- Adresses privées du réseau local uniquement : le paquet ne sert pas de proxy vers Internet.
- Ouverture uniquement depuis le menu principal de DSM, puis mot de passe de l'application.

Mot de passe oublié : `sudo /var/packages/chronosynowebbrowser/target/bin/set-password.sh`

Reprise d'une ancienne installation (paquet autonome `ChronoSynoWebBrowser`) : arrêter
l'ancien paquet sans le désinstaller, installer `chronosynowebbrowser` (réglages, favoris et
mots de passe repris si possible, l'ancien mot de passe reste valable), puis désinstaller
l'ancien. Si la reprise automatique n'a pas pu se faire, utiliser les commandes SSH ci-dessus.

## License

MIT, see `LICENSE`.
