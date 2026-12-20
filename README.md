# ChronoSynoWebBrowser

Basic web browser for Synology DSM 7: it opens, from the NAS, the web interfaces of the
devices on your local network (router, cameras, printers, switches, Wi-Fi access points...).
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

If the previous standalone ChronoSynoWebBrowser package is installed, stop it before
installing this one: both use port 8765.

## Forgotten password

```sh
sudo /var/packages/chronosynowebbrowser/target/bin/set-password.sh
```

## Access from the local network

Nothing to configure: the DSM **Open** button opens `http://<NAS address>:8765/__csw/`.
If the DSM firewall is enabled, allow port 8765 (rule "ChronoSynoWebBrowser").

## Access from outside through the DSM reverse proxy (HTTPS, port 443)

Do not forward port 8765 on your router. Use a VPN, or the DSM reverse proxy as below.

**Prerequisites**

- a host name pointing to your public address, for example `browser.mydomain.com` or a
  Synology DDNS name such as `browser.mynas.synology.me`;
- port 443 of the router forwarded to the NAS;
- a valid certificate for this host name (Control Panel > Security > Certificate), for
  example Let's Encrypt, assigned to the reverse proxy rule in "Settings".

**1. Create the reverse proxy rule**

Control Panel > Login Portal > Advanced > Reverse Proxy > **Create**.

*General* tab:

| Field | Value |
|---|---|
| Reverse proxy name | ChronoSynoWebBrowser |
| Source: protocol / host name / port | HTTPS / `browser.mydomain.com` / 443 |
| Enable HSTS | checked (recommended) |
| Destination: protocol / host name / port | HTTP / `localhost` / 8765 |

*Custom Header* tab:

1. **Create > WebSocket**: DSM adds `Upgrade` = `$http_upgrade` and
   `Connection` = `$connection_upgrade`.
2. **Create > Custom**: add the header `X-Forwarded-Proto` with the value `https`.

*Advanced Settings* tab: the defaults (60 s, HTTP 1.1) are fine. If you send large files
to a device (firmware update) or if a device is slow to answer, set the three timeouts
to **300** seconds.

**2. Set the public address in the application**

Open the application from DSM, then **Paramètres** (left menu) > **Accès externe**:

1. **Adresse publique (reverse proxy)**: `https://browser.mydomain.com`. You may add
   `/__csw/` at the end, but only the beginning of the address is used.
2. Click **Tester** to check that the address answers.
3. Check **Utiliser l'adresse locale quand DSM est ouvert depuis le réseau local** if you
   want the Open button to go straight to the NAS (port 8765) when you are on site.
4. Click **Enregistrer** below the check box.

Leave the address empty if the application is only used locally.

**3. Check**

From outside, sign in to DSM and open ChronoSynoWebBrowser from the main menu: the
application opens on `https://browser.mydomain.com`.

**Troubleshooting**

- *"Ouvrez l'application depuis DSM"*: the address was opened directly. Open the
  application from the DSM main menu.
- *Blank page or repeated disconnections*: the WebSocket header or `X-Forwarded-Proto`
  is missing.
- *Error 504 while sending a file*: increase the timeouts in Advanced Settings.
- *"Tester" fails although the address works from outside*: the test runs from your
  computer. If your local network cannot resolve the name (`NXDOMAIN` error) or if your
  router cannot reach its own public address, check **Utiliser l'adresse locale quand
  DSM est ouvert depuis le réseau local**.

---

# ChronoSynoWebBrowser (français)

Navigateur web basique pour Synology DSM 7 : il ouvre, depuis le NAS, les interfaces web
des appareils du réseau local (box, routeur, caméras, imprimantes, switch, point d'accès
wifi…). Le NAS charge lui-même les pages des appareils : elles fonctionnent donc aussi à
distance, à travers le NAS (VPN ou proxy inversé de DSM).

- DSM 7.0 ou ultérieur, paquet `noarch`, Python 3 intégré à DSM, sans dépendance.
- Adresses privées du réseau local uniquement : le paquet ne sert pas de proxy vers Internet.
- Ouverture uniquement depuis le menu principal de DSM, puis mot de passe de l'application.
- Barre de favoris, scan du réseau, coffre de mots de passe chiffré (`vault.json`).

## Installation

Disponible dans la source de paquets SynoCommunity (paquet `chronosynowebbrowser`).
L'assistant d'installation demande le mot de passe d'accès (8 caractères minimum).

Si l'ancien paquet autonome ChronoSynoWebBrowser est installé, arrêtez-le avant
l'installation : les deux utilisent le port 8765.

## Mot de passe oublié

```sh
sudo /var/packages/chronosynowebbrowser/target/bin/set-password.sh
```

## Accès depuis le réseau local

Rien à configurer : le bouton **Ouvrir** de DSM ouvre `http://<adresse du NAS>:8765/__csw/`.
Si le pare-feu de DSM est activé, autorisez le port 8765 (règle « ChronoSynoWebBrowser »).

## Accès depuis l'extérieur par le proxy inversé de DSM (HTTPS, port 443)

Ne redirigez pas le port 8765 de votre box vers Internet. Utilisez un VPN, ou le proxy
inversé de DSM comme ci-dessous.

**Prérequis**

- un nom d'hôte qui pointe vers votre adresse publique, par exemple
  `navigateur.mondomaine.fr` ou un nom DDNS Synology `navigateur.monnas.synology.me` ;
- le port 443 de la box redirigé vers le NAS ;
- un certificat valide pour ce nom (Panneau de configuration > Sécurité > Certificat),
  par exemple Let's Encrypt, attribué à la règle de proxy inversé dans « Paramètres ».

**1. Créer la règle de proxy inversé**

Panneau de configuration > Portail de connexion > Avancé > Proxy inversé > **Créer**.

Onglet *Général* :

| Champ | Valeur |
|---|---|
| Nom du proxy inversé | ChronoSynoWebBrowser |
| Source : protocole / nom d'hôte / port | HTTPS / `navigateur.mondomaine.fr` / 443 |
| Activer HSTS | coché (recommandé) |
| Destination : protocole / nom d'hôte / port | HTTP / `localhost` / 8765 |

Onglet *En-tête personnalisé* :

1. **Créer > WebSocket** : DSM ajoute `Upgrade` = `$http_upgrade` et
   `Connection` = `$connection_upgrade`.
2. **Créer > Personnalisé** : ajoutez l'en-tête `X-Forwarded-Proto` avec la valeur `https`.

Onglet *Paramètres avancés* : les valeurs par défaut (60 s, HTTP 1.1) conviennent. Si vous
envoyez des fichiers volumineux à un appareil (mise à jour de firmware) ou si un appareil
est lent à répondre, passez les trois délais à **300** secondes.

**2. Renseigner l'adresse publique dans l'application**

Ouvrez l'application depuis DSM, puis **Paramètres** (menu de gauche) > **Accès externe** :

1. **Adresse publique (reverse proxy)** : `https://navigateur.mondomaine.fr`. Vous pouvez
   ajouter `/__csw/` à la fin, mais seul le début de l'adresse est utilisé.
2. Cliquez sur **Tester** pour vérifier que l'adresse répond.
3. Cochez **Utiliser l'adresse locale quand DSM est ouvert depuis le réseau local** si vous
   voulez qu'au bureau, le bouton Ouvrir passe directement par le NAS (port 8765).
4. Cliquez sur **Enregistrer**, sous la case.

Laissez l'adresse vide si l'application ne sert qu'en local.

**3. Vérifier**

Depuis l'extérieur, connectez-vous à DSM et ouvrez ChronoSynoWebBrowser depuis le menu
principal : l'application s'ouvre sur `https://navigateur.mondomaine.fr`.

**En cas de problème**

- *« Ouvrez l'application depuis DSM »* : l'adresse a été ouverte directement. Passez par
  le menu principal de DSM.
- *Page blanche ou déconnexions répétées* : l'en-tête WebSocket ou `X-Forwarded-Proto`
  manque.
- *Erreur 504 lors d'un envoi de fichier* : augmentez les délais des Paramètres avancés.
- *Le bouton Tester échoue alors que l'adresse fonctionne depuis l'extérieur* : le test est
  fait depuis votre poste. Si votre réseau local ne résout pas le nom (erreur `NXDOMAIN`)
  ou si votre box ne gère pas l'accès à sa propre adresse publique, cochez **Utiliser
  l'adresse locale quand DSM est ouvert depuis le réseau local**.

## License / Licence

MIT, see / voir `LICENSE`.
