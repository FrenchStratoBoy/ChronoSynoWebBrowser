#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChronoSynoWebBrowser
====================
Navigateur web basique (proxy) pour ouvrir, depuis un NAS Synology, les
interfaces web des périphériques du réseau local (box, routeur, caméras,
imprimantes, onduleurs, domotique...).

Le NAS charge lui-meme les pages des appareils du LAN et les affiche dans une
interface graphique web (barre d'adresse, precedent/suivant, favoris, scan du
réseau). Fonctionne donc aussi a distance, via VPN ou proxy inverse DSM.

Python 3.7+ - bibliotheque standard uniquement (DSM 7 embarque Python 3.8).
"""

import argparse
import base64
import getpass
import gzip
import hashlib
import hmac
import html
import http.client
import http.server
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, quote, unquote, urljoin, urlsplit

if sys.version_info < (3, 7):
    sys.exit("ChronoSynoWebBrowser necessite Python 3.7 ou plus recent.")

VERSION = "1.2.3"
APP_NAME = "ChronoSynoWebBrowser"
PREFIX = "/__csw"
SESSION_COOKIE = "__csw_session"
TARGET_COOKIE = "__csw_target"
LAUNCH_COOKIE = "__csw_dsm"          # preuve d'un lancement depuis DSM (ticket consomme)
OWN_COOKIES = (SESSION_COOKIE, TARGET_COOKIE, LAUNCH_COOKIE)
SESSION_TTL = 7 * 24 * 3600
LAUNCH_TTL = 12 * 3600               # duree d'un lancement DSM : au-dela, rouvrir depuis DSM
TICKET_TTL = 60                      # validite d'un ticket emis par ui/launch.cgi
TICKET_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_REWRITE = 32 * 1024 * 1024       # taille max d'une page reecrite (HTML/JS/CSS)
MAX_BODY = 512 * 1024 * 1024         # taille max d'un envoi (ex. firmware)
MAX_INTERNAL_BODY = 64 * 1024
UPSTREAM_TIMEOUT = 120
PBKDF2_ITER = 200000
DEFAULT_PORT = 8765
DEFAULT_PORTS = {"http": 80, "https": 443}
SCAN_PORTS = (80, 443, 8080, 8443, 8000, 8081, 8888, 81, 8008, 9000)
HTTPS_FIRST_PORTS = {443, 8443}

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade", "expect",
    "proxy-connection",
}
SKIP_REQUEST = {"host", "accept-encoding", "content-length",
                "if-none-match", "if-modified-since", "if-range"}
STRIP_RESPONSE = {
    "content-length", "x-frame-options", "content-security-policy",
    "content-security-policy-report-only", "strict-transport-security",
    "public-key-pins", "cache-control", "expires", "etag", "last-modified",
    "pragma", "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "alt-svc", "permissions-policy",
}
REWRITE_TYPES = ("text/html", "application/xhtml", "text/css", "javascript",
                 "ecmascript", "json", "text/xml", "application/xml", "+xml")
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def log(msg):
    sys.stderr.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    sys.stderr.flush()


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def write_json(path, obj, mode=0o600):
    """Ecriture atomique ; par defaut lisible uniquement par le proprietaire (0600)."""
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.chmod(tmp, mode)   # le umask ne doit pas restreindre les fichiers publics (0644)
    # Lance en root (sudo, SSH) : rendre le fichier au proprietaire du dossier.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        st = os.stat(folder)
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# Configuration / authentification
# --------------------------------------------------------------------------
class Config:
    def __init__(self, path):
        self.path = path
        self.data = {}
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except FileNotFoundError:
            self.data = {}
        except (OSError, ValueError) as e:
            log("Configuration illisible (%s) : %s" % (self.path, e))
            self.data = {}

    def save(self):
        write_json(self.path, self.data)

    @property
    def port(self):
        return int(self.data.get("port", DEFAULT_PORT))

    @property
    def bind(self):
        return self.data.get("bind", "0.0.0.0")

    # ---- Acces externe (bouton Ouvrir de DSM) ----
    @property
    def public_url(self):
        return str(self.data.get("public_url") or "")

    @property
    def prefer_local(self):
        return bool(self.data.get("prefer_local", False))

    def set_launch(self, public_url, prefer_local):
        self.load()
        self.data["public_url"] = public_url
        self.data["prefer_local"] = bool(prefer_local)
        self.save()

    def launch_data(self):
        """Configuration de lancement : publique, SANS AUCUN SECRET."""
        return {"port": self.port, "public_url": self.public_url, "prefer_local": self.prefer_local}

    def has_password(self):
        self.load()
        return bool(self.data.get("password"))

    def set_password(self, password):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITER)
        self.data["password"] = {"salt": salt.hex(), "hash": digest.hex(), "iter": PBKDF2_ITER}
        self.save()

    def check_password(self, password):
        self.load()
        p = self.data.get("password")
        if not p:
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                     bytes.fromhex(p["salt"]), int(p["iter"]))
        return hmac.compare_digest(digest.hex(), p["hash"])


PUBLIC_URL_RE = re.compile(r"^https?://[^\s/?#]+[^\s]*$", re.I)
UI_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ui")


def _package_name():
    """Nom technique du paquet DSM (ex. chronosynowebbrowser), deduit de l'installation."""
    name = os.environ.get("SYNOPKG_PKGNAME", "")
    if not name:
        root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        name = os.path.basename(root)
        if name == "target":
            name = os.path.basename(os.path.dirname(root))
    return name if re.match(r"^[A-Za-z0-9._-]+$", name or "") else "chronosynowebbrowser"


PKG_NAME = _package_name()
SET_PASSWORD_CMD = "sudo /var/packages/%s/target/bin/set-password.sh" % PKG_NAME


def valid_public_url(url):
    if not url:
        return True
    if len(url) > 500 or not PUBLIC_URL_RE.match(url):
        return False
    try:
        return bool(urlsplit(url).hostname)
    except ValueError:
        return False


def write_launch(cfg, data_dir):
    """Publie la configuration de lancement lue par ui/launch.html.

    1. var/launch.json : toujours ecrit, renvoye par ui/launch.cgi ;
    2. ui/launch.json  : copie servie directement par DSM, si le dossier ui est accessible
       en ecriture (selon les NAS, il ne l'est pas : launch.cgi prend alors le relais).
    Renvoie True si la copie dans ui/ a pu etre ecrite.
    """
    cfg.load()
    data = cfg.launch_data()
    write_json(os.path.join(data_dir, "launch.json"), data, mode=0o644)
    try:
        write_json(os.path.join(UI_DIR, "launch.json"), data, mode=0o644)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# Coffre de mots de passe (chiffre avec une cle derivee du mot de passe de connexion)
# --------------------------------------------------------------------------
# Python standard n'a pas d'AES : chiffrement de flux HMAC-SHA256 en mode compteur,
# puis authentification HMAC-SHA256 (encrypt-then-MAC). Cle : PBKDF2-SHA256.
VAULT_ITER = 200000


def _derive(password, salt, iterations=VAULT_ITER):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=64)


def _keystream(key, nonce, length):
    blocks = [hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
              for i in range((length + 31) // 32)]
    return b"".join(blocks)[:length]


def _xor(a, b):
    if not a:
        return b""
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def seal(key, plaintext):
    nonce = secrets.token_bytes(16)
    ct = _xor(plaintext, _keystream(key[:32], nonce, len(plaintext)))
    mac = hmac.new(key[32:], nonce + ct, hashlib.sha256).hexdigest()
    return {"nonce": nonce.hex(), "data": base64.b64encode(ct).decode("ascii"), "mac": mac}


def unseal(key, box):
    nonce = bytes.fromhex(box["nonce"])
    ct = base64.b64decode(box["data"])
    mac = hmac.new(key[32:], nonce + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, box["mac"]):
        raise ValueError("coffre : authentification invalide")
    return _xor(ct, _keystream(key[:32], nonce, len(ct)))


class Vault:
    KINDS = ("form", "basic")

    def __init__(self, path):
        self.path = path
        self.key = None
        self.salt = None
        self.data = {"entries": [], "never": []}
        self.lock = threading.RLock()

    @property
    def locked(self):
        return self.key is None

    def unlock(self, password):
        with self.lock:
            raw = read_json(self.path)
            if raw:
                try:
                    salt = bytes.fromhex(raw["salt"])
                    key = _derive(password, salt, int(raw.get("iter", VAULT_ITER)))
                    data = json.loads(unseal(key, raw).decode("utf-8"))
                    data.setdefault("entries", [])
                    data.setdefault("never", [])
                    self.key, self.salt, self.data = key, salt, data
                    return
                except (ValueError, KeyError, TypeError):
                    backup = "%s.illisible-%d" % (self.path, int(time.time()))
                    os.replace(self.path, backup)
                    log("Coffre illisible avec ce mot de passe : mis de cote dans %s" % backup)
            self.salt = secrets.token_bytes(16)
            self.key = _derive(password, self.salt)
            self.data = {"entries": [], "never": []}
            self.save()

    def rekey(self, password):
        with self.lock:
            self.salt = secrets.token_bytes(16)
            self.key = _derive(password, self.salt)
            self.save()

    def save(self):
        box = seal(self.key, json.dumps(self.data).encode("utf-8"))
        box.update({"v": 1, "salt": self.salt.hex(), "iter": VAULT_ITER})
        write_json(self.path, box)

    def entries(self, origin=None, kind=None):
        with self.lock:
            return [dict(e) for e in self.data["entries"]
                    if (origin is None or e["origin"] == origin) and (kind is None or e["kind"] == kind)]

    def basic_for(self, origin):
        if self.locked:
            return None
        found = self.entries(origin, "basic")
        return found[0] if found else None

    def is_never(self, origin):
        with self.lock:
            return origin in self.data["never"]

    def upsert(self, origin, kind, username, password):
        with self.lock:
            now = int(time.time())
            for e in self.data["entries"]:
                if e["origin"] == origin and e["kind"] == kind and e["username"] == username:
                    e.update(password=password, updated=now)
                    break
            else:
                self.data["entries"].append({"id": secrets.token_hex(8), "origin": origin, "kind": kind,
                                             "username": username, "password": password,
                                             "created": now, "updated": now})
            if origin in self.data["never"]:
                self.data["never"].remove(origin)
            self.save()

    def update(self, entry_id, origin, kind, username, password):
        with self.lock:
            for e in self.data["entries"]:
                if e["id"] == entry_id:
                    e.update(origin=origin, kind=kind, username=username, updated=int(time.time()))
                    if password is not None:
                        e["password"] = password
                    self.save()
                    return True
            return False

    def delete(self, entry_id):
        with self.lock:
            before = len(self.data["entries"])
            self.data["entries"] = [e for e in self.data["entries"] if e["id"] != entry_id]
            if len(self.data["entries"]) != before:
                self.save()

    def set_never(self, origin, never):
        with self.lock:
            if never and origin not in self.data["never"]:
                self.data["never"].append(origin)
            elif not never and origin in self.data["never"]:
                self.data["never"].remove(origin)
            self.save()

    def find(self, entry_id):
        with self.lock:
            for e in self.data["entries"]:
                if e["id"] == entry_id:
                    return dict(e)
        return None


class Bookmarks:
    """Favoris stockes sur le NAS : partages entre tous les postes."""
    MAX = 500

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def get(self):
        with self.lock:
            data = read_json(self.path)
            return data if isinstance(data, list) else []

    def put(self, items):
        clean = []
        for b in items[:self.MAX]:
            if not isinstance(b, dict):
                continue
            url, title = str(b.get("url", ""))[:2000], str(b.get("title", ""))[:200]
            if re.match(r"^https?://", url, re.I):
                clean.append({"url": url, "title": title or url})
        with self.lock:
            write_json(self.path, clean)
        return clean


def consume_ticket(data_dir, ticket):
    """Ticket a usage unique ecrit par ui/launch.cgi apres verification de la session DSM.

    Le fichier var/tickets/<ticket> est supprime des sa lecture : un ticket ne sert qu'une fois
    et expire apres TICKET_TTL secondes. Les tickets abandonnes sont purges au passage.
    """
    folder = os.path.join(data_dir, "tickets")
    now = time.time()
    try:
        for name in os.listdir(folder):
            p = os.path.join(folder, name)
            try:
                if now - os.stat(p).st_mtime > TICKET_TTL:
                    os.remove(p)
            except OSError:
                pass
    except OSError:
        pass
    if not TICKET_RE.match(ticket or ""):
        return False
    path = os.path.join(folder, ticket)
    try:
        age = now - os.stat(path).st_mtime
        os.remove(path)   # une seule requete peut reussir la suppression
    except OSError:
        return False
    return -5 <= age <= TICKET_TTL


class Sessions:
    def __init__(self, ttl=SESSION_TTL):
        self._d = {}
        self._ttl = ttl
        self._lock = threading.Lock()

    def create(self):
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            for k in [k for k, exp in self._d.items() if exp < now]:
                del self._d[k]
            self._d[token] = now + self._ttl
        return token

    def valid(self, token):
        if not token:
            return False
        with self._lock:
            exp = self._d.get(token)
            if exp and exp > time.time():
                return True
            self._d.pop(token, None)
            return False

    def drop(self, token):
        with self._lock:
            self._d.pop(token, None)

    def keep_only(self, token):
        """Ferme toutes les sessions sauf celle indiquee (apres un changement de mot de passe)."""
        with self._lock:
            exp = self._d.get(token)
            self._d = {token: exp} if exp else {}


class LoginThrottle:
    MAX_FAILS = 5
    WINDOW = 300

    def __init__(self):
        self._d = {}
        self._lock = threading.Lock()

    def blocked(self, ip):
        with self._lock:
            fails, last = self._d.get(ip, (0, 0))
            remaining = int(self.WINDOW - (time.time() - last))
            if fails >= self.MAX_FAILS and remaining > 0:
                return remaining
            if remaining <= 0:
                self._d.pop(ip, None)
            return 0

    def fail(self, ip):
        with self._lock:
            fails, _ = self._d.get(ip, (0, 0))
            self._d[ip] = (fails + 1, time.time())

    def success(self, ip):
        with self._lock:
            self._d.pop(ip, None)


# --------------------------------------------------------------------------
# Cibles (appareils du LAN)
# --------------------------------------------------------------------------
class Target:
    __slots__ = ("scheme", "host", "port")

    def __init__(self, scheme, host, port):
        self.scheme, self.host, self.port = scheme, host, port

    @property
    def netloc(self):
        h = "[%s]" % self.host if ":" in self.host else self.host
        return h if self.port == DEFAULT_PORTS[self.scheme] else "%s:%d" % (h, self.port)

    @property
    def base(self):
        return "%s://%s" % (self.scheme, self.netloc)

    @classmethod
    def parse(cls, url):
        url = (url or "").strip()
        if not url:
            raise ValueError("Adresse vide.")
        if "://" not in url:
            url = "http://" + url
        p = urlsplit(url)
        scheme = p.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            raise ValueError("Seules les adresses http:// et https:// sont prises en charge.")
        host = (p.hostname or "").lower()
        if not host:
            raise ValueError("Adresse invalide.")
        try:
            port = p.port or DEFAULT_PORTS[scheme]
        except ValueError:
            raise ValueError("Port invalide.")
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        path = re.sub(r"^[/\\]+", "/", path)
        return cls(scheme, host, port), path


def ip_allowed(ip):
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_private or ip.is_link_local or (ip.version == 4 and ip in CGNAT)


def check_allowed(host):
    """Refuse tout ce qui n'est pas une adresse du réseau local (pas de proxy ouvert)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("Nom d'hôte introuvable : %s" % host)
    for info in infos:
        addr = info[4][0].split("%")[0]
        if not ip_allowed(ipaddress.ip_address(addr)):
            raise ValueError("%s (%s) n'est pas une adresse du réseau local : accès refusé."
                             % (host, addr))


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def make_ssl_context():
    # Les appareils du LAN ont presque toujours un certificat auto-signe,
    # parfois un vieux TLS : on accepte tout (le trafic reste sur le LAN).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


SSL_CTX = make_ssl_context()


def open_upstream(target, timeout=UPSTREAM_TIMEOUT):
    if target.scheme == "https":
        return http.client.HTTPSConnection(target.host, target.port, timeout=timeout, context=SSL_CTX)
    return http.client.HTTPConnection(target.host, target.port, timeout=timeout)


# --------------------------------------------------------------------------
# Reecritures
# --------------------------------------------------------------------------
class Rewriter:
    """Remplace dans le HTML/JS/CSS les URL absolues de l'appareil par l'adresse du proxy."""

    def __init__(self, target, own_host, secure):
        host = re.escape(target.host.encode("ascii", "ignore"))
        if ":" in target.host:
            host = rb"\[" + host + rb"\]"
        port = str(target.port).encode()
        default = target.port == DEFAULT_PORTS[target.scheme]
        portpat = rb"(?::" + port + rb")" + (rb"?" if default else b"")
        self.pattern = re.compile(
            rb"(?P<s>(?:https?|wss?):)?(?P<sl>(?:\\?/){2})" + host + portpat + rb"(?![\w.:-])",
            re.I)
        self.own = own_host.encode("ascii", "ignore")
        self.secure = secure

    def _sub(self, m):
        s = m.group("s")
        if s:
            if s.lower().startswith(b"ws"):
                s = b"wss:" if self.secure else b"ws:"
            else:
                s = b"https:" if self.secure else b"http:"
        else:
            s = b""
        return s + m.group("sl") + self.own

    def body(self, data):
        return self.pattern.sub(self._sub, data)

    def text(self, value):
        return self.body(value.encode("latin-1", "replace")).decode("latin-1")


def decode_body(data, encoding):
    encoding = encoding.strip().lower()
    if encoding in ("", "identity"):
        return data
    if encoding in ("gzip", "x-gzip"):
        return gzip.decompress(data)
    if encoding == "deflate":
        try:
            return zlib.decompress(data)
        except zlib.error:
            return zlib.decompress(data, -zlib.MAX_WBITS)
    raise ValueError("encodage non gere : %s" % encoding)


# Les cookies __Host- / __Secure- exigent HTTPS : on les renomme a l'aller et au retour.
COOKIE_RENAMES = (("__Host-", "__cswH_"), ("__Secure-", "__cswS_"))


def rewrite_set_cookie(value):
    for real, alias in COOKIE_RENAMES:
        if value.startswith(real):
            value = alias + value[len(real):]
    value = re.sub(r";\s*Domain=[^;]*", "", value, flags=re.I)
    value = re.sub(r";\s*Secure\s*(?=;|$)", "", value, flags=re.I)
    value = re.sub(r";\s*Partitioned\s*(?=;|$)", "", value, flags=re.I)
    value = re.sub(r";\s*SameSite=None", "; SameSite=Lax", value, flags=re.I)
    return value


def parse_cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def upstream_cookies(header):
    """Retire nos cookies et restaure les noms __Host-/__Secure-."""
    parts = []
    for part in (header or "").split(";"):
        part = part.strip()
        if not part:
            continue
        name = part.split("=", 1)[0].strip()
        if name in OWN_COOKIES:
            continue
        for real, alias in COOKIE_RENAMES:
            if part.startswith(alias):
                part = real + part[len(alias):]
        parts.append(part)
    return "; ".join(parts)


# --------------------------------------------------------------------------
# Scan du réseau local
# --------------------------------------------------------------------------
def local_networks():
    found = []
    for cmd in ("/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"):
        if not os.path.exists(cmd):
            continue
        try:
            out = subprocess.run([cmd, "-o", "-4", "addr", "show"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, timeout=3,
                                 universal_newlines=True).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)", line)
            if not m:
                continue
            ifname, ip, prefix = m.groups()
            if ifname == "lo" or ifname.startswith(("docker", "veth", "br-", "tun", "lxc", "lxdbr")):
                continue
            found.append((ip, int(prefix)))
        break
    if not found:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("10.255.255.255", 1))
            found.append((s.getsockname()[0], 24))
            s.close()
        except OSError:
            pass
    nets, seen = [], set()
    for ip, prefix in found:
        if not ip_allowed(ipaddress.ip_address(ip)):
            continue
        # On limite le scan a un /24 autour de l'adresse du NAS.
        net = ipaddress.ip_interface("%s/%d" % (ip, max(prefix, 24))).network
        if net not in seen:
            seen.add(net)
            nets.append((ip, net))
    return nets


def port_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=0.6):
            return True
    except OSError:
        return False


def probe_http(host, port):
    """Renvoie (scheme, titre) si un service web repond, sinon None."""
    order = ("https", "http") if port in HTTPS_FIRST_PORTS else ("http", "https")
    for scheme in order:
        t = Target(scheme, host, port)
        conn = open_upstream(t, timeout=2.5)
        try:
            conn.request("GET", "/", headers={"Host": t.netloc, "User-Agent": APP_NAME,
                                              "Accept": "text/html,*/*"})
            resp = conn.getresponse()
            body = resp.read(65536)
            if scheme == "http" and resp.status == 400 and b"HTTPS" in body.upper():
                continue
            title = None
            m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if m:
                raw = m.group(1)
                try:
                    title = raw.decode("utf-8")
                except UnicodeDecodeError:
                    title = raw.decode("latin-1")
                title = re.sub(r"\s+", " ", html.unescape(title)).strip()[:80]
            if not title:
                server = resp.getheader("Server")
                title = server[:80] if server else None
            if not title and 300 <= resp.status < 400:
                title = "Redirection"
            return scheme, title
        except (OSError, http.client.HTTPException, ssl.SSLError):
            continue
        finally:
            conn.close()
    return None


def reverse_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None


class Scanner:
    def __init__(self):
        self._lock = threading.Lock()
        self._cache = None
        self._time = 0

    def scan(self, force=False):
        with self._lock:
            if not force and self._cache and time.time() - self._time < 300:
                return self._cache
            self._cache = self._scan()
            self._time = time.time()
            return self._cache

    def _scan(self):
        started = time.time()
        nets = local_networks()
        own = {ip for ip, _ in nets}
        candidates = [(str(h), p) for _, net in nets for h in net.hosts() for p in SCAN_PORTS]
        opened = []
        with ThreadPoolExecutor(max_workers=128) as ex:
            futures = {ex.submit(port_open, h, p): (h, p) for h, p in candidates}
            for f in as_completed(futures):
                if f.result():
                    opened.append(futures[f])
        hosts = sorted({h for h, _ in opened}, key=lambda x: ipaddress.ip_address(x))
        devices = []
        with ThreadPoolExecutor(max_workers=32) as ex:
            probes = {hp: ex.submit(probe_http, *hp) for hp in opened}
            names = {h: ex.submit(reverse_name, h) for h in hosts}
            for h in hosts:
                services = []
                for p in sorted(p for hh, p in opened if hh == h):
                    res = probes[(h, p)].result()
                    if not res:
                        continue
                    scheme, title = res
                    url = Target(scheme, h, p).base + "/"
                    services.append({"port": p, "scheme": scheme, "url": url, "title": title})
                if not services:
                    continue
                try:
                    name = names[h].result(timeout=3)
                except Exception:
                    name = None
                devices.append({"ip": h, "name": name, "self": h in own, "services": services})
        return {"networks": [str(n) for _, n in nets], "devices": devices,
                "time": int(time.time()), "duration": round(time.time() - started, 1)}


# --------------------------------------------------------------------------
# Serveur HTTP
# --------------------------------------------------------------------------
class RequestTooLarge(Exception):
    pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = APP_NAME + "/" + VERSION
    sys_version = ""
    timeout = 300

    def log_message(self, fmt, *args):
        if self.server.verbose:
            log("%s - %s" % (self.client_address[0], fmt % args))

    # ---- points d'entree ------------------------------------------------
    def do_GET(self):
        self._cookies = None
        try:
            self.route()
        except RequestTooLarge:
            self.close_connection = True
            self.send_html(413, error_page("Envoi trop volumineux", "Limite : %d Mo." % (MAX_BODY >> 20)))
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as e:
            self.close_connection = True
            log("Erreur sur %s %s : %s\n%s" % (self.command, self.path, e, traceback.format_exc()))
            try:
                self.send_html(500, error_page("Erreur interne", str(e)))
            except Exception:
                pass

    do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET

    # ---- utilitaires ------------------------------------------------------
    @property
    def cookies(self):
        if self._cookies is None:
            self._cookies = parse_cookies(self.headers.get("Cookie"))
        return self._cookies

    def launched(self):
        """Le navigateur a-t-il ete ouvert depuis DSM (bouton Ouvrir) ?"""
        return self.server.launches.valid(self.cookies.get(LAUNCH_COOKIE))

    def authed(self):
        return self.launched() and self.server.sessions.valid(self.cookies.get(SESSION_COOKIE))

    def current_target(self):
        raw = self.cookies.get(TARGET_COOKIE)
        if not raw:
            return None
        try:
            return Target.parse(unquote(raw))[0]
        except ValueError:
            return None

    def own_origin(self):
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        host = host.split(",")[0].strip()
        if not re.fullmatch(r"[A-Za-z0-9.\-\[\]:]+", host):
            host = "%s:%d" % (self.server.server_address[0], self.server.server_address[1])
        secure = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower() == "https"
        return host, secure

    def read_body(self, limit):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks, total = [], 0
            while True:
                line = self.rfile.readline(65537)
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                total += size
                if total > limit:
                    raise RequestTooLarge()
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
        length = self.headers.get("Content-Length")
        if length is None:
            return None
        n = int(length)
        if n > limit:
            raise RequestTooLarge()
        return self.rfile.read(n) if n else b""

    def send_bytes(self, code, data, ctype, headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if not any(k.lower() == "cache-control" for k, _ in headers):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_html(self, code, text, headers=()):
        self.send_bytes(code, text.encode("utf-8"), "text/html; charset=utf-8", headers)

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj).encode("utf-8"), "application/json")

    def redirect(self, location, cookies=()):
        self.send_bytes(302, b"", "text/plain",
                        [("Location", location)] + [("Set-Cookie", c) for c in cookies])

    # ---- routage ------------------------------------------------------------
    def route(self):
        path = self.path
        if not path.startswith("/"):
            return self.send_html(400, error_page("Requête invalide", path[:200]))
        if path == PREFIX or path.startswith(PREFIX + "/") or path.startswith(PREFIX + "?"):
            return self.internal()
        if not self.authed():
            return self.redirect(PREFIX + "/")
        target = self.current_target()
        if target is None:
            return self.redirect(PREFIX + "/")
        if self.is_upgrade():
            return self.tunnel(target)
        return self.proxy(target)

    def internal(self):
        parts = urlsplit(self.path)
        route = parts.path[len(PREFIX):] or "/"
        qs = parse_qs(parts.query)
        body = self.read_body(MAX_INTERNAL_BODY)
        cfg = self.server.config

        # Lancement depuis DSM : ui/launch.cgi a verifie la session DSM et emis un ticket.
        if route == "/" and "ticket" in qs:
            if not consume_ticket(self.server.data_dir, qs["ticket"][0]):
                log("Ticket de lancement refusé (%s)" % self.client_address[0])
                return self.send_html(403, DSM_ONLY_HTML)
            token = self.server.launches.create()
            return self.redirect(PREFIX + "/", cookies=[
                "%s=%s; Path=/; HttpOnly; SameSite=Lax" % (LAUNCH_COOKIE, token)])

        # Sans lancement DSM valide, rien n'est accessible (pas meme la page de connexion).
        if not self.launched():
            if route.startswith("/api/"):
                return self.send_json(401, {"error": "auth"})
            return self.send_html(403, DSM_ONLY_HTML)

        if route == "/":
            if not cfg.has_password():
                return self.send_html(503, NO_PASSWORD_HTML)
            if not self.authed():
                return self.send_html(200, login_page(""))
            return self.send_html(200, UI_HTML.replace("{{version}}", VERSION))
        if route == "/login" and self.command == "POST":
            return self.login(body)
        if route == "/logout":
            self.server.sessions.drop(self.cookies.get(SESSION_COOKIE))
            return self.redirect(PREFIX + "/", cookies=[
                "%s=; Path=/; Max-Age=0" % SESSION_COOKIE,
                "%s=; Path=/; Max-Age=0" % TARGET_COOKIE])

        if not self.authed():
            if route.startswith("/api/"):
                return self.send_json(401, {"error": "auth"})
            return self.redirect(PREFIX + "/")

        if route == "/go":
            return self.go(qs.get("url", [""])[0])
        if route == "/favicon":
            return self.favicon(qs.get("url", [""])[0])
        if route == "/api/state":
            t = self.current_target()
            pending = None
            if t:
                p = self.server.basic_pending.get(t.base)
                if p and time.time() - p[2] < 600:
                    pending = p[0]
            return self.send_json(200, {"target": t.base if t else None, "version": VERSION,
                                        "basic_pending": pending})
        if route == "/api/scan":
            return self.send_json(200, self.server.scanner.scan(force="refresh" in qs))

        # Les requetes POST de l'API exigent du JSON : un formulaire d'un autre site
        # ne peut pas envoyer ce type de requete (protection CSRF).
        data = None
        if self.command == "POST":
            if "application/json" not in (self.headers.get("Content-Type") or "").lower():
                return self.send_json(415, {"error": "Requête invalide."})
            try:
                data = json.loads((body or b"{}").decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError()
            except ValueError:
                return self.send_json(400, {"error": "Requête invalide."})

        if route == "/api/password" and data is not None:
            return self.change_password(data)
        if route == "/api/launch":
            return self.launch_api(data)
        if route == "/api/bookmarks":
            if data is not None:
                items = data.get("bookmarks")
                if not isinstance(items, list):
                    return self.send_json(400, {"error": "Requête invalide."})
                return self.send_json(200, {"bookmarks": self.server.bookmarks.put(items)})
            return self.send_json(200, {"bookmarks": self.server.bookmarks.get()})
        if route.startswith("/api/vault"):
            return self.vault_api(route, qs, data)
        return self.send_html(404, error_page("Page introuvable", parts.path))

    # ---- coffre de mots de passe ----------------------------------------------
    def vault_api(self, route, qs, data):
        vault = self.server.vault
        if vault.locked:
            return self.send_json(423, {"error": "Coffre verrouillé : déconnectez-vous puis reconnectez-vous."})

        def norm_origin(value):
            return Target.parse(value)[0].base

        if route == "/api/vault" and data is None:
            if "origin" in qs:
                try:
                    origin = norm_origin(qs["origin"][0])
                except ValueError:
                    return self.send_json(400, {"error": "Adresse invalide."})
                return self.send_json(200, {
                    "origin": origin, "never": vault.is_never(origin),
                    "entries": [{k: e[k] for k in ("id", "kind", "username", "password")}
                                for e in vault.entries(origin)]})
            return self.send_json(200, {
                "entries": [{k: e[k] for k in ("id", "origin", "kind", "username", "updated")}
                            for e in vault.entries()],
                "never": list(vault.data["never"])})
        if route == "/api/vault/reveal" and data is None:
            e = vault.find(qs.get("id", [""])[0])
            if not e:
                return self.send_json(404, {"error": "Identifiant introuvable."})
            return self.send_json(200, {"password": e["password"]})
        if route != "/api/vault" or data is None:
            return self.send_json(404, {"error": "Action inconnue."})

        action = data.get("action")
        try:
            origin = norm_origin(str(data.get("origin", ""))) if data.get("origin") else None
        except ValueError:
            return self.send_json(400, {"error": "Adresse du site invalide."})
        kind = data.get("kind", "form")
        if kind not in Vault.KINDS:
            return self.send_json(400, {"error": "Type invalide."})
        username = str(data.get("username", ""))[:500]
        password = data.get("password")
        password = None if password is None else str(password)[:2000]

        if action == "save":
            if not origin:
                return self.send_json(400, {"error": "Adresse du site manquante."})
            if data.get("pending"):
                p = self.server.basic_pending.pop(origin, None)
                if not p:
                    return self.send_json(410, {"error": "Identifiants expirés, reconnectez-vous à l'appareil."})
                kind, username, password = "basic", p[0], p[1]
            if password is None:
                return self.send_json(400, {"error": "Mot de passe manquant."})
            vault.upsert(origin, kind, username, password)
            return self.send_json(200, {"ok": True})
        if action == "update":
            if not origin:
                return self.send_json(400, {"error": "Adresse du site manquante."})
            if not vault.update(str(data.get("id", "")), origin, kind, username, password):
                return self.send_json(404, {"error": "Identifiant introuvable."})
            return self.send_json(200, {"ok": True})
        if action == "delete":
            vault.delete(str(data.get("id", "")))
            return self.send_json(200, {"ok": True})
        if action in ("never", "unnever"):
            if not origin:
                return self.send_json(400, {"error": "Adresse du site manquante."})
            if action == "never":
                self.server.basic_pending.pop(origin, None)
            vault.set_never(origin, action == "never")
            return self.send_json(200, {"ok": True})
        if action == "dismiss":
            if origin:
                self.server.basic_pending.pop(origin, None)
            return self.send_json(200, {"ok": True})
        return self.send_json(400, {"error": "Action inconnue."})

    def launch_api(self, data):
        """Reglages « Acces externe » : adresse ouverte par le bouton Ouvrir de DSM."""
        cfg = self.server.config
        if data is not None:
            public_url = str(data.get("public_url") or "").strip()
            if not valid_public_url(public_url):
                return self.send_json(400, {"error": "L'adresse publique doit commencer par http:// ou https:// et contenir un nom d'hôte."})
            cfg.set_launch(public_url, bool(data.get("prefer_local")))
            self.server.launch_in_ui = write_launch(cfg, self.server.data_dir)
            log("Accès externe modifié : %s" % (public_url or "(aucune adresse publique)"))
        else:
            cfg.load()
        out = cfg.launch_data()
        out["published_in_ui"] = self.server.launch_in_ui
        return self.send_json(200, out)

    def favicon(self, url):
        """Icone d'un appareil pour la barre de favoris (mise en cache 1 jour)."""
        try:
            target = Target.parse(url)[0]
            check_allowed(target.host)
        except ValueError:
            return self.send_bytes(404, b"", "text/plain")
        conn = open_upstream(target, timeout=3)
        try:
            conn.request("GET", "/favicon.ico", headers={"Host": target.netloc, "User-Agent": APP_NAME})
            resp = conn.getresponse()
            data = resp.read(256 * 1024 + 1)
            ctype = (resp.getheader("Content-Type") or "").lower()
            looks_image = ctype.startswith("image/") or data[:4] in (b"\x00\x00\x01\x00", b"\x89PNG")
            if resp.status == 200 and looks_image and 0 < len(data) <= 256 * 1024:
                return self.send_bytes(200, data, ctype if ctype.startswith("image/") else "image/x-icon",
                                       [("Cache-Control", "private, max-age=86400")])
        except (OSError, http.client.HTTPException, ssl.SSLError):
            pass
        finally:
            conn.close()
        return self.send_bytes(404, b"", "text/plain", [("Cache-Control", "private, max-age=3600")])

    def change_password(self, data):
        ip = self.client_address[0]
        wait = self.server.throttle.blocked(ip)
        if wait:
            return self.send_json(429, {"error": "Trop de tentatives. Réessayez dans %d min." % (wait // 60 + 1)})
        current, new = str(data.get("current", "")), str(data.get("new", ""))
        if not self.server.config.check_password(current):
            self.server.throttle.fail(ip)
            time.sleep(1)
            return self.send_json(403, {"error": "Le mot de passe actuel est incorrect."})
        self.server.throttle.success(ip)
        if len(new) < 8:
            return self.send_json(400, {"error": "Le nouveau mot de passe doit contenir au moins 8 caractères."})
        if new == current:
            return self.send_json(400, {"error": "Le nouveau mot de passe doit être différent de l'actuel."})
        vault = self.server.vault
        if vault.locked:
            vault.unlock(current)
        self.server.config.set_password(new)
        vault.rekey(new)   # le coffre est rechiffre avec le nouveau mot de passe
        self.server.sessions.keep_only(self.cookies.get(SESSION_COOKIE))
        log("Mot de passe modifié depuis %s" % ip)
        return self.send_json(200, {"ok": True})

    def login(self, body):
        ip = self.client_address[0]
        if not self.launched():                   # deja filtre dans internal() ; par prudence
            return self.send_html(403, DSM_ONLY_HTML)
        wait = self.server.throttle.blocked(ip)
        if wait:
            return self.send_html(429, login_page(
                "Trop de tentatives. Réessayez dans %d min." % (wait // 60 + 1)))
        form = parse_qs((body or b"").decode("utf-8", "replace"))
        password = form.get("password", [""])[0]
        if self.server.config.check_password(password):
            self.server.throttle.success(ip)
            if self.server.vault.locked:
                self.server.vault.unlock(password)
            token = self.server.sessions.create()
            return self.redirect(PREFIX + "/", cookies=[
                "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (SESSION_COOKIE, token, SESSION_TTL)])
        self.server.throttle.fail(ip)
        log("Echec de connexion depuis %s" % ip)
        time.sleep(1)
        return self.send_html(401, login_page("Mot de passe incorrect."))

    def go(self, url):
        try:
            target, path = Target.parse(url)
            check_allowed(target.host)
        except ValueError as e:
            return self.send_html(400, error_page("Adresse refusée", str(e)))
        cookie = "%s=%s; Path=/; SameSite=Lax" % (TARGET_COOKIE, quote(target.base, safe=""))
        return self.redirect(path, cookies=[cookie])

    # ---- proxy ------------------------------------------------------------
    def to_upstream_url(self, value, target):
        p = urlsplit(value)
        if not (p.scheme and p.netloc):
            return value
        out = target.base + p.path
        if p.query:
            out += "?" + p.query
        return out

    def rewrite_location(self, location, target):
        absolute = urljoin(target.base + self.path, location.strip())
        p = urlsplit(absolute)
        scheme = p.scheme.lower()
        if scheme not in DEFAULT_PORTS or not p.hostname:
            return location
        try:
            port = p.port or DEFAULT_PORTS[scheme]
        except ValueError:
            return location
        host = p.hostname.lower()
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        if p.fragment:
            path += "#" + p.fragment
        if host == target.host and port == target.port and scheme == target.scheme:
            return "/" + path.lstrip("/")
        try:
            check_allowed(host)
        except ValueError:
            return location
        # Autre appareil du LAN (ou passage http -> https) : on change de cible.
        return PREFIX + "/go?url=" + quote(absolute, safe="")

    def proxy(self, target):
        try:
            check_allowed(target.host)
        except ValueError as e:
            return self.send_html(403, error_page("Accès refusé", str(e)))
        body = self.read_body(MAX_BODY)
        if body is None and self.command in ("POST", "PUT", "PATCH"):
            body = b""
        own_host, secure = self.own_origin()
        rw = Rewriter(target, own_host, secure)
        accept_gzip = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        # Authentification HTTP Basic memorisee : envoyee a la place de celle du navigateur.
        stored = self.server.vault.basic_for(target.base)
        client_auth = self.headers.get("Authorization") or ""

        conn = open_upstream(target)
        try:
            try:
                conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
                conn.putheader("Host", target.netloc)
                conn.putheader("Accept-Encoding", "gzip" if accept_gzip else "identity")
                if stored:
                    token = base64.b64encode(("%s:%s" % (stored["username"], stored["password"])).encode("utf-8"))
                    conn.putheader("Authorization", "Basic " + token.decode("ascii"))
                for k, v in self.headers.items():
                    lk = k.lower()
                    if lk in HOP_BY_HOP or lk in SKIP_REQUEST or lk.startswith("x-forwarded-"):
                        continue
                    if lk == "authorization" and stored:
                        continue
                    if lk == "cookie":
                        v = upstream_cookies(v)
                        if not v:
                            continue
                    elif lk in ("origin", "referer"):
                        v = self.to_upstream_url(v, target)
                    conn.putheader(k, v)
                if body is not None:
                    conn.putheader("Content-Length", str(len(body)))
                conn.endheaders(body)
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                self.close_connection = True
                return self.send_html(502, error_page(
                    "Périphérique injoignable", "%s : %s" % (target.base, e)))
            if not stored:
                self.track_basic_auth(target, client_auth, resp)
            self.relay(resp, target, rw)
        finally:
            conn.close()

    def track_basic_auth(self, target, client_auth, resp):
        """Repere une connexion HTTP Basic reussie pour proposer de l'enregistrer."""
        srv = self.server
        challenge = (resp.getheader("WWW-Authenticate") or "").lower()
        if resp.status == 401 and challenge.startswith("basic"):
            srv.basic_challenged[target.base] = time.time()
            return
        if (resp.status < 400 and client_auth[:6].lower() == "basic "
                and time.time() - srv.basic_challenged.get(target.base, 0) < 600):
            srv.basic_challenged.pop(target.base, None)
            if srv.vault.locked or srv.vault.is_never(target.base):
                return
            try:
                user, _, pw = base64.b64decode(client_auth[6:].strip()).decode("utf-8", "replace").partition(":")
            except ValueError:
                return
            srv.basic_pending[target.base] = (user, pw, time.time())

    def relay(self, resp, target, rw):
        status = resp.status
        ctype = (resp.getheader("Content-Type") or "").lower()
        cenc = (resp.getheader("Content-Encoding") or "").strip().lower()
        no_body = self.command == "HEAD" or status in (204, 304) or 100 <= status < 200
        clen = resp.getheader("Content-Length")
        try:
            clen = int(clen) if clen is not None else None
        except ValueError:
            clen = None
        rewrite = (not no_body
                   and any(t in ctype for t in REWRITE_TYPES)
                   and cenc in ("", "identity", "gzip", "x-gzip", "deflate")
                   and (clen is None or clen <= MAX_REWRITE))

        headers = []
        for k, v in resp.getheaders():
            lk = k.lower()
            if lk in HOP_BY_HOP or lk in STRIP_RESPONSE:
                continue
            if lk == "content-encoding" and rewrite:
                continue
            if lk == "location":
                v = self.rewrite_location(v, target)
            elif lk == "set-cookie":
                v = rewrite_set_cookie(v)
            elif lk in ("refresh", "content-location", "link"):
                v = rw.text(v)
            headers.append((k, v))
        # Toutes les cibles partagent l'origine du proxy : pas de cache navigateur.
        headers.append(("Cache-Control", "no-store"))

        if rewrite:
            raw = resp.read()
            try:
                data = rw.body(decode_body(raw, cenc))
            except Exception:
                data = raw
                if cenc:
                    headers.append(("Content-Encoding", resp.getheader("Content-Encoding")))
            self.send_response(status, resp.reason or None)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_response(status, resp.reason or None)
        for k, v in headers:
            self.send_header(k, v)
        if no_body:
            if clen is not None and self.command == "HEAD":
                self.send_header("Content-Length", str(clen))
            elif status not in (204, 304) and not 100 <= status < 200:
                self.send_header("Content-Length", "0")
            self.end_headers()
            return
        chunked = clen is None and self.request_version == "HTTP/1.1"
        if clen is not None:
            self.send_header("Content-Length", str(clen))
        elif chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Connection", "close")
        self.end_headers()

        read = getattr(resp, "read1", None) or (lambda n: resp.read(min(n, 8192)))
        while True:
            chunk = read(65536)
            if not chunk:
                break
            if chunked:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            else:
                self.wfile.write(chunk)
        if chunked:
            self.wfile.write(b"0\r\n\r\n")

    # ---- WebSocket ---------------------------------------------------------
    def is_upgrade(self):
        tokens = [t.strip().lower() for t in (self.headers.get("Connection") or "").split(",")]
        return "upgrade" in tokens and bool(self.headers.get("Upgrade"))

    def tunnel(self, target):
        try:
            check_allowed(target.host)
        except ValueError as e:
            return self.send_html(403, error_page("Accès refusé", str(e)))
        try:
            up = socket.create_connection((target.host, target.port), timeout=15)
            if target.scheme == "https":
                up = SSL_CTX.wrap_socket(up, server_hostname=None if is_ip(target.host) else target.host)
        except OSError as e:
            self.close_connection = True
            return self.send_html(502, error_page("Périphérique injoignable", str(e)))

        lines = ["%s %s HTTP/1.1" % (self.command, self.path), "Host: " + target.netloc]
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in ("host", "proxy-connection", "proxy-authorization") or lk.startswith("x-forwarded-"):
                continue
            if lk == "cookie":
                v = upstream_cookies(v)
                if not v:
                    continue
            elif lk == "origin":
                v = self.to_upstream_url(v, target)
            lines.append("%s: %s" % (k, v))
        up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
        up.settimeout(None)
        self.connection.settimeout(None)
        self.close_connection = True
        client = self.connection

        def client_to_upstream():
            try:
                while True:
                    data = self.rfile.read1(65536)
                    if not data:
                        break
                    up.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    up.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=client_to_upstream, daemon=True).start()
        try:
            while True:
                data = up.recv(65536)
                if not data:
                    break
                client.sendall(data)
        except OSError:
            pass
        finally:
            try:
                up.close()
            except OSError:
                pass
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


# --------------------------------------------------------------------------
# Pages HTML
# --------------------------------------------------------------------------
FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
           "%3Crect width='64' height='64' rx='14' fill='%232563eb'/%3E%3Cg fill='none' stroke='white' "
           "stroke-width='4'%3E%3Ccircle cx='32' cy='32' r='19'/%3E%3Cellipse cx='32' cy='32' rx='8' ry='19'/%3E"
           "%3Cpath d='M13 32h38'/%3E%3C/g%3E%3C/svg%3E")

BASE_CSS = r"""
:root{--brand:#002060;--bg:#f3f5f9;--panel:#fff;--border:#d5dbe6;--text:#002060;--muted:#5b6b8c;--accent:#2563eb;--hover:#e8edf6;--danger:#c62828}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{font:13px/1.45 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif;background:#fff;color:var(--text)}
button,input{font:inherit;color:inherit}
"""

LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChronoSynoWebBrowser - Connexion</title><link rel="icon" href="{{favicon}}">
<style>{{css}}
body{display:flex;flex-direction:column}
#titlebar{height:32px;flex:none;display:flex;align-items:center;padding:0 14px;background:#f3f3f3;border-bottom:1px solid #e3e3e3;font-weight:600;font-size:12.5px}
#navbar{height:44px;flex:none;display:flex;align-items:center;padding:0 18px;background:var(--brand);color:#fff;font-size:15px;font-weight:700}
main{flex:1;display:grid;place-items:center;padding:20px}
.card{border:1px solid var(--border);border-radius:6px;padding:24px 26px;width:min(360px,92vw);background:#fff}
h1{font-size:22px;margin:0 0 4px;color:var(--brand)}
p{color:var(--muted);margin:0 0 18px}
label{display:block;font-weight:600;margin-bottom:4px}
input{width:100%;height:30px;border:1px solid #b9c3d3;border-radius:4px;padding:0 10px;outline:none;color:var(--text)}
input:focus{border-color:var(--brand)}
button{margin-top:16px;height:30px;padding:0 30px;border:1px solid #9aa8c0;border-radius:4px;background:#fff;color:var(--text);cursor:pointer;box-shadow:0 1px 2px rgba(0,0,0,.06)}
button:hover{background:#f2f5fa;border-color:var(--brand)}
.err{color:var(--danger);margin:12px 0 0}
</style></head><body>
<div id="titlebar">ChronoSynoWebBrowser</div>
<div id="navbar">Connexion</div>
<main><form class="card" method="post" action="/__csw/login">
<h1>ChronoSynoWebBrowser</h1>
<p>Interfaces web du réseau local</p>
<label for="pw">Mot de passe</label>
<input type="password" id="pw" name="password" autofocus required autocomplete="current-password">
<button type="submit">Se connecter</button>
{{error}}
</form></main></body></html>"""

ERROR_HTML = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>{{title}}</title>
<style>{{css}}
body{display:grid;place-items:center;padding:24px}
.box{max-width:560px;text-align:center}
h1{font-size:20px;margin:0 0 10px}
p{color:var(--muted);word-break:break-word}
</style></head><body><div class="box"><h1>{{title}}</h1><p>{{detail}}</p></div></body></html>"""

NO_PASSWORD_HTML = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>ChronoSynoWebBrowser</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:680px;margin:60px auto;padding:0 20px;color:#002060}
code{display:block;background:#eee;padding:12px;border-radius:6px;word-break:break-all}</style></head><body>
<h1>Aucun mot de passe configuré</h1>
<p>Définissez un mot de passe en SSH sur le NAS, puis redémarrez le paquet depuis le Centre de paquets :</p>
<code>{{setpw}}</code>
</body></html>"""

DSM_ONLY_HTML = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>ChronoSynoWebBrowser</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:680px;margin:60px auto;padding:0 20px;color:#002060}</style></head><body>
<h1>Ouvrez l'application depuis DSM</h1>
<p>ChronoSynoWebBrowser ne s'ouvre que depuis le menu principal de DSM (bouton Ouvrir),
après connexion à DSM. L'accès direct à cette adresse est refusé.</p>
<p>Si vous venez de DSM, le lien de lancement a expiré : relancez l'application depuis DSM.</p>
</body></html>"""

UI_HTML = r"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChronoSynoWebBrowser</title><link rel="icon" href="{{favicon}}">
<style>{{css}}
[hidden]{display:none !important}
body{display:flex;flex-direction:column;overflow:hidden}
svg.i{width:16px;height:16px;flex:none;fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
/* Barre de titre */
#titlebar{height:32px;flex:none;display:flex;align-items:center;justify-content:space-between;padding:0 14px;background:#f3f3f3;border-bottom:1px solid #e3e3e3}
#titlebar .app{font-weight:600;font-size:12.5px}
#titlebar .links{display:flex;gap:20px}
#titlebar a{color:var(--text);text-decoration:none;font-size:12.5px;cursor:pointer}
#titlebar a:hover{text-decoration:underline}
/* Barre bleu marine */
#navbar{height:44px;flex:none;display:flex;align-items:center;gap:4px;padding:0 10px 0 18px;background:var(--brand);color:#fff}
#view-title{font-size:15px;font-weight:700;width:190px;flex:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding-right:10px}
.nb{width:32px;height:32px;flex:none;border:0;border-radius:4px;background:transparent;color:#fff;cursor:pointer;display:grid;place-items:center}
.nb:hover{background:rgba(255,255,255,.14)}
.nb svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
#addr-form{flex:1;display:flex;min-width:0;margin:0 6px;position:relative}
#addr{flex:1;min-width:0;height:28px;border:0;border-radius:4px;padding:0 60px 0 30px;background:#fff;color:var(--text);outline:none}
#addr::placeholder{color:var(--muted)}
#addr:focus{box-shadow:0 0 0 2px rgba(255,255,255,.45)}
#lock{position:absolute;left:9px;top:6px;color:var(--muted);display:flex}
.inb{position:absolute;top:2px;width:24px;height:24px;border:0;border-radius:4px;background:transparent;color:var(--muted);cursor:pointer;display:grid;place-items:center}
.inb:hover{background:var(--hover);color:var(--text)}
#star{right:2px}
#keyb{right:28px;color:var(--brand)}
#star.on{color:#e8a317}
#star.on svg{fill:currentColor}
#grid{margin-left:6px}
/* Barre de favoris */
#bmbar{height:32px;flex:none;display:flex;align-items:center;gap:2px;padding:0 8px;background:#fff;border-bottom:1px solid #e3e6eb}
#bm-items{flex:1;display:flex;align-items:center;gap:2px;min-width:0;overflow:hidden}
.chip{display:flex;align-items:center;gap:7px;height:26px;padding:0 10px;border:0;border-radius:13px;background:transparent;color:var(--text);cursor:pointer;white-space:nowrap;max-width:190px;flex:none;font-size:12.5px}
.chip:hover{background:#eceef2}
.chip span{overflow:hidden;text-overflow:ellipsis}
.fav{width:16px;height:16px;flex:none;display:inline-flex;object-fit:contain}
.bm-empty{color:var(--muted);font-size:12px;padding:0 8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bm-sep{width:1px;height:18px;background:#dde1e8;margin:0 4px;flex:none}
#progress{height:2px;flex:none;position:relative;overflow:hidden}
#progress.on::after{content:"";position:absolute;left:-30%;width:30%;height:100%;background:var(--accent);animation:load 1s linear infinite}
@keyframes load{to{left:100%}}
/* Menus */
.menu{position:fixed;z-index:100;background:#fff;border:1px solid var(--border);border-radius:6px;box-shadow:0 8px 24px rgba(0,0,0,.16);padding:4px 0;min-width:220px;max-width:340px;max-height:70vh;overflow:auto}
.menu .mi{display:flex;align-items:center;gap:9px;padding:6px 14px;cursor:pointer;white-space:nowrap}
.menu .mi span{overflow:hidden;text-overflow:ellipsis;flex:1}
.menu .mi small{color:var(--muted)}
.menu .mi:hover{background:#eef2f8}
.menu .mi.danger{color:var(--danger)}
.menu hr{border:0;border-top:1px solid #e6eaf0;margin:4px 0}
/* Menu lateral */
#main{flex:1;display:flex;min-height:0;position:relative}
#side{width:208px;flex:none;background:#f3f3f3;overflow:auto;padding:12px 8px 20px 10px}
#side.hidden{display:none}
.nav{position:relative;display:flex;align-items:center;gap:11px;height:30px;padding:0 10px;margin-bottom:6px;border-radius:4px;color:var(--text);cursor:pointer;white-space:nowrap}
.nav span{overflow:hidden;text-overflow:ellipsis}
.nav:hover{background:#e8eaee}
.nav.active{background:#e3e7ef}
.nav.active::before{content:"";position:absolute;left:-6px;top:7px;bottom:7px;width:3px;border-radius:2px;background:var(--brand)}
/* Contenu */
#content{flex:1;min-width:0;position:relative;background:#fff}
.view{position:absolute;inset:0;overflow:auto;padding:18px 16px 24px}
#v-browser{padding:0;overflow:hidden}
h1{font-size:25px;font-weight:700;margin:2px 0 12px;color:var(--brand)}
h3{font-size:13px;font-weight:600;margin:26px 0 8px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:28px}
.card{border:1px solid var(--border);border-radius:6px;padding:10px 12px;min-height:92px}
.card.click{cursor:pointer}
.card.click:hover{border-color:var(--brand)}
.card .lbl{display:flex;align-items:center;gap:8px;margin-bottom:4px}
.card .lbl svg{width:14px;height:14px}
.card .val{font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pill{display:inline-block;margin-top:6px;background:#e3f3e7;color:#1e7b3a;border-radius:10px;padding:1px 9px;font-size:12px}
.pill.grey{background:#eef1f6;color:var(--muted)}
.tbl{border:1px solid var(--border);border-radius:6px;overflow:hidden}
table{width:100%;border-collapse:collapse;table-layout:fixed}
th{background:var(--brand);color:#fff;text-align:left;font-weight:400;padding:7px 10px;font-size:12.5px}
td{padding:5px 10px;border-bottom:1px solid #e6eaf0;font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
tbody tr:nth-child(even){background:#f4f7fb}
tbody tr:last-child td{border-bottom:0}
tbody tr.click{cursor:pointer}
tbody tr.click:hover{background:#e6edf8}
td.empty{color:var(--muted);text-align:center;padding:18px}
td.act{text-align:right}
td.act .btn+.btn{margin-left:5px}
.mono{font-family:Consolas,"Cascadia Mono",monospace}
.lnk{color:var(--text);text-decoration:underline;cursor:pointer}
.tag{font-size:11px;background:var(--brand);color:#fff;border-radius:3px;padding:0 5px;margin-left:6px}
.btn{height:28px;padding:0 28px;border:1px solid #9aa8c0;border-radius:4px;background:#fff;color:var(--text);cursor:pointer;box-shadow:0 1px 2px rgba(0,0,0,.06);white-space:nowrap}
.btn:hover{background:#f2f5fa;border-color:var(--brand)}
.btn:disabled{opacity:.55;cursor:default}
.btn.sm{height:24px;padding:0 10px;font-size:12px;box-shadow:none}
.btn.primary{background:var(--brand);border-color:var(--brand);color:#fff}
.btn.primary:hover{background:#0a2d78}
.bar{display:flex;gap:10px;align-items:center;margin:0 0 12px;flex-wrap:wrap}
.field{height:28px;border:1px solid #b9c3d3;border-radius:4px;padding:0 10px;color:var(--text);background:#fff;outline:none}
.field:focus{border-color:var(--brand)}
.field:disabled{background:#f4f6f9}
select.field{padding:0 6px}
.muted{color:var(--muted)}
.form{max-width:380px}
.form label{display:block;margin:12px 0 4px;font-weight:600}
.form label.chk{display:flex;align-items:center;gap:8px;font-weight:400;margin:14px 0 4px;cursor:pointer}
.form label.chk input{margin:0}
.test-ok{color:#1e7b3a}
.test-ko{color:var(--danger)}
#ext-here{margin:10px 0 0;padding:8px 10px;background:#f4f7fb;border:1px solid var(--border);border-radius:4px}
.form .field{width:100%}
.msg{min-height:20px;margin:10px 0}
.msg.err,.err{color:var(--danger)}
.msg.ok{color:#1e7b3a}
.help p,.help li{max-width:760px;line-height:1.6}
#browser-empty{position:absolute;inset:0;display:grid;place-items:center;color:var(--muted);text-align:center;padding:30px}
iframe{position:absolute;inset:0;width:100%;height:100%;border:0;background:#fff}
/* Proposition d'enregistrement du mot de passe */
#pwpop{position:absolute;top:8px;right:14px;z-index:30;width:340px;background:#fff;border:1px solid var(--border);border-top:3px solid var(--brand);border-radius:6px;box-shadow:0 12px 32px rgba(0,0,0,.2);padding:12px 14px 14px}
#pwpop .pp-h{display:flex;align-items:center;gap:8px;font-size:14px}
#pwpop .pp-h b{flex:1}
#pwpop .x{border:0;background:transparent;font-size:18px;line-height:1;cursor:pointer;color:var(--muted);border-radius:4px;padding:2px 6px}
#pwpop .x:hover{background:var(--hover)}
#pwpop label{display:block;font-weight:600;margin:10px 0 3px}
#pwpop .field{width:100%}
#pwpop .pp-pw{display:flex;gap:6px}
#pwpop .pp-act{display:flex;gap:6px;margin-top:14px;align-items:center}
#pp-site{margin:4px 0 0;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);z-index:200;background:var(--brand);color:#fff;padding:8px 16px;border-radius:6px;box-shadow:0 8px 24px rgba(0,0,0,.25)}
dialog{border:1px solid var(--border);border-radius:6px;padding:0;width:min(420px,92vw);color:var(--text);box-shadow:0 20px 50px rgba(0,0,0,.25)}
dialog::backdrop{background:rgba(0,16,48,.35)}
dialog .hd{background:var(--brand);color:#fff;font-weight:700;padding:10px 16px}
dialog .bd{padding:4px 16px 8px}
dialog .ft{display:flex;justify-content:flex-end;gap:8px;padding:8px 16px 16px}
dialog .form{max-width:none}
@media (max-width:760px){
  #side{position:absolute;z-index:5;top:0;bottom:0;box-shadow:4px 0 20px rgba(0,0,0,.2)}
  #view-title{display:none}
  #pwpop{left:10px;right:10px;width:auto}
}
</style></head><body>

<div id="titlebar">
  <span class="app">ChronoSynoWebBrowser v{{version}}</span>
  <span class="links"><a id="l-help">Aide</a><a id="l-about">À propos</a><a href="/__csw/logout">Déconnexion</a></span>
</div>

<div id="navbar">
  <span id="view-title">Accueil</span>
  <button class="nb" id="b-back" title="Précédent"><svg viewBox="0 0 24 24"><path d="M15 18l-6-6 6-6"/></svg></button>
  <button class="nb" id="b-fwd" title="Suivant"><svg viewBox="0 0 24 24"><path d="M9 18l6-6-6-6"/></svg></button>
  <button class="nb" id="b-reload" title="Actualiser"><svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg></button>
  <form id="addr-form" autocomplete="off">
    <span id="lock"><svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg></span>
    <input id="addr" spellcheck="false" placeholder="Adresse d'un appareil du réseau local, ex. 192.168.1.1">
    <button type="button" class="inb" id="keyb" title="Identifiants enregistrés" hidden><svg class="i" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M17 6l3 3M14.5 8.5l2.5 2.5"/></svg></button>
    <button type="button" class="inb" id="star" title="Ajouter aux favoris"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg></button>
  </form>
  <button class="nb" id="b-ext" title="Ouvrir dans un nouvel onglet"><svg viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg></button>
  <button class="nb" id="grid" title="Afficher ou masquer le menu"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="4" width="7" height="7" rx="1"/><rect x="4" y="13" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/></svg></button>
</div>

<div id="bmbar">
  <div id="bm-items"></div>
  <button class="chip" id="bm-more" title="Autres favoris" style="visibility:hidden">»</button>
  <span class="bm-sep"></span>
  <button class="chip" id="bm-all" title="Gérer les favoris"><svg class="i" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg><span>Tous les favoris</span></button>
</div>
<div id="progress"></div>

<div id="main">
  <nav id="side">
    <div class="nav" data-view="home"><svg class="i" viewBox="0 0 24 24"><path d="M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/></svg><span>Accueil</span></div>
    <div class="nav" data-view="browser"><svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg><span>Navigateur</span></div>
    <div class="nav" data-view="devices"><svg class="i" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="13" rx="2"/><path d="M8 21h8M12 16v5"/></svg><span>Appareils du réseau</span></div>
    <div class="nav" data-view="bookmarks"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg><span>Favoris</span></div>
    <div class="nav" data-view="passwords"><svg class="i" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M17 6l3 3M14.5 8.5l2.5 2.5"/></svg><span>Mots de passe</span></div>
    <div class="nav" data-view="settings"><svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 0 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 0 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 0 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 0 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg><span>Paramètres</span></div>
  </nav>

  <section id="content">
    <!-- Accueil -->
    <div class="view" id="v-home">
      <h1>ChronoSynoWebBrowser</h1>
      <div class="cards">
        <div class="card">
          <div class="lbl"><svg class="i" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="7" rx="1"/><rect x="3" y="13" width="18" height="7" rx="1"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>NAS</div>
          <div class="val" id="c-nas"></div>
          <span class="pill" id="c-nas-pill"></span>
        </div>
        <div class="card click" id="c-dev-card">
          <div class="lbl"><svg class="i" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M21 21l-5-5"/></svg>Appareils détectés</div>
          <div class="val" id="c-dev"></div>
          <span class="pill" id="c-dev-pill"></span>
        </div>
        <div class="card click" id="c-bm-card">
          <div class="lbl"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg>Favoris</div>
          <div class="val" id="c-bm"></div>
          <span class="pill grey">enregistrés sur le NAS</span>
        </div>
        <div class="card click" id="c-pw-card">
          <div class="lbl"><svg class="i" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M17 6l3 3M14.5 8.5l2.5 2.5"/></svg>Mots de passe</div>
          <div class="val" id="c-pw"></div>
          <span class="pill">coffre chiffré</span>
        </div>
      </div>
      <form class="bar" id="home-form" autocomplete="off">
        <input class="field" id="home-addr" style="flex:1;max-width:420px" placeholder="Adresse à ouvrir, ex. 192.168.1.1 ou https://camera.local:8443">
        <button class="btn">Ouvrir</button>
      </form>
      <div class="tbl"><table>
        <colgroup><col style="width:40%"><col></colgroup>
        <thead><tr><th>Favori</th><th>Adresse</th></tr></thead>
        <tbody id="home-tbody"></tbody>
      </table></div>
    </div>

    <!-- Navigateur -->
    <div class="view" id="v-browser" hidden>
      <div id="browser-empty">Saisissez l'adresse d'un appareil dans la barre bleue,<br>ou choisissez-le dans la barre de favoris ou dans Appareils du réseau.</div>
      <iframe id="frame" src="about:blank" hidden
        sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads"></iframe>
    </div>

    <!-- Appareils -->
    <div class="view" id="v-devices" hidden>
      <h1>Appareils du réseau</h1>
      <div class="bar"><button class="btn" id="b-scan">Scanner le réseau</button><span class="muted" id="scan-status">Recherche les interfaces web des appareils du réseau du NAS.</span></div>
      <div class="tbl"><table>
        <colgroup><col style="width:22%"><col style="width:14%"><col><col style="width:70px"><col style="width:96px"></colgroup>
        <thead><tr><th>Appareil</th><th>Adresse IP</th><th>Interface web</th><th>Port</th><th></th></tr></thead>
        <tbody id="dev-tbody"><tr><td class="empty" colspan="5">Aucun scan effectué.</td></tr></tbody>
      </table></div>
    </div>

    <!-- Favoris -->
    <div class="view" id="v-bookmarks" hidden>
      <h1>Favoris</h1>
      <p class="muted">Ajoutez la page affichée avec l'étoile de la barre d'adresse. Clic droit sur un favori de la barre pour le modifier. Les favoris sont enregistrés sur le NAS et partagés entre vos appareils.</p>
      <div class="tbl"><table>
        <colgroup><col style="width:32%"><col><col style="width:250px"></colgroup>
        <thead><tr><th>Nom</th><th>Adresse</th><th></th></tr></thead>
        <tbody id="bm-tbody"></tbody>
      </table></div>
    </div>

    <!-- Mots de passe -->
    <div class="view" id="v-passwords" hidden>
      <h1>Mots de passe</h1>
      <p class="muted">Identifiants des interfaces web, enregistrés dans un coffre chiffré sur le NAS avec une clé dérivée de votre mot de passe de connexion.</p>
      <div class="bar">
        <button class="btn" id="pw-add">Ajouter</button>
        <input class="field" id="pw-search" placeholder="Rechercher un site ou un identifiant" style="width:280px">
      </div>
      <div class="tbl"><table>
        <colgroup><col style="width:26%"><col style="width:20%"><col><col style="width:100px"><col style="width:236px"></colgroup>
        <thead><tr><th>Site</th><th>Identifiant</th><th>Mot de passe</th><th>Type</th><th></th></tr></thead>
        <tbody id="pw-tbody"></tbody>
      </table></div>
      <h3>Sites pour lesquels l'enregistrement n'est jamais proposé</h3>
      <div class="tbl" style="max-width:620px"><table>
        <colgroup><col><col style="width:110px"></colgroup>
        <thead><tr><th>Site</th><th></th></tr></thead>
        <tbody id="never-tbody"></tbody>
      </table></div>
    </div>

    <!-- Parametres -->
    <div class="view" id="v-settings" hidden>
      <h1>Paramètres</h1>
      <h3>Mot de passe de connexion</h3>
      <form class="form" id="pwc-form" autocomplete="off">
        <p class="muted" style="margin:0">Les autres appareils connectés seront déconnectés. Le coffre des mots de passe est rechiffré automatiquement.</p>
        <label for="pwc-cur">Mot de passe actuel</label>
        <input class="field" type="password" id="pwc-cur" required autocomplete="current-password">
        <label for="pwc-new">Nouveau mot de passe (8 caractères minimum)</label>
        <input class="field" type="password" id="pwc-new" required minlength="8" autocomplete="new-password">
        <label for="pwc-conf">Confirmation</label>
        <input class="field" type="password" id="pwc-conf" required minlength="8" autocomplete="new-password">
        <p class="msg" id="pwc-msg"></p>
        <button class="btn" id="pwc-ok">Enregistrer</button>
      </form>
      <h3>Accès externe</h3>
      <form class="form" id="ext-form" autocomplete="off" style="max-width:560px">
        <p class="muted" style="margin:0">Adresse ouverte par le bouton <b>Ouvrir</b> de DSM. Laissez vide si l'application n'est utilisée qu'en local&nbsp;: DSM ouvre alors l'adresse locale, comme avant.</p>
        <label for="ext-url">Adresse publique (reverse proxy)</label>
        <div style="display:flex;gap:6px">
          <input class="field" id="ext-url" style="flex:1" spellcheck="false" placeholder="ex. https://web.mondomaine.synology.me/__csw/">
          <button type="button" class="btn sm" id="ext-test" style="height:28px">Tester</button>
        </div>
        <p class="msg" id="ext-test-msg"></p>
        <div id="ext-here" hidden>
          <span>Vous consultez actuellement l'application via <b id="ext-here-url"></b>.</span>
          <button type="button" class="btn sm" id="ext-use" style="margin-left:6px">Utiliser cette adresse</button>
        </div>
        <label class="chk"><input type="checkbox" id="ext-local">Utiliser l'adresse locale quand DSM est ouvert depuis le réseau local</label>
        <p class="msg" id="ext-msg"></p>
        <button class="btn" id="ext-save">Enregistrer</button>
      </form>
      <h3>Informations</h3>
      <div class="tbl" style="max-width:560px"><table>
        <colgroup><col style="width:40%"><col></colgroup>
        <thead><tr><th>Élément</th><th>Valeur</th></tr></thead>
        <tbody>
          <tr><td>Version</td><td>{{version}}</td></tr>
          <tr><td>Adresse du service</td><td id="i-addr"></td></tr>
          <tr><td>Appareil affiché</td><td id="i-target">-</td></tr>
        </tbody>
      </table></div>
    </div>

    <!-- Aide -->
    <div class="view help" id="v-help" hidden>
      <h1>Aide</h1>
      <p>ChronoSynoWebBrowser ouvre, depuis le NAS, les interfaces web des appareils du réseau local&nbsp;: box, routeur, caméras, imprimantes, onduleur, domotique...</p>
      <h3>Ouvrir un appareil</h3>
      <ul>
        <li>Saisissez son adresse dans la barre bleue (<b>192.168.1.1</b>, <b>https://camera.local:8443</b>...) puis appuyez sur Entrée.</li>
        <li>Ou lancez <b>Appareils du réseau</b> &gt; <b>Scanner le réseau</b> et cliquez sur une ligne.</li>
        <li>Le bouton <b>Ouvrir dans un nouvel onglet</b> affiche l'appareil en plein écran.</li>
      </ul>
      <h3>Favoris</h3>
      <ul>
        <li>L'étoile de la barre d'adresse ajoute la page à la <b>barre de favoris</b>, toujours visible sous la barre bleue.</li>
        <li>Clic droit sur un favori&nbsp;: renommer, modifier l'adresse, déplacer, supprimer. Le bouton <b>»</b> affiche les favoris qui ne tiennent pas dans la barre.</li>
      </ul>
      <h3>Mots de passe</h3>
      <ul>
        <li>Après une connexion à un appareil, ChronoSyno propose d'enregistrer l'identifiant et le mot de passe. Ils sont remplis automatiquement à la visite suivante.</li>
        <li>La <b>clé</b> de la barre d'adresse affiche les identifiants enregistrés pour l'appareil et permet de les remplir.</li>
        <li>Les fenêtres de connexion du navigateur (authentification HTTP) sont aussi prises en charge&nbsp;: une fois enregistrées, elles ne s'affichent plus.</li>
        <li>N'enregistrez des mots de passe que pour des appareils de confiance&nbsp;: toutes les interfaces sont affichées depuis la même adresse.</li>
      </ul>
      <h3>Sécurité</h3>
      <ul>
        <li>Seules les adresses du réseau local sont accessibles.</li>
        <li>Pour un accès depuis l'extérieur, utilisez un VPN ou le proxy inversé HTTPS de DSM. N'ouvrez pas le port de l'application sur votre box. Réglez ensuite l'adresse publique dans <b>Paramètres</b> &gt; <b>Accès externe</b>.</li>
        <li>Mot de passe de connexion oublié&nbsp;: en SSH, <code>{{setpw}}</code> (les mots de passe enregistrés sont alors perdus).</li>
      </ul>
    </div>

    <!-- Proposition d'enregistrement -->
    <div id="pwpop" hidden>
      <div class="pp-h"><svg class="i" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M17 6l3 3M14.5 8.5l2.5 2.5"/></svg><b id="pp-title">Enregistrer le mot de passe ?</b><button class="x" id="pp-x" title="Fermer">×</button></div>
      <div class="muted" id="pp-site"></div>
      <label for="pp-user">Identifiant</label>
      <input class="field" id="pp-user" autocomplete="off">
      <label for="pp-pass">Mot de passe</label>
      <div class="pp-pw"><input class="field" id="pp-pass" type="password" autocomplete="off"><button type="button" class="btn sm" id="pp-eye">Afficher</button></div>
      <div class="pp-act">
        <button class="btn sm" id="pp-never">Jamais pour ce site</button><span style="flex:1"></span>
        <button class="btn sm" id="pp-no">Non merci</button><button class="btn sm primary" id="pp-save">Enregistrer</button>
      </div>
    </div>
  </section>
</div>

<div id="toast" hidden></div>

<dialog id="dlg-about">
  <div class="hd">À propos</div>
  <div class="bd">
    <p style="margin:12px 0 6px"><b>ChronoSynoWebBrowser</b> v{{version}}</p>
    <p class="muted" style="margin:0">Navigateur pour les interfaces web des appareils du réseau local, sous forme de paquet Synology DSM 7.</p>
  </div>
  <div class="ft"><button class="btn" id="about-close">Fermer</button></div>
</dialog>

<dialog id="dlg-cred">
  <form id="cred-form" autocomplete="off">
    <div class="hd" id="cred-title">Ajouter un identifiant</div>
    <div class="bd form">
      <label for="cred-site">Site (adresse de l'appareil)</label>
      <input class="field" id="cred-site" required placeholder="ex. http://192.168.1.1">
      <label for="cred-kind">Type de connexion</label>
      <select class="field" id="cred-kind"><option value="form">Formulaire de la page web</option><option value="basic">Fenêtre du navigateur (HTTP Basic)</option></select>
      <label for="cred-user">Identifiant</label>
      <input class="field" id="cred-user">
      <label for="cred-pass">Mot de passe</label>
      <div style="display:flex;gap:6px"><input class="field" id="cred-pass" type="password" style="flex:1"><button type="button" class="btn sm" id="cred-eye" style="height:28px">Afficher</button></div>
      <p class="msg err" id="cred-msg"></p>
    </div>
    <div class="ft"><button type="button" class="btn" id="cred-cancel">Annuler</button><button class="btn primary">Enregistrer</button></div>
  </form>
</dialog>

<script>
(() => {
  const $ = s => document.querySelector(s), $$ = s => document.querySelectorAll(s);
  const frame = $('#frame'), addr = $('#addr'), progress = $('#progress'), side = $('#side');
  const TITLES = {home: 'Accueil', browser: 'Navigateur', devices: 'Appareils du réseau', bookmarks: 'Favoris',
                  passwords: 'Mots de passe', settings: 'Paramètres', help: 'Aide'};
  const GLOBE = '<svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>';
  let currentUrl = '', currentOrigin = '', view = 'home', pageTitle = '', lastScan = null, bookmarks = [];

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const normalize = u => { u = (u || '').trim(); if (!u) return ''; if (!/^[a-z]+:\/\//i.test(u)) u = 'http://' + u; return u; };
  const originOf = u => { try { return new URL(normalize(u)).origin; } catch (e) { return ''; } };
  const narrow = () => window.innerWidth < 760;

  async function api(path, body) {
    const opt = body ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)} : {cache: 'no-store'};
    const r = await fetch('/__csw/api/' + path, opt);
    if (r.status === 401) { location.reload(); throw new Error('Session expirée'); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || ('Erreur ' + r.status));
    return d;
  }
  let toastTimer;
  function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => t.hidden = true, 3500); }
  function emptyRow(tbody, cols, text) { const tr = el('tr'); const td = el('td', 'empty', text); td.colSpan = cols; tr.append(td); tbody.append(tr); }
  function favicon(url) {
    const img = el('img', 'fav'); img.alt = '';
    img.src = '/__csw/favicon?url=' + encodeURIComponent(originOf(url));
    img.onerror = () => { const s = el('span', 'fav'); s.innerHTML = GLOBE; img.replaceWith(s); };
    return img;
  }

  // ---- Menus contextuels ----
  let menuEl = null;
  function closeMenu() { if (menuEl) { menuEl.remove(); menuEl = null; } }
  function openMenu(items, x, y) {
    closeMenu();
    const m = el('div', 'menu');
    items.forEach(it => {
      if (it === '-') { m.append(el('hr')); return; }
      const mi = el('div', 'mi' + (it.danger ? ' danger' : ''));
      if (it.icon) mi.append(it.icon);
      mi.append(el('span', '', it.label));
      if (it.sub) mi.append(el('small', '', it.sub));
      mi.onclick = e => { e.stopPropagation(); closeMenu(); it.action(); };
      m.append(mi);
    });
    document.body.append(m);
    const r = m.getBoundingClientRect();
    m.style.left = Math.max(4, Math.min(x, innerWidth - r.width - 4)) + 'px';
    m.style.top = Math.max(4, Math.min(y, innerHeight - r.height - 4)) + 'px';
    menuEl = m;
  }
  document.addEventListener('mousedown', e => { if (menuEl && !menuEl.contains(e.target)) closeMenu(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });
  window.addEventListener('blur', closeMenu);

  // ---- Vues ----
  function show(v) {
    view = v;
    $$('.view').forEach(x => x.hidden = x.id !== 'v-' + v);
    $$('#side .nav').forEach(x => x.classList.toggle('active', x.dataset.view === v));
    setTitle();
    if (v === 'home') renderHome();
    if (v === 'bookmarks') renderBookmarks();
    if (v === 'passwords') renderPasswords();
    if (v === 'settings') { $('#i-addr').textContent = location.origin; $('#i-target').textContent = currentUrl || '-'; loadLaunch(); }
    if (narrow()) side.classList.add('hidden');
  }
  function setTitle() {
    $('#view-title').textContent = view === 'browser' ? (pageTitle || 'Navigateur') : TITLES[view];
    document.title = (view === 'browser' && pageTitle ? pageTitle + ' - ' : '') + 'ChronoSynoWebBrowser';
  }
  $$('#side .nav').forEach(n => n.onclick = () => show(n.dataset.view));
  $('#grid').onclick = () => side.classList.toggle('hidden');
  $('#l-help').onclick = () => show('help');
  $('#l-about').onclick = () => $('#dlg-about').showModal();
  $('#about-close').onclick = () => $('#dlg-about').close();
  if (narrow()) side.classList.add('hidden');

  // ---- Navigation ----
  function navigate(url) {
    url = normalize(url);
    if (!url) return;
    progress.classList.add('on');
    $('#browser-empty').hidden = true; frame.hidden = false;
    pageTitle = '';
    frame.src = '/__csw/go?url=' + encodeURIComponent(url);
    currentOrigin = originOf(url);
    setAddr(url);
    show('browser');
  }
  function setAddr(url) {
    currentUrl = url;
    if (document.activeElement !== addr) addr.value = url;
    updateStar();
  }
  $('#addr-form').addEventListener('submit', e => { e.preventDefault(); navigate(addr.value); addr.blur(); });
  $('#home-form').addEventListener('submit', e => { e.preventDefault(); navigate($('#home-addr').value); });
  addr.addEventListener('focus', () => addr.select());
  addr.addEventListener('keydown', e => { if (e.key === 'Escape') { addr.value = currentUrl; addr.blur(); } });

  const basicShown = {};
  frame.addEventListener('load', async () => {
    progress.classList.remove('on');
    let loc;
    try { loc = frame.contentWindow.location; } catch (e) { return; }
    if (!loc || loc.href === 'about:blank') return;
    try { pageTitle = frame.contentDocument.title || ''; } catch (e) { pageTitle = ''; }
    setTitle();
    try { frame.contentWindow.addEventListener('beforeunload', () => progress.classList.add('on')); } catch (e) {}
    if (loc.pathname.startsWith('/__csw/')) {
      if (loc.pathname === '/__csw/') location.reload();   // session expirée
      return;
    }
    try {
      const st = await api('state');
      if (st.target) { currentOrigin = st.target; setAddr(st.target + loc.pathname + loc.search + loc.hash); }
      frameDocs().forEach(hookDoc);
      updateKey(); autofill();
      if (pending && Date.now() - pending.since < 15000) offerSave();
      if (st.basic_pending && !basicShown[st.target]) {
        basicShown[st.target] = 1;
        showPrompt({origin: st.target, kind: 'basic', username: st.basic_pending, pending: true}, false);
      }
    } catch (e) {}
  });

  const inFrame = fn => () => { if (!currentUrl) return; try { fn(frame.contentWindow); } catch (e) {} };
  $('#b-back').onclick = inFrame(w => w.history.back());
  $('#b-fwd').onclick = inFrame(w => w.history.forward());
  $('#b-reload').onclick = inFrame(w => { progress.classList.add('on'); w.location.reload(); });
  $('#b-ext').onclick = inFrame(w => window.open(w.location.href, '_blank'));

  // ---- Favoris (stockés sur le NAS) ----
  async function loadBookmarks() {
    try { bookmarks = (await api('bookmarks')).bookmarks || []; } catch (e) { bookmarks = []; }
    try {   // reprise des favoris de la version 1.1 (stockés dans le navigateur)
      const old = JSON.parse(localStorage.getItem('csw.bookmarks') || '[]');
      if (old.length && !bookmarks.length) { bookmarks = old; await saveBookmarks(); }
      localStorage.removeItem('csw.bookmarks');
    } catch (e) {}
    refreshBookmarks();
  }
  async function saveBookmarks() {
    try { bookmarks = (await api('bookmarks', {bookmarks})).bookmarks; }
    catch (e) { toast('Favoris non enregistrés : ' + e.message); }
    refreshBookmarks();
  }
  const isBm = url => bookmarks.some(b => b.url === url);
  function addBm(url, title) {
    const name = prompt('Nom du favori :', title || url.replace(/^https?:\/\//, ''));
    if (name === null) return;
    bookmarks = bookmarks.filter(b => b.url !== url);
    bookmarks.push({url, title: name || url});
    saveBookmarks();
  }
  function renameBm(i) { const n = prompt('Nom du favori :', bookmarks[i].title); if (n) { bookmarks[i].title = n; saveBookmarks(); } }
  function editUrlBm(i) { const u = prompt('Adresse du favori :', bookmarks[i].url); if (u) { bookmarks[i].url = normalize(u); saveBookmarks(); } }
  function moveBm(i, d) { const j = i + d; if (j < 0 || j >= bookmarks.length) return; [bookmarks[i], bookmarks[j]] = [bookmarks[j], bookmarks[i]]; saveBookmarks(); }
  function deleteBm(i) { bookmarks.splice(i, 1); saveBookmarks(); }
  function updateStar() {
    const on = !!currentUrl && isBm(currentUrl);
    $('#star').classList.toggle('on', on);
    $('#star').title = on ? 'Retirer des favoris' : 'Ajouter aux favoris';
  }
  $('#star').onclick = () => {
    if (!currentUrl) return;
    if (isBm(currentUrl)) { bookmarks = bookmarks.filter(b => b.url !== currentUrl); saveBookmarks(); }
    else addBm(currentUrl, pageTitle);
  };
  function bmMenu(i, x, y) {
    const items = [
      {label: 'Ouvrir', action: () => navigate(bookmarks[i].url)},
      '-',
      {label: 'Renommer...', action: () => renameBm(i)},
      {label: 'Modifier l\'adresse...', action: () => editUrlBm(i)}];
    if (i > 0) items.push({label: 'Déplacer vers la gauche', action: () => moveBm(i, -1)});
    if (i < bookmarks.length - 1) items.push({label: 'Déplacer vers la droite', action: () => moveBm(i, 1)});
    items.push('-', {label: 'Supprimer', danger: true, action: () => deleteBm(i)});
    openMenu(items, x, y);
  }
  function renderBar() {
    const box = $('#bm-items'); box.replaceChildren();
    if (!bookmarks.length) {
      box.append(el('span', 'bm-empty', 'Pour ajouter un favori, cliquez sur l\'étoile de la barre d\'adresse.'));
      $('#bm-more').style.visibility = 'hidden';
      return;
    }
    bookmarks.forEach((b, i) => {
      const c = el('button', 'chip'); c.type = 'button'; c.title = b.title + '\n' + b.url; c.dataset.i = i;
      c.append(favicon(b.url), el('span', '', b.title));
      c.onclick = () => navigate(b.url);
      c.oncontextmenu = e => { e.preventDefault(); bmMenu(i, e.clientX, e.clientY); };
      box.append(c);
    });
    layoutBar();
  }
  let overflow = [];
  function layoutBar() {
    const box = $('#bm-items'), chips = [...box.querySelectorAll('.chip')];
    chips.forEach(c => c.hidden = false);
    const max = box.clientWidth;
    let used = 0; overflow = [];
    chips.forEach(c => { used += c.offsetWidth + 2; if (used > max) { c.hidden = true; overflow.push(+c.dataset.i); } });
    $('#bm-more').style.visibility = overflow.length ? 'visible' : 'hidden';
  }
  $('#bm-more').onclick = e => {
    const r = e.currentTarget.getBoundingClientRect();
    openMenu(overflow.map(i => ({label: bookmarks[i].title, icon: favicon(bookmarks[i].url), action: () => navigate(bookmarks[i].url)})), r.right - 240, r.bottom + 2);
  };
  $('#bm-all').onclick = () => show('bookmarks');
  window.addEventListener('resize', () => { closeMenu(); layoutBar(); });

  function renderBookmarks() {
    const tb = $('#bm-tbody'); tb.replaceChildren();
    if (!bookmarks.length) return emptyRow(tb, 3, 'Aucun favori.');
    bookmarks.forEach((b, i) => {
      const tr = el('tr', 'click'); tr.onclick = () => navigate(b.url);
      const name = el('td'); name.style.display = 'flex'; name.style.gap = '8px'; name.style.alignItems = 'center';
      name.append(favicon(b.url), el('span', '', b.title));
      const act = el('td', 'act');
      const btn = (label, fn, dis) => { const x = el('button', 'btn sm', label); x.disabled = !!dis; x.onclick = e => { e.stopPropagation(); fn(); }; act.append(x); };
      btn('↑', () => moveBm(i, -1), i === 0);
      btn('↓', () => moveBm(i, 1), i === bookmarks.length - 1);
      btn('Renommer', () => renameBm(i));
      btn('Supprimer', () => deleteBm(i));
      tr.append(name, el('td', '', b.url), act);
      tb.append(tr);
    });
  }
  function refreshBookmarks() {
    renderBar(); updateStar();
    if (view === 'home') renderHome();
    if (view === 'bookmarks') renderBookmarks();
    if (lastScan) renderDevices(lastScan);
  }

  // ---- Accueil ----
  async function renderHome() {
    $('#c-nas').textContent = location.hostname;
    $('#c-nas-pill').textContent = 'en ligne - port ' + (location.port || (location.protocol === 'https:' ? 443 : 80));
    $('#c-bm').textContent = bookmarks.length + ' favori' + (bookmarks.length > 1 ? 's' : '');
    if (lastScan) {
      $('#c-dev').textContent = lastScan.devices.length + ' appareil' + (lastScan.devices.length > 1 ? 's' : '');
      $('#c-dev-pill').className = 'pill';
      $('#c-dev-pill').textContent = 'scan du ' + new Date(lastScan.time * 1000).toLocaleString('fr-FR', {dateStyle: 'short', timeStyle: 'short'});
    } else {
      $('#c-dev').textContent = 'Aucun scan';
      $('#c-dev-pill').className = 'pill grey';
      $('#c-dev-pill').textContent = 'cliquer pour scanner';
    }
    const tb = $('#home-tbody'); tb.replaceChildren();
    if (!bookmarks.length) emptyRow(tb, 2, 'Aucun favori. Ouvrez un appareil puis cliquez sur l\'étoile de la barre d\'adresse.');
    bookmarks.forEach(b => { const tr = el('tr', 'click'); tr.onclick = () => navigate(b.url); tr.append(el('td', '', b.title), el('td', '', b.url)); tb.append(tr); });
    try { const n = (await api('vault')).entries.length; $('#c-pw').textContent = n + ' identifiant' + (n > 1 ? 's' : ''); }
    catch (e) { $('#c-pw').textContent = '-'; }
  }
  $('#c-bm-card').onclick = () => show('bookmarks');
  $('#c-pw-card').onclick = () => show('passwords');
  $('#c-dev-card').onclick = () => { show('devices'); if (!lastScan) scan(false); };

  // ---- Scan du réseau ----
  function renderDevices(d) {
    const tb = $('#dev-tbody'); tb.replaceChildren();
    if (!d.devices.length) return emptyRow(tb, 5, 'Aucune interface web trouvée sur ' + (d.networks.join(', ') || 'le réseau') + '.');
    d.devices.forEach(dev => dev.services.forEach(s => {
      const tr = el('tr', 'click'); tr.title = s.url; tr.onclick = () => navigate(s.url);
      const name = el('td', '', dev.name ? dev.name.split('.')[0] : '-');
      if (dev.self) name.append(el('span', 'tag', 'NAS'));
      const act = el('td', 'act');
      const fav = el('button', 'btn sm', isBm(s.url) ? 'Favori' : '+ Favori');
      fav.disabled = isBm(s.url);
      fav.onclick = e => { e.stopPropagation(); addBm(s.url, s.title || dev.name || dev.ip); };
      act.append(fav);
      tr.append(name, el('td', '', dev.ip), el('td', '', s.title || s.url), el('td', '', String(s.port)), act);
      tb.append(tr);
    }));
  }
  async function scan(refresh) {
    const btn = $('#b-scan'), status = $('#scan-status');
    btn.disabled = true; progress.classList.add('on');
    status.textContent = 'Scan en cours (10 à 30 secondes)...';
    try {
      lastScan = await api('scan' + (refresh ? '?refresh=1' : ''));
      renderDevices(lastScan);
      status.textContent = lastScan.devices.length + ' appareil(s) sur ' + lastScan.networks.join(', ') +
        ' - ' + new Date(lastScan.time * 1000).toLocaleTimeString('fr-FR');
      if (view === 'home') renderHome();
    } catch (e) {
      status.textContent = 'Erreur pendant le scan : ' + e.message;
    } finally { btn.disabled = false; btn.textContent = 'Actualiser le scan'; progress.classList.remove('on'); }
  }
  $('#b-scan').onclick = () => scan(!!lastScan);

  // ---- Gestionnaire de mots de passe ----
  const vaultCache = {};
  async function vaultFor(origin, force) {
    if (!origin) return {entries: [], never: false};
    if (!force && vaultCache[origin]) return vaultCache[origin];
    try { vaultCache[origin] = await api('vault?origin=' + encodeURIComponent(origin)); }
    catch (e) { return {entries: [], never: false}; }
    return vaultCache[origin];
  }
  const invalidateVault = () => Object.keys(vaultCache).forEach(k => delete vaultCache[k]);
  async function updateKey() { $('#keyb').hidden = !(await vaultFor(currentOrigin)).entries.length; }

  // Documents de la page affichée, cadres compris (même origine).
  function frameDocs() {
    const out = [];
    const walk = d => {
      if (!d || out.includes(d)) return;
      out.push(d);
      d.querySelectorAll('iframe,frame').forEach(f => { try { walk(f.contentDocument); } catch (e) {} });
    };
    try { walk(frame.contentDocument); } catch (e) {}
    return out;
  }
  const visible = i => !i.disabled && i.getClientRects().length > 0;
  function findUserField(pw) {
    const scope = pw.form || pw.ownerDocument;
    const inputs = [...scope.querySelectorAll('input')].filter(i => visible(i) && /^(text|email|tel|)$/i.test(i.getAttribute('type') || ''));
    let best = null;
    for (const i of inputs) if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = i;
    return best || inputs[0] || null;
  }
  function setVal(input, value) {
    const w = input.ownerDocument.defaultView;
    Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype, 'value').set.call(input, value);
    input.dispatchEvent(new w.Event('input', {bubbles: true}));
    input.dispatchEvent(new w.Event('change', {bubbles: true}));
  }
  function fillDoc(doc, entry, force) {
    const pws = [...doc.querySelectorAll('input[type=password]')].filter(visible);
    if (!pws.length || (pws.length > 1 && !force)) return false;   // plusieurs champs : changement de mot de passe
    const pw = pws[0];
    if (!force && (pw.value || pw.__cswFilled)) return false;
    const u = findUserField(pw);
    if (u && entry.username && (force || !u.value)) setVal(u, entry.username);
    setVal(pw, entry.password);
    pw.__cswFilled = true;
    return true;
  }
  function fillAll(entry, force) {
    let ok = false;
    frameDocs().forEach(d => { ok = fillDoc(d, entry, force) || ok; });
    if (force && !ok) toast('Aucun champ de mot de passe sur cette page.');
  }
  async function autofill() {
    if (!currentOrigin) return;
    const forms = (await vaultFor(currentOrigin)).entries.filter(x => x.kind === 'form');
    if (forms.length === 1) fillAll(forms[0], false);
  }
  $('#keyb').onclick = async () => {
    const v = await vaultFor(currentOrigin), r = $('#keyb').getBoundingClientRect();
    const items = v.entries.filter(x => x.kind === 'form').map(x => ({label: x.username || '(sans identifiant)', sub: 'Remplir', action: () => fillAll(x, true)}));
    v.entries.filter(x => x.kind === 'basic').forEach(x => items.push({label: x.username || '(sans identifiant)', sub: 'HTTP, automatique', action: () => show('passwords')}));
    items.push('-', {label: 'Gérer les mots de passe', action: () => show('passwords')});
    openMenu(items, r.right - 260, r.bottom + 8);
  };

  // Capture des identifiants saisis dans la page.
  let pending = null, pendingTimer = null;
  function grab(doc) {
    const pw = [...doc.querySelectorAll('input[type=password]')].find(i => i.value && visible(i));
    if (!pw || !currentOrigin) return;
    const u = findUserField(pw);
    pending = {origin: currentOrigin, kind: 'form', username: u ? u.value : '', password: pw.value, el: pw, since: Date.now()};
    clearInterval(pendingTimer);
    pendingTimer = setInterval(() => {   // page dynamique : le champ disparaît après une connexion réussie
      if (!pending) return clearInterval(pendingTimer);
      if (!pending.el.isConnected || !visible(pending.el)) { clearInterval(pendingTimer); offerSave(); }
      else if (Date.now() - pending.since > 15000) { clearInterval(pendingTimer); pending = null; }
    }, 700);
  }
  function hookFrames(doc) {
    doc.querySelectorAll('iframe,frame').forEach(f => {
      if (f.__cswLoad) return;
      f.__cswLoad = true;
      f.addEventListener('load', () => {
        try { hookDoc(f.contentDocument); } catch (e) {}
        autofill();
        if (pending && Date.now() - pending.since < 15000) offerSave();
      });
    });
  }
  function hookDoc(doc) {
    if (!doc || doc.__cswHooked) return;
    doc.__cswHooked = true;
    doc.addEventListener('submit', () => grab(doc), true);
    doc.addEventListener('click', e => {
      const t = e.target;
      if (t && t.closest && t.closest('button,input[type=submit],input[type=button],input[type=image],a,[role=button],[onclick]')) grab(doc);
    }, true);
    doc.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.tagName === 'INPUT') grab(doc); }, true);
    hookFrames(doc);
    let t = null;
    try {
      new doc.defaultView.MutationObserver(() => {
        clearTimeout(t);
        t = setTimeout(() => { frameDocs().forEach(d => { hookDoc(d); hookFrames(d); }); autofill(); }, 400);
      }).observe(doc.documentElement, {childList: true, subtree: true});
    } catch (e) {}
  }
  async function offerSave() {
    const p = pending; pending = null; clearInterval(pendingTimer);
    if (!p || !p.password) return;
    const v = await vaultFor(p.origin, true);
    if (v.never) return;
    const same = v.entries.find(x => x.kind === p.kind && x.username === p.username);
    if (same && same.password === p.password) return;
    showPrompt(p, !!same);
  }
  let promptData = null;
  function showPrompt(p, update) {
    promptData = p;
    $('#pp-title').textContent = update ? 'Mettre à jour le mot de passe ?' : 'Enregistrer le mot de passe ?';
    $('#pp-site').textContent = p.origin + (p.kind === 'basic' ? ' (fenêtre de connexion HTTP)' : '');
    $('#pp-user').value = p.username; $('#pp-user').disabled = !!p.pending;
    $('#pp-pass').type = 'password'; $('#pp-pass').value = p.pending ? '********' : p.password; $('#pp-pass').disabled = !!p.pending;
    $('#pp-eye').hidden = !!p.pending; $('#pp-eye').textContent = 'Afficher';
    $('#pp-save').textContent = update ? 'Mettre à jour' : 'Enregistrer';
    $('#pwpop').hidden = false;
  }
  function hidePrompt() { $('#pwpop').hidden = true; promptData = null; }
  $('#pp-eye').onclick = () => { const i = $('#pp-pass'); const s = i.type === 'password'; i.type = s ? 'text' : 'password'; $('#pp-eye').textContent = s ? 'Masquer' : 'Afficher'; };
  $('#pp-save').onclick = async () => {
    const p = promptData; if (!p) return;
    const body = {action: 'save', origin: p.origin, kind: p.kind, username: $('#pp-user').value};
    if (p.pending) body.pending = true; else body.password = $('#pp-pass').value;
    try { await api('vault', body); invalidateVault(); updateKey(); toast('Mot de passe enregistré.'); }
    catch (e) { toast('Erreur : ' + e.message); }
    hidePrompt();
  };
  $('#pp-never').onclick = async () => {
    const p = promptData; hidePrompt();
    try { await api('vault', {action: 'never', origin: p.origin}); invalidateVault(); } catch (e) { toast('Erreur : ' + e.message); }
  };
  $('#pp-no').onclick = $('#pp-x').onclick = () => {
    const p = promptData; hidePrompt();
    if (p && p.pending) api('vault', {action: 'dismiss', origin: p.origin}).catch(() => {});
  };

  // Vue « Mots de passe ».
  async function renderPasswords() {
    const tb = $('#pw-tbody'), nv = $('#never-tbody');
    let d;
    try { d = await api('vault'); }
    catch (e) { tb.replaceChildren(); nv.replaceChildren(); emptyRow(tb, 5, e.message); return; }
    tb.replaceChildren(); nv.replaceChildren();
    const q = $('#pw-search').value.trim().toLowerCase();
    const list = d.entries.filter(x => !q || (x.origin + ' ' + x.username).toLowerCase().includes(q))
                          .sort((a, b) => a.origin.localeCompare(b.origin) || a.username.localeCompare(b.username));
    if (!list.length) emptyRow(tb, 5, d.entries.length ? 'Aucun résultat.' : 'Aucun mot de passe enregistré.');
    list.forEach(x => {
      const tr = el('tr');
      const site = el('td'); const a = el('a', 'lnk', x.origin); a.onclick = () => navigate(x.origin + '/'); site.append(a);
      const pwd = el('td', 'mono', '••••••••');
      const act = el('td', 'act');
      const reveal = el('button', 'btn sm', 'Afficher');
      reveal.onclick = async () => {
        if (reveal.textContent === 'Masquer') { pwd.textContent = '••••••••'; reveal.textContent = 'Afficher'; return; }
        try { pwd.textContent = (await api('vault/reveal?id=' + encodeURIComponent(x.id))).password; reveal.textContent = 'Masquer'; }
        catch (e) { toast(e.message); }
      };
      const edit = el('button', 'btn sm', 'Modifier'); edit.onclick = () => openCred(x);
      const del = el('button', 'btn sm', 'Supprimer');
      del.onclick = async () => {
        if (!confirm('Supprimer l\'identifiant « ' + (x.username || x.origin) + ' » ?')) return;
        try { await api('vault', {action: 'delete', id: x.id}); invalidateVault(); updateKey(); renderPasswords(); } catch (e) { toast(e.message); }
      };
      act.append(reveal, edit, del);
      tr.append(site, el('td', '', x.username || '-'), pwd, el('td', '', x.kind === 'basic' ? 'Fenêtre HTTP' : 'Formulaire'), act);
      tb.append(tr);
    });
    if (!d.never.length) emptyRow(nv, 2, 'Aucun site.');
    d.never.forEach(o => {
      const tr = el('tr'), act = el('td', 'act'), b = el('button', 'btn sm', 'Retirer');
      b.onclick = async () => { try { await api('vault', {action: 'unnever', origin: o}); invalidateVault(); renderPasswords(); } catch (e) { toast(e.message); } };
      act.append(b); tr.append(el('td', '', o), act); nv.append(tr);
    });
  }
  $('#pw-search').oninput = renderPasswords;
  $('#pw-add').onclick = () => openCred(null);

  let credEdit = null;
  function openCred(x) {
    credEdit = x;
    $('#cred-title').textContent = x ? 'Modifier l\'identifiant' : 'Ajouter un identifiant';
    $('#cred-site').value = x ? x.origin : (currentOrigin || '');
    $('#cred-kind').value = x ? x.kind : 'form';
    $('#cred-user').value = x ? x.username : '';
    $('#cred-pass').value = ''; $('#cred-pass').type = 'password'; $('#cred-eye').textContent = 'Afficher';
    $('#cred-pass').placeholder = x ? 'Laisser vide pour ne pas le changer' : '';
    $('#cred-pass').required = !x;
    $('#cred-msg').textContent = '';
    $('#dlg-cred').showModal();
  }
  $('#cred-eye').onclick = () => { const i = $('#cred-pass'); const s = i.type === 'password'; i.type = s ? 'text' : 'password'; $('#cred-eye').textContent = s ? 'Masquer' : 'Afficher'; };
  $('#cred-cancel').onclick = () => $('#dlg-cred').close();
  $('#cred-form').addEventListener('submit', async e => {
    e.preventDefault();
    const body = {action: credEdit ? 'update' : 'save', origin: $('#cred-site').value, kind: $('#cred-kind').value, username: $('#cred-user').value};
    if (credEdit) body.id = credEdit.id;
    const p = $('#cred-pass').value;
    if (p || !credEdit) body.password = p;
    try { await api('vault', body); $('#dlg-cred').close(); invalidateVault(); updateKey(); renderPasswords(); }
    catch (err) { $('#cred-msg').textContent = err.message; }
  });

  // ---- Paramètres : accès externe (bouton Ouvrir de DSM) ----
  const validPublic = u => !u || /^https?:\/\/[^\s\/?#]+\S*$/i.test(u);
  const extMsg = (id, text, cls) => { const m = $(id); m.textContent = text; m.className = 'msg ' + (cls || ''); };
  async function loadLaunch() {
    extMsg('#ext-msg', ''); extMsg('#ext-test-msg', '');
    try {
      const d = await api('launch');
      $('#ext-url').value = d.public_url || '';
      $('#ext-local').checked = !!d.prefer_local;
      // Consultée via une autre adresse que <hôte>:<port de l'application> : sans doute le reverse proxy.
      const here = location.origin + '/__csw/';
      const viaProxy = location.port !== String(d.port);
      $('#ext-here-url').textContent = here;
      $('#ext-here').hidden = !viaProxy || here === d.public_url;
    } catch (e) { extMsg('#ext-msg', e.message, 'err'); }
  }
  $('#ext-use').onclick = () => {
    $('#ext-url').value = location.origin + '/__csw/';
    $('#ext-here').hidden = true;
    extMsg('#ext-msg', 'Adresse reprise. Cliquez sur Enregistrer pour l\'appliquer.', 'ok');
  };
  $('#ext-test').onclick = async () => {
    const u = $('#ext-url').value.trim();
    if (!u) return extMsg('#ext-test-msg', 'Saisissez d\'abord une adresse publique.', 'err');
    if (!validPublic(u)) return extMsg('#ext-test-msg', 'L\'adresse doit commencer par http:// ou https://.', 'err');
    if (location.protocol === 'https:' && /^http:/i.test(u))
      return extMsg('#ext-test-msg', 'Test impossible depuis ce poste : une page HTTPS ne peut pas interroger une adresse HTTP. Ouvrez l\'application en HTTP pour tester cette adresse.', 'err');
    const btn = $('#ext-test'); btn.disabled = true;
    extMsg('#ext-test-msg', 'Test en cours depuis ce poste...');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 8000);
    try {
      await fetch(u, {mode: 'no-cors', cache: 'no-store', credentials: 'omit', signal: ctl.signal});
      extMsg('#ext-test-msg', 'Joignable : l\'adresse répond. Test effectué depuis le poste actuel, pas depuis le NAS.', 'test-ok');
    } catch (e) {
      extMsg('#ext-test-msg', 'Non joignable : pas de réponse (adresse incorrecte, certificat invalide, délai dépassé ou règle de reverse proxy absente). Test effectué depuis le poste actuel, pas depuis le NAS.', 'test-ko');
    } finally { clearTimeout(timer); btn.disabled = false; }
  };
  $('#ext-form').addEventListener('submit', async e => {
    e.preventDefault();
    const u = $('#ext-url').value.trim();
    if (!validPublic(u)) return extMsg('#ext-msg', 'L\'adresse doit commencer par http:// ou https:// et contenir un nom d\'hôte.', 'err');
    $('#ext-save').disabled = true;
    try {
      const d = await api('launch', {public_url: u, prefer_local: $('#ext-local').checked});
      extMsg('#ext-msg', d.public_url ? 'Réglages enregistrés : le bouton Ouvrir de DSM ouvrira ' + d.public_url + (d.prefer_local ? ' (adresse locale depuis le réseau local).' : '.')
                                      : 'Réglages enregistrés : le bouton Ouvrir de DSM ouvrira l\'adresse locale.', 'ok');
      $('#ext-here').hidden = location.origin + '/__csw/' === d.public_url || location.port === String(d.port);
    } catch (err) { extMsg('#ext-msg', err.message, 'err'); }
    finally { $('#ext-save').disabled = false; }
  });

  // ---- Paramètres : mot de passe de connexion ----
  const pwcMsg = $('#pwc-msg');
  const showMsg = (text, ok) => { pwcMsg.textContent = text; pwcMsg.className = 'msg ' + (ok ? 'ok' : 'err'); };
  $('#pwc-form').addEventListener('submit', async e => {
    e.preventDefault();
    const cur = $('#pwc-cur').value, nw = $('#pwc-new').value, conf = $('#pwc-conf').value;
    if (nw.length < 8) return showMsg('Le nouveau mot de passe doit contenir au moins 8 caractères.');
    if (nw !== conf) return showMsg('La confirmation ne correspond pas au nouveau mot de passe.');
    $('#pwc-ok').disabled = true; showMsg('Enregistrement...', true);
    try { await api('password', {current: cur, new: nw}); $('#pwc-form').reset(); showMsg('Mot de passe modifié.', true); }
    catch (err) { showMsg(err.message); }
    finally { $('#pwc-ok').disabled = false; }
  });

  // ---- Démarrage ----
  loadBookmarks();
  const start = new URLSearchParams(location.search).get('url');
  if (start) navigate(start); else show('home');
})();
</script>
</body></html>"""


def _fill(template):
    return (template.replace("{{css}}", BASE_CSS).replace("{{favicon}}", FAVICON)
            .replace("{{setpw}}", SET_PASSWORD_CMD))


LOGIN_HTML = _fill(LOGIN_HTML)
ERROR_HTML = _fill(ERROR_HTML)
NO_PASSWORD_HTML = _fill(NO_PASSWORD_HTML)
UI_HTML = _fill(UI_HTML)


def login_page(error):
    msg = '<p class="err">%s</p>' % html.escape(error) if error else ""
    return LOGIN_HTML.replace("{{error}}", msg)


def error_page(title, detail):
    return ERROR_HTML.replace("{{title}}", html.escape(title)).replace("{{detail}}", html.escape(detail))


# --------------------------------------------------------------------------
# Point d'entree
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=APP_NAME)
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    ap.add_argument("--set-password", action="store_true",
                    help="definit le mot de passe (variable CSW_PASSWORD ou saisie interactive)")
    ap.add_argument("--write-launch", action="store_true",
                    help="regenere la configuration de lancement (var/launch.json et ui/launch.json)")
    ap.add_argument("--port", type=int)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    cfg = Config(args.config)
    data_dir = os.path.dirname(os.path.abspath(args.config))
    vault_path = os.path.join(data_dir, "vault.json")

    if args.write_launch:
        in_ui = write_launch(cfg, data_dir)
        print("Configuration de lancement publiée (%s)." % ("ui/launch.json et launch.cgi" if in_ui else "launch.cgi"))
        return

    if args.set_password:
        password = os.environ.get("CSW_PASSWORD")
        if password is None:
            password = getpass.getpass("Nouveau mot de passe : ")
            if password != getpass.getpass("Confirmation : "):
                sys.exit("Les mots de passe ne correspondent pas.")
        if len(password) < 8:
            sys.exit("Le mot de passe doit contenir au moins 8 caractères.")
        cfg.set_password(password)
        print("Mot de passe enregistré.")
        if os.path.exists(vault_path):
            # Le coffre etait chiffre avec l'ancien mot de passe : il devient illisible.
            backup = "%s.ancien-%d" % (vault_path, int(time.time()))
            os.replace(vault_path, backup)
            print("Les identifiants enregistrés ne peuvent pas être déchiffrés sans l'ancien mot de passe :")
            print("le coffre a été mis de côté (%s). Redémarrez le paquet." % backup)
        return

    port = args.port or cfg.port
    srv = Server((cfg.bind, port), Handler)
    srv.config = cfg
    srv.sessions = Sessions()
    srv.launches = Sessions(LAUNCH_TTL)           # lancements depuis DSM (tickets consommes)
    srv.throttle = LoginThrottle()
    srv.scanner = Scanner()
    srv.vault = Vault(vault_path)                 # deverrouille a la connexion
    srv.bookmarks = Bookmarks(os.path.join(data_dir, "bookmarks.json"))
    srv.basic_challenged = {}                     # origine -> heure du dernier 401 Basic
    srv.basic_pending = {}                        # origine -> (identifiant, mot de passe, heure)
    srv.verbose = args.verbose
    srv.data_dir = data_dir
    try:
        srv.launch_in_ui = write_launch(cfg, data_dir)
    except OSError as e:
        srv.launch_in_ui = False
        log("Configuration de lancement non publiée : %s" % e)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    log("%s %s démarre sur le port %d (Python %s)" % (APP_NAME, VERSION, port, sys.version.split()[0]))
    if not cfg.has_password():
        log("ATTENTION : aucun mot de passe configuré, l'interface reste verrouillée.")
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        log("Arret.")


if __name__ == "__main__":
    main()
