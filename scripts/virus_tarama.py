#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Statik site kopyası için zararlı kod / spam tarayıcısı (Türkçe rapor üretir).

Yalnızca okur: taranan klasörde hiçbir dosyayı değiştirmez, içindeki hiçbir kodu çalıştırmaz.
Yalnızca standart kütüphane gerekir. Taranan içerik güvenilmez veridir: scripti taranan klasörün
dışında tut ve `python3 -I` ile çalıştır.

Örnek:
  python3 -I virus_tarama.py --root kopya/site --site-host example.com --cikti out \
      --ad "repo@dal" --online --canli --clamav-log clamav.txt

Ne yapar:
  * dosya envanteri; uzantı/içerik (magic byte) uyuşmazlığı; riskli uzantılar; sembolik bağlar
  * HTML: dış script/iframe/form/base/canonical/meta refresh, gizli bağlantılar, satır içi script
    gizleme (obfuscation) puanı, sayfa sonrası eklenmiş içerik, spam kelimeleri, yabancı yazı
  * JS/CSS/SVG/XML/XSL: gizleme, yükleyici, yönlendirme, kripto madenci, dış adresler
  * PDF / Office / görsel / font: gömülü kod ve makro belirtileri
  * (--online) WordPress çekirdek ve eklenti dosyalarının wordpress.org resmi sağlama toplamlarıyla karşılaştırılması
  * (--canli) canlı sitede yaygın web shell/yedek yolları, Sucuri SiteCheck, bulunan yabancı script adreslerinin yoklanması
  * (--clamav-log) ClamAV çıktısını rapora ekler
"""
import argparse
import base64
import concurrent.futures as cf
import hashlib
import io
import json
import os
import re
import socket
import stat
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser

SURUM = "1.0"
SIRA = {"yüksek": 0, "orta": 1, "düşük": 2, "bilgi": 3}
UA = "Mozilla/5.0 (compatible; site-tarama/%s)" % SURUM

# --------------------------------------------------------------------------- sabitler
GUVENILIR = (
    "google.com", "google-analytics.com", "googletagmanager.com", "gstatic.com", "googleapis.com",
    "googleusercontent.com", "googleadservices.com", "googlesyndication.com", "doubleclick.net", "g.co",
    "youtube.com", "youtube-nocookie.com", "youtu.be", "ytimg.com", "vimeo.com", "vimeocdn.com",
    "facebook.com", "facebook.net", "fbcdn.net", "instagram.com", "cdninstagram.com", "twitter.com",
    "x.com", "twimg.com", "linkedin.com", "licdn.com", "pinterest.com", "wp.com", "wordpress.org",
    "w.org", "wordpress.com", "gravatar.com", "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
    "jquery.com", "fontawesome.com", "bootstrapcdn.com", "recaptcha.net", "gtranslate.net",
    "whatsapp.com", "wa.me",
    "goog", "google",  # yalnızca Google'ın kayıt yaptırabildiği alan adı uzantıları (örn. cct.google, merchant-center-analytics.goog)
)
GTM_ID = re.compile(r"\bGTM-[A-Z0-9]{4,10}\b")
# Bu projede daha önce bulunmuş enjeksiyon alan adları (kesin zararlı olduğu iddia edilmez; yabancı ve beklenmeyen)
BILINEN_ALAN = ("storerightdesicion.com", "specialadves.com")

RISKLI_SUNUCU = {"php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "phps", "asp", "aspx",
                 "ashx", "asmx", "jsp", "jspx", "cfm", "cgi", "pl", "py", "rb", "sh", "bash"}
RISKLI_CALISTIRILABILIR = {"exe", "dll", "bat", "cmd", "com", "scr", "msi", "vbs", "vbe", "wsf", "ps1", "jar",
                           "apk", "dmg", "so", "hta", "lnk", "reg", "swf"}
RISKLI_YEDEK = {"sql", "bak", "old", "orig", "swp", "tmp", "env", "ini", "conf", "htaccess", "htpasswd", "log",
                "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "iso"}
SHELL_AD = re.compile(r"^(?:shell|c99|r57|wso|b374k|alfa|indoxploit|webshell|backdoor|cmd|up|upl|uploader|"
                      r"filemanager|fm|adminer|mini|bypass|mailer|leaf|marijuana|0x|x)$", re.I)

HTML_UZ = {"html", "htm", "xhtml"}
JS_UZ = {"js", "mjs"}
CSS_UZ = {"css"}
XML_UZ = {"xml", "xsl", "xslt", "svg", "rss", "atom"}
METIN_UZ = HTML_UZ | JS_UZ | CSS_UZ | XML_UZ | {"txt", "json", "map", "md", "csv", "webmanifest", "vtt", "srt"}
GORSEL_UZ = {"jpg", "jpeg", "png", "gif", "webp", "ico", "cur", "bmp", "avif", "tif", "tiff"}
FONT_UZ = {"ttf", "otf", "woff", "woff2", "eot"}
OFFICE_X = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "dotm", "odt", "ods", "odp"}
OFFICE_ESKI = {"doc", "xls", "ppt", "dot", "xlt", "pps"}
MAGIC = {
    "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",), "png": (b"\x89PNG\r\n\x1a\n",),
    "gif": (b"GIF87a", b"GIF89a"), "webp": (b"RIFF",), "ico": (b"\x00\x00\x01\x00", b"\x89PNG"),
    "cur": (b"\x00\x00\x02\x00",), "bmp": (b"BM",), "pdf": (b"%PDF-",), "woff": (b"wOFF",), "woff2": (b"wOF2",),
    "ttf": (b"\x00\x01\x00\x00", b"true", b"ttcf", b"OTTO"), "otf": (b"OTTO", b"\x00\x01\x00\x00"),
    "docx": (b"PK\x03\x04",), "xlsx": (b"PK\x03\x04",), "pptx": (b"PK\x03\x04",), "zip": (b"PK\x03\x04",),
}

# Sayfada görünmeyen öğeleri bulmak için satır içi stil kalıbı
GIZLI_STIL = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|(?:^|[;\s])(?:left|top|right|bottom|text-indent|margin-left|margin-top)"
    r"\s*:\s*-\s*\d{3,}|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:;|$)|(?:^|[;\s])(?:width|height)\s*:\s*[01](?:px)?"
    r"\s*(?:;|$)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|clip\s*:\s*rect\(\s*0", re.I)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track",
        "wbr", "command", "keygen"}
JS_TUR = re.compile(r"^(?:|text/javascript|application/javascript|application/x-javascript|text/ecmascript|"
                    r"application/ecmascript|module|text/jsx|text/babel)$", re.I)

SPAM = re.compile(
    r"\b(?:viagra|cialis|levitra|kamagra|casinos?|kasino|slot\s+gacor|togel|judi\s+(?:online|bola|slot)|bahis|iddaa|"
    r"bet365|1xbet|melbet|mostbet|1win|vavada|pin-?up|plinko|aviator|riobet|bitzamo|fairspin|bcgame|pari-?pesa|"
    r"parimatch|sweet\s+bonanza|gates\s+of\s+olympus|escort|porn(?:o|ography)?|sikis|payday\s+loans?|"
    r"replica\s+(?:watches|rolex)|essay\s+writing|online\s+betting|sports\s+betting)\b"
    r"|казино|ставки\s+на\s+спорт|букмекер|игров(?:ые|ых)\s+автомат|онлайн[-\s]казино", re.I)
KIRIL = re.compile(r"[\u0400-\u04FF]")
CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
ARAP = re.compile(r"[\u0600-\u06FF]")

# Görsel/PDF/font gibi ikili dosyalarda kod kalıbı: rastgele baytlarda tesadüfen çıkan kısa kalıplar elenir
# (eşleşmeden sonraki 80 baytın en az %85'i yazdırılabilir metin olmalı)
IKILI_KOD = re.compile(
    rb"<\?php[\s]|<script[\s>]|\beval\s*\(|base64_decode\s*\(|gzinflate\s*\(|shell_exec\s*\(|passthru\s*\(|"
    rb"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[|FilesMan|c99shell|r57shell", re.I)
# Alıntı/yazar etiketi gibi içerik spam'i (akademik yazım hizmeti vb.)
SPAM_EK = re.compile(
    r"\b(?:ghostwriter\w*|hausarbeit\w*|bachelorarbeit\w*|masterarbeit\w*|schreiben\s+lassen|dissertation\s+writing|"
    r"essay\s+(?:writer|service)s?|paper\s+writing|buy\s+essays?|tez\s+yazd[ıi]rma|[öo]dev\s+yapt[ıi]rma)\b", re.I)
SIR_KALIP = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|DB_PASSWORD|define\(\s*['\"]DB_|AKIA[0-9A-Z]{16}")

# Gizlenmiş / zararlı JS işaretleri: (ad, kalıp, ağırlık)
JS_KURALLAR = [
    ("packer (eval(function(p,a,c,k,e,d)))", re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)"), 4),
    ("eval + kod çözme", re.compile(r"\beval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\("), 5),
    ("document.write + kod çözme", re.compile(r"document\.write\s*\(\s*(?:window\.)?(?:unescape|atob|decodeURIComponent|String\.fromCharCode)\s*\("), 5),
    ("Function + kod çözme", re.compile(r"(?:new\s+)?Function\s*\(\s*(?:window\.)?(?:atob|unescape|String\.fromCharCode)\s*\("), 4),
    ("setTimeout/Interval + kod çözme", re.compile(r"set(?:Timeout|Interval)\s*\(\s*(?:window\.)?(?:atob|unescape|String\.fromCharCode)\s*\("), 4),
    ("uzun \\x kaçış dizisi", re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}"), 2),
    ("kripto madenci", re.compile(r"coinhive|coin-hive|cryptonight|authedmine|webminepool|jsecoin|crypto-?loot|deepminer", re.I), 5),
]
JS_URL_ALAN = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})", re.I)
YUKLEYICI = re.compile(r"createElement\(\s*['\"]script['\"]\s*\)")
SRC_ATAMA = re.compile(r"\.src\s*=\s*['\"](?:https?:)?//([^/'\"?#]+)")
YAZ_SCRIPT = re.compile(r"document\.write\s*\(\s*['\"]<script[^>]+src=\\?['\"]?(?:https?:)?//([^/'\"?#\\\s>]+)", re.I)
YONLEN = re.compile(r"(?:(?:window|document|top|parent|self)\.)?location(?:\.href)?\s*=\s*['\"](?:https?:)?//([^/'\"?#]+)|"
                    r"location\.(?:replace|assign)\(\s*['\"](?:https?:)?//([^/'\"?#]+)")
ATOB_BLOK = re.compile(r"atob\(\s*['\"]([A-Za-z0-9+/=]{100,})['\"]\s*\)")
OLAY_SUPHELI = re.compile(r"eval\s*\(|atob\s*\(|fromCharCode|document\.write\s*\(|unescape\s*\(", re.I)
ISARETCI_HTML = re.compile(r"<!--\s*([0-9a-f]{5,8})\s*-->")

YOLLAR = [
    # (yol, tür)  tür: shell = yüksek, gizli = orta, bilgi = düşük
    ("shell.php", "shell"), ("c99.php", "shell"), ("r57.php", "shell"), ("wso.php", "shell"), ("alfa.php", "shell"),
    ("up.php", "shell"), ("uploader.php", "shell"), ("cmd.php", "shell"), ("x.php", "shell"), ("1.php", "shell"),
    ("wp-content/uploads/shell.php", "shell"), ("wp-content/uploads/up.php", "shell"),
    ("wp-content/plugins/shell.php", "shell"), ("wp-includes/shell.php", "shell"), ("cgi-bin/shell.php", "shell"),
    ("wp-config.php", "gizli"), ("wp-config.php.bak", "gizli"), ("wp-config.php.old", "gizli"), ("wp-config.php~", "gizli"),
    (".env", "gizli"), (".git/config", "gizli"), (".git/HEAD", "gizli"), (".svn/entries", "gizli"), (".htaccess", "gizli"),
    ("backup.zip", "gizli"), ("backup.sql", "gizli"), ("database.sql", "gizli"), ("db.sql", "gizli"),
    ("site.zip", "gizli"), ("www.zip", "gizli"), ("public_html.zip", "gizli"), ("wp-content/debug.log", "gizli"),
    ("error_log", "gizli"), ("phpinfo.php", "gizli"), ("info.php", "gizli"), ("test.php", "gizli"),
    ("wp-login.php", "bilgi"), ("xmlrpc.php", "bilgi"), ("wp-admin/", "bilgi"), ("wp-json/", "bilgi"),
    ("wp-admin/admin-ajax.php", "bilgi"), ("readme.html", "bilgi"), ("license.txt", "bilgi"),
    ("wp-content/", "bilgi"), ("wp-content/uploads/", "bilgi"), ("wp-includes/", "bilgi"),
    ("robots.txt", "var"), ("sitemap.xml", "var"), ("ads.txt", "var"),
]


# --------------------------------------------------------------------------- yardımcılar
def temiz(s, n=200):
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(s))
    s = re.sub(r"\s+", " ", s).strip().replace("`", "'")
    return s[:n] + ("…" if len(s) > n else "")


def yol_temiz(p):
    return p.encode("utf-8", "replace").decode("utf-8", "replace")


def norm_host(h):
    h = (h or "").lower().strip(".")
    return h[4:] if h.startswith("www.") else h


def host_of(u):
    u = (u or "").strip().replace("\\/", "/")
    if u.startswith("//"):
        u = "http:" + u
    m = re.match(r"(?i)^(?:https?|ftp|wss?)://([^/?#\s]+)", u)
    if not m:
        return None
    h = m.group(1).rsplit("@", 1)[-1].lower()
    h = re.sub(r":\d+$", "", h).strip(".")
    return h or None


class Bulgular:
    def __init__(self):
        self.d = {}
        self.k = {}

    def ekle(self, sev, kural, baslik, dosya=None, kanit="", anahtar="", adet=1, aciklama=""):
        key = (kural, anahtar or baslik)
        b = self.d.get(key)
        if b is None:
            b = self.d[key] = {"sev": sev, "kural": kural, "baslik": baslik, "dosyalar": [], "adet": 0,
                               "kanit": "", "aciklama": aciklama}
            self.k[key] = set()
        if SIRA[sev] < SIRA[b["sev"]]:
            b["sev"] = sev
        b["adet"] += adet
        if dosya is not None:
            dosya = yol_temiz(dosya)
            if dosya not in self.k[key]:
                self.k[key].add(dosya)
                if len(b["dosyalar"]) < 300:
                    b["dosyalar"].append(dosya)
        if kanit and not b["kanit"]:
            b["kanit"] = temiz(kanit, 260)

    def liste(self):
        out = []
        for key, b in self.d.items():
            c = dict(b)
            c["dosya_sayisi"] = len(self.k[key])
            out.append(c)
        out.sort(key=lambda b: (SIRA[b["sev"]], -b["dosya_sayisi"], b["baslik"]))
        return out

    def sayilar(self):
        c = Counter(b["sev"] for b in self.d.values())
        return {k: c.get(k, 0) for k in SIRA}


class Ctx:
    def __init__(self, a):
        self.root = os.path.abspath(a.root)
        self.site = norm_host(a.site_host or "")
        self.bul = Bulgular()
        self.dosyalar = []
        self.html = {}
        self.inline = {}
        self.dis = defaultdict(lambda: defaultdict(set))
        self.dis_script_url = {}
        self.wp_surum = Counter()
        self.ver = defaultdict(Counter)
        self.dogrulanan = set()
        self.tur = Counter()
        self.hatalar = []
        self.bilgi = {}
        self.butunluk = []
        self.dis_kontrol = {}
        self.js_dis_alan = defaultdict(set)
        self.yabanci_yazi = {}
        self.link_baglam = defaultdict(list)
        self.gtm = Counter()

    def bizim(self, h):
        h = norm_host(h)
        return bool(self.site) and (h == self.site or h.endswith("." + self.site))

    @staticmethod
    def izinli(h):
        h = (h or "").lower()
        return any(h == d or h.endswith("." + d) for d in GUVENILIR)

    def bilinen(self, h):
        h = (h or "").lower()
        return any(h == d or h.endswith("." + d) for d in BILINEN_ALAN)

    def hata(self, rel, e):
        if len(self.hatalar) < 30:
            self.hatalar.append("%s: %s: %s" % (yol_temiz(rel), type(e).__name__, temiz(e, 120)))


# --------------------------------------------------------------------------- JS işaretleri
def js_isaretleri(t, ctx):
    """(skor, [(kural, ayrıntı)]) döndürür."""
    sk, isr = 0, []

    def bagla(m):
        return temiz(t[max(0, m.start() - 40): m.end() + 70], 150)

    for ad, rx, w in JS_KURALLAR:
        m = rx.search(t)
        if m:
            sk += w
            isr.append((ad, bagla(m)))
    n0x = len(re.findall(r"\b_0x[0-9a-f]{3,6}\b", t))
    if n0x >= 10:
        sk += 3
        isr.append(("javascript-obfuscator tipi _0x adları (%d)" % n0x, ""))
    nfc = t.count("fromCharCode")
    if nfc >= 8:
        sk += 2
        isr.append(("çok sayıda fromCharCode (%d)" % nfc, ""))
    if YUKLEYICI.search(t):
        for m in SRC_ATAMA.finditer(t):
            h = m.group(1).lower()
            if not ctx.bizim(h) and not ctx.izinli(h):
                sk += 3
                isr.append(("script yükleyici (dış sunucu: %s)" % h, bagla(m)))
                break
    for m in YAZ_SCRIPT.finditer(t):
        h = m.group(1).lower()
        if not ctx.bizim(h) and not ctx.izinli(h):
            sk += 3
            isr.append(("document.write ile dış script (%s)" % h, bagla(m)))
            break
    for m in YONLEN.finditer(t):
        h = (m.group(1) or m.group(2) or "").lower()
        if h and not ctx.bizim(h) and not ctx.izinli(h):
            sk += 3
            ek = " + referrer/userAgent koşulu" if re.search(r"document\.referrer|navigator\.userAgent", t) else ""
            if ek:
                sk += 2
            isr.append(("dış adrese yönlendirme (%s)%s" % (h, ek), bagla(m)))
            break
    for m in ATOB_BLOK.finditer(t):
        try:
            dec = base64.b64decode(m.group(1) + "===", validate=False)[:4000].decode("latin-1")
            if re.search(r"<script|eval\s*\(|function\s*\(|https?://|document\.", dec):
                sk += 4
                isr.append(("atob ile gömülü kod", temiz(dec, 120)))
                break
        except Exception:
            pass
    return sk, isr


def js_dis_alanlar(t):
    return {m.group(1).lower() for m in JS_URL_ALAN.finditer(t)}


# --------------------------------------------------------------------------- HTML ayrıştırma
class SayfaIncele(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.o = {"scripts": [], "iframes": [], "links": [], "forms": [], "refresh": [], "base": [],
                  "canonical": [], "res": [], "events": [], "gizli": [], "title": "", "lang": "",
                  "generator": [], "article": 0, "css": [], "yorum_ie": []}
        self.stack = []
        self.cur_a = None
        self.script = None
        self.style = None
        self.in_title = False
        self.title_done = False
        self.metin = []
        self.metin_len = 0

    # ---- yardımcılar
    def _ust_gizli(self):
        return self.stack[-1][1] if self.stack else False

    def _kok(self):
        for e in reversed(self.stack):
            if e[2] is not None:
                return e[2]
        return None

    def _olaylar(self, a, line):
        for k, v in a.items():
            if k.startswith("on") and len(k) > 2 and v and OLAY_SUPHELI.search(v):
                self.o["events"].append((line, k, v))

    def _kapat_gizli(self, kok):
        if kok["metin"] > 150 or kok["linkler"]:
            self.o["gizli"].append(kok)

    # ---- olaylar
    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        line = self.getpos()[0]
        gizli_kendi = bool(GIZLI_STIL.search(a.get("style", ""))) or ("hidden" in a and tag != "input")
        ust = self._ust_gizli()
        kum = ust or gizli_kendi
        self._olaylar(a, line)
        if tag in VOID:
            self._void(tag, a, line, kum)
            return
        kok = None
        if gizli_kendi and not ust:
            kok = {"line": line, "tag": tag, "metin": 0, "linkler": [], "ornek": ""}
        self.stack.append([tag, kum, kok])
        if tag == "html":
            self.o["lang"] = a.get("lang", "")
        elif tag == "script":
            self.script = [line, a, []]
        elif tag == "style":
            self.style = []
        elif tag == "title" and not self.title_done:
            self.in_title = True
        elif tag == "article":
            self.o["article"] += 1
        elif tag == "a":
            href = a.get("href", "")
            ent = [line, href, kum, a.get("style", ""), []]
            self.o["links"].append(ent)
            self.cur_a = ent
            kk = self._kok()
            if kk is not None and href:
                kk["linkler"].append(href)
        elif tag in ("iframe", "frame"):
            w, h = a.get("width", "").strip(), a.get("height", "").strip()
            sifir = w in ("0", "1") or h in ("0", "1")
            self.o["iframes"].append((line, tag, a.get("src", ""), kum or sifir))
        elif tag == "object":
            self.o["iframes"].append((line, tag, a.get("data", ""), kum))
        elif tag == "form":
            self.o["forms"].append((line, a.get("action", "")))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def _void(self, tag, a, line, kum):
        if tag == "meta":
            if a.get("http-equiv", "").lower() == "refresh":
                self.o["refresh"].append((line, a.get("content", "")))
            if a.get("name", "").lower() == "generator":
                self.o["generator"].append(a.get("content", ""))
        elif tag == "link":
            rel = a.get("rel", "").lower()
            href = a.get("href", "")
            if "canonical" in rel:
                self.o["canonical"].append((line, href))
            elif href:
                self.o["res"].append((rel.split()[0] if rel else "link", href, line))
        elif tag == "base":
            self.o["base"].append((line, a.get("href", "")))
        elif tag == "embed":
            self.o["iframes"].append((line, "embed", a.get("src", ""), kum))
        elif tag in ("img", "source", "track"):
            for k in ("src", "data-src"):
                if a.get(k):
                    self.o["res"].append((tag, a[k], line))

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                for j in range(len(self.stack) - 1, i - 1, -1):
                    if self.stack[j][2] is not None:
                        self._kapat_gizli(self.stack[j][2])
                del self.stack[i:]
                break
        if tag == "a":
            self.cur_a = None
        if tag == "script" and self.script is not None:
            line, a, parts = self.script
            self.o["scripts"].append((line, a, "".join(parts)))
            self.script = None
        elif tag == "style" and self.style is not None:
            if len(self.o["css"]) < 20:
                self.o["css"].append("".join(self.style)[:200000])
            self.style = None
        elif tag == "title" and self.in_title:
            self.in_title = False
            self.title_done = True

    def handle_data(self, d):
        if self.script is not None:
            self.script[2].append(d)
            return
        if self.style is not None:
            self.style.append(d)
            return
        if self.in_title:
            self.o["title"] += d
            return
        s = d.strip()
        if not s:
            return
        if self.cur_a is not None and sum(len(x) for x in self.cur_a[4]) < 80:
            self.cur_a[4].append(s[:80])
        kk = self._kok()
        if kk is not None:
            kk["metin"] += len(s)
            if not kk["ornek"]:
                kk["ornek"] = s[:120]
        elif self.metin_len < 400000:
            self.metin.append(s)
            self.metin_len += len(s)

    def handle_comment(self, data):
        if data.lstrip().lower().startswith("[if") and len(self.o["yorum_ie"]) < 20:
            self.o["yorum_ie"].append(data[:600])

    def kapat(self):
        self.close()
        for e in self.stack:
            if e[2] is not None:
                self._kapat_gizli(e[2])
        self.stack = []
        self.o["metin"] = " ".join(self.metin)
        return self.o


# --------------------------------------------------------------------------- HTML çözümleme
def surum_kaydi(ctx, url):
    m = re.search(r"/wp-content/(plugins|themes)/([^/?#]+)/[^?#]*\?(?:[^#]*&)?ver=([0-9A-Za-z._-]+)", url)
    if m:
        ctx.ver[(m.group(1), m.group(2))][m.group(3)] += 1


def analiz_html(ctx, rel, text):
    B = ctx.bul
    p = SayfaIncele()
    try:
        p.feed(text)
        o = p.kapat()
    except Exception as e:  # bozuk HTML
        ctx.hata(rel, e)
        return None
    for g in set(GTM_ID.findall(text)):
        ctx.gtm[g] += 1
    # --- WordPress sürümü
    for g in o["generator"]:
        m = re.match(r"WordPress\s+([0-9][0-9.]*)", g.strip())
        if m:
            ctx.wp_surum[m.group(1)] += 1
    # --- scriptler
    for line, a, body in o["scripts"]:
        src = a.get("src", "").strip()
        typ = a.get("type", "").strip()
        if src:
            surum_kaydi(ctx, src)
            h = host_of(src)
            if not h or ctx.bizim(h):
                continue
            ctx.dis["script"][h].add(rel)
            if ctx.izinli(h):
                continue
            ctx.dis_script_url[src] = h
            if ctx.bilinen(h):
                B.ekle("yüksek", "BILINEN_ALAN", "Bu projede daha önce bulunan yabancı script adresi: %s" % h, rel,
                       'satır %d: <script src="%s">' % (line, src[:150]), anahtar=h,
                       aciklama="Sayfaya sonradan eklenmiş yabancı script; ziyaretçinin tarayıcısı bu adresten kod yükler.")
            else:
                B.ekle("yüksek", "DIS_SCRIPT", "Bilinmeyen dış sunucudan script yükleniyor: %s" % h, rel,
                       'satır %d: <script src="%s">' % (line, src[:150]), anahtar=h,
                       aciklama="Sitenin kendi alan adı ve tanınan servisler dışında bir sunucudan kod yükleniyor.")
        else:
            if not JS_TUR.match(typ):
                continue
            norm = re.sub(r"\s+", " ", body).strip()
            if len(norm) < 20:
                continue
            hk = hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()[:12]
            ent = ctx.inline.get(hk)
            if ent is None:
                sk, isr = js_isaretleri(norm, ctx)
                ent = ctx.inline[hk] = {"skor": sk, "isaret": isr, "ornek": norm[:160], "dosyalar": set(), "boyut": len(norm)}
            ent["dosyalar"].add(rel)
    # --- iframe / object / embed
    for line, tag, src, gizli in o["iframes"]:
        h = host_of(src)
        if not h or ctx.bizim(h):
            continue
        ctx.dis["iframe"][h].add(rel)
        if ctx.izinli(h):
            continue
        sev = "yüksek" if gizli else "orta"
        B.ekle(sev, "DIS_IFRAME", "Bilinmeyen dış sunucudan %s%s: %s" % (tag, " (gizli/sıfır boyutlu)" if gizli else "", h), rel,
               'satır %d: <%s src="%s">' % (line, tag, src[:150]), anahtar=h + ("#g" if gizli else ""))
    # --- bağlantılar
    for line, href, gizli, stil, parca in o["links"]:
        hl = href.strip().lower()
        if hl.startswith("javascript:") and OLAY_SUPHELI.search(href):
            B.ekle("orta", "JS_HREF", "Bağlantıda şüpheli javascript: adresi", rel, 'satır %d: %s' % (line, href[:150]), anahtar="jshref")
            continue
        h = host_of(href)
        if h and not ctx.bizim(h):
            ctx.dis["a"][h].add(rel)
            if ctx.izinli(h):
                continue
            metin = " ".join(parca)[:80]
            bagl = ctx.link_baglam[h]
            if len(bagl) < 5:
                bagl.append((rel, line, href[:120], metin))
            kanit = 'satır %d: <a href="%s"%s>%s</a>' % (line, href[:120], (' style="%s"' % stil[:60]) if stil else "", metin)
            if re.search(r"color\s*:\s*inherit", stil, re.I) and re.search(r"text-decoration\s*:\s*none", stil, re.I):
                B.ekle("yüksek", "GIZLENMIS_LINK", "Yazıya uydurulmuş (renk/altçizgi gizlenmiş) yabancı bağlantı: %s" % h, rel, kanit, anahtar=h,
                       aciklama="Sayfa içeriğine sonradan eklenmiş SEO spam bağlantısı belirtisi: bağlantı normal metin gibi görünecek şekilde biçimlendirilmiş.")
            elif SPAM.search(h + " " + metin) or SPAM_EK.search(h + " " + metin):
                B.ekle("yüksek", "SPAM_LINK", "Spam/kumar/akademik yazım hizmeti bağlantısı: %s" % h, rel, kanit, anahtar=h)
    # --- form
    for line, act in o["forms"]:
        h = host_of(act)
        if h and not ctx.bizim(h):
            ctx.dis["form"][h].add(rel)
            if not ctx.izinli(h):
                B.ekle("orta", "DIS_FORM", "Form verisi dış sunucuya gönderiliyor: %s" % h, rel,
                       'satır %d: <form action="%s">' % (line, act[:150]), anahtar=h)
    # --- meta refresh / base / canonical
    for line, c in o["refresh"]:
        m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", c, re.I)
        tgt = m.group(1).strip() if m else ""
        h = host_of(tgt)
        if h and not ctx.bizim(h):
            B.ekle("yüksek", "META_REFRESH_DIS", "Sayfa dış adrese yönlendiriyor (meta refresh): %s" % h, rel,
                   "satır %d: %s" % (line, c[:150]), anahtar=h)
        else:
            B.ekle("bilgi", "META_REFRESH_IC", "Sayfa sitenin kendi içinde başka adrese yönlendiriyor (meta refresh)", rel,
                   "satır %d: %s" % (line, c[:150]), anahtar="ic")
    for line, href in o["base"]:
        h = host_of(href)
        if h and not ctx.bizim(h):
            B.ekle("yüksek", "BASE_DIS", "<base href> dış adrese işaret ediyor: %s" % h, rel, "satır %d: %s" % (line, href[:150]), anahtar=h)
    for line, href in o["canonical"]:
        h = host_of(href)
        if h and ctx.site and not ctx.bizim(h):
            B.ekle("orta", "CANONICAL_DIS", "canonical adres başka alan adına işaret ediyor: %s" % h, rel, "satır %d: %s" % (line, href[:150]), anahtar=h)
    for line, k, v in o["events"]:
        B.ekle("orta", "OLAY_KODU", "HTML olay özniteliğinde şüpheli kod (%s)" % k, rel, "satır %d: %s" % (line, v[:150]), anahtar=k)
    # --- dış kaynaklar (css/img)
    for tur, url, line in o["res"]:
        surum_kaydi(ctx, url)
        h = host_of(url)
        if h and not ctx.bizim(h):
            kind = "stil" if tur in ("stylesheet", "preload", "prefetch") else "görsel/medya" if tur in ("img", "source", "track") else None
            if kind:
                ctx.dis[kind][h].add(rel)
            if kind == "stil" and not ctx.izinli(h):
                B.ekle("orta", "DIS_STIL", "Bilinmeyen dış sunucudan stil dosyası: %s" % h, rel, 'satır %d: %s' % (line, url[:150]), anahtar=h)
    for ie in o["yorum_ie"]:
        for m in re.finditer(r"""(?:src|href)\s*=\s*["']([^"']+)""", ie, re.I):
            h = host_of(m.group(1))
            if h and not ctx.bizim(h):
                ctx.dis["koşullu yorum"][h].add(rel)
    # --- gizli bloklar
    for g in o["gizli"]:
        hosts = [host_of(x) for x in g["linkler"]]
        dis = [h for h in hosts if h and not ctx.bizim(h) and not ctx.izinli(h)]
        if dis or SPAM.search(g["ornek"] or ""):
            B.ekle("yüksek", "GIZLI_LINK", "Gizli blokta dış bağlantı / spam metin", rel,
                   "satır %d: %d bağlantı, örnek: %s" % (g["line"], len(g["linkler"]), (dis[:2] or [g["ornek"]])), anahtar="gizli")
        elif len([h for h in hosts if h and not ctx.bizim(h)]) >= 3:
            B.ekle("orta", "GIZLI_LINK_IC", "Gizli blokta çok sayıda (tanınan servislere ait) dış bağlantı", rel, "satır %d: %d bağlantı" % (g["line"], len(g["linkler"])), anahtar="gizli-ic")
    # --- ham metin denetimleri
    if re.search(r"<\?(?:php|=)", text):
        m = re.search(r"<\?(?:php|=)", text)
        B.ekle("yüksek", "HTML_PHP", "HTML içinde PHP kodu", rel, temiz(text[m.start(): m.start() + 120]), anahtar="php")
    mt = re.search(r"</html\s*>(.*)\Z", text, re.S | re.I)
    if mt:
        kalan = re.sub(r"<!--.*?-->", "", mt.group(1), flags=re.S).strip()
        if kalan:
            sev = "yüksek" if re.search(r"<script|<iframe|<a\s|<meta", kalan, re.I) else "orta"
            B.ekle(sev, "HTML_SONRASI", "</html> etiketinden sonra içerik var", rel, temiz(kalan, 160), anahtar=sev)
    ilk = re.search(r"<!doctype|<html", text, re.I)
    if ilk and ilk.start() > 0:
        once = text[:ilk.start()].lstrip("\ufeff \t\r\n")
        if re.search(r"<script|<iframe|<a\s", once, re.I):
            B.ekle("yüksek", "HTML_ONCESI", "<html> etiketinden önce script/iframe var", rel, temiz(once, 160), anahtar="once")
    for m in ISARETCI_HTML.finditer(text):
        if re.search(r"<!--\s*/%s\s*-->" % re.escape(m.group(1)), text):
            B.ekle("orta", "ISARETCI", "Enjeksiyon işaretleyici yorumları (<!--xxxxx--> ... <!--/xxxxx-->)", rel, m.group(0), anahtar="isaretci")
            break
    for d in BILINEN_ALAN:
        if d in text:
            i = text.find(d)
            B.ekle("yüksek", "BILINEN_ALAN_METIN", "Sayfada daha önce bulunan yabancı alan adı geçiyor: %s" % d, rel, temiz(text[max(0, i - 80): i + 80]), anahtar=d)
    if SIR_KALIP.search(text):
        m = SIR_KALIP.search(text)
        B.ekle("yüksek", "SIR", "Gizli anahtar / veritabanı parolası kalıbı", rel, temiz(text[max(0, m.start() - 30): m.start() + 60]), anahtar="sir")
    # --- spam / yabancı yazı
    baslik = re.sub(r"\s+", " ", o["title"]).strip()
    govde = o.get("metin", "")
    ms = SPAM.search(baslik)
    if ms:
        B.ekle("yüksek", "SPAM_BASLIK", "Sayfa başlığında kumar/spam anahtar kelimesi", rel, "başlık: %s" % baslik[:150], anahtar="baslik")
    else:
        ms2 = SPAM.findall(govde)
        if ms2:
            c = Counter(x.lower() for x in ms2)
            B.ekle("orta", "SPAM_METIN", "Sayfa metninde kumar/spam anahtar kelimesi", rel, "%s" % dict(c.most_common(4)), anahtar="metin")
    harf = max(1, len(re.findall(r"[^\W\d_]", baslik + " " + govde)))
    kir, cjk, ara = len(KIRIL.findall(baslik + govde)), len(CJK.findall(baslik + govde)), len(ARAP.findall(baslik + govde))
    for ad, n in (("Kiril (Rusça vb.)", kir), ("Çince/Japonca/Korece", cjk), ("Arapça", ara)):
        if n >= 15 and n / harf > 0.01:
            ctx.yabanci_yazi.setdefault(rel, []).append("%s %d" % (ad, n))
            B.ekle("orta", "YABANCI_YAZI", "Sayfada beklenmeyen yazı sistemi: %s" % ad, rel, "başlık: %s | %d karakter" % (baslik[:100], n), anahtar=ad)
    return {"article": o["article"], "title": baslik, "lang": o["lang"]}


def toplu_html_sonuclari(ctx):
    B = ctx.bul
    for hk, e in ctx.inline.items():
        if e["skor"] < 2:
            continue
        sev = "yüksek" if e["skor"] >= 4 else "orta"
        ad = "; ".join(x[0] for x in e["isaret"][:3])
        kanit = " | ".join(x[1] for x in e["isaret"][:2] if x[1]) or e["ornek"]
        for rel in sorted(e["dosyalar"]):
            B.ekle(sev, "INLINE_JS", "Satır içi script gizlenmiş/şüpheli (%s) [#%s]" % (ad, hk), rel, kanit, anahtar=hk)
    # az sayfada geçen yabancı bağlantılar (yukarıda işaretlenmemiş olanlar): gözden geçirilmeli
    isaretli = {k[1] for k in B.d if k[0] in ("GIZLENMIS_LINK", "SPAM_LINK")}
    nadir = [h for h, sayfalar in sorted(ctx.dis["a"].items())
             if h not in isaretli and not ctx.izinli(h) and len(sayfalar) <= 3 and h in ctx.link_baglam]
    if nadir:
        baslik = "Az sayfada (en çok 3) geçen yabancı bağlantılar: %d alan adı (gözden geçirin)" % len(nadir)
        for h in nadir:
            for rel, _line, _href, _metin in ctx.link_baglam[h]:
                B.ekle("düşük", "NADIR_LINK", baslik, rel, ", ".join(nadir[:25]) + (" …" if len(nadir) > 25 else ""), anahtar="nadir",
                       aciklama="Çoğu haber/kaynak göstergesi gibi meşru olabilir; tanımadığınız bir alan adı varsa bakın.")
        ctx.bilgi["nadir_link"] = nadir
    # boş arşiv sayfaları
    var = any(v["article"] > 0 for v in ctx.html.values())
    if var:
        bos = [(rel, v) for rel, v in ctx.html.items()
               if re.match(r"^(?:category|tag)/[^/]+/index\.html$", rel) and v["article"] == 0]
        spamli = sum(1 for rel, v in bos if SPAM.search(v["title"]) or KIRIL.search(v["title"]) or CJK.search(v["title"]))
        # çoğu spam/yabancı yazılıysa orta, değilse (tema örnek etiketleri vb.) düşük
        sev = "orta" if spamli >= 3 else "düşük"
        for rel, v in bos:
            B.ekle(sev, "BOS_ARSIV", "Boş kategori/etiket arşiv sayfaları (yazısı olmayan; %d sayfa, %d tanesinde spam/yabancı yazı)" % (len(bos), spamli), rel,
                   "başlık: %s" % v["title"][:120], anahtar="bos-arsiv",
                   aciklama=("Spam kampanyalarının bıraktığı terimler olabilir." if sev == "orta" else "Zararsız görünüyor (tema örnek etiketleri vb.); istenirse silinebilir."))


# --------------------------------------------------------------------------- diğer dosya türleri
def metin_oku(data):
    return data.decode("utf-8", "replace")


def js_incele(ctx, rel, t):
    B = ctx.bul
    sk, isr = js_isaretleri(t, ctx)
    uc_sk, uc_isr = js_isaretleri(t[-2500:], ctx) if len(t) > 5000 else (0, [])
    bas_sk, bas_isr = js_isaretleri(t[:1500], ctx) if len(t) > 5000 else (0, [])
    hepsi = list(isr)
    if uc_sk >= 2 and uc_sk >= sk:
        hepsi += [("DOSYA SONUNDA: " + a, b) for a, b in uc_isr]
        sk = max(sk, uc_sk + 1)
    if bas_sk >= 2 and bas_sk >= sk:
        hepsi += [("DOSYA BAŞINDA: " + a, b) for a, b in bas_isr]
        sk = max(sk, bas_sk + 1)
    if sk >= 2:
        sev = "yüksek" if sk >= 4 else "orta"
        ad = "; ".join(x[0] for x in hepsi[:3])
        kanit = " | ".join(x[1] for x in hepsi[:2] if x[1])
        B.ekle(sev, "JS_DOSYA", "JS dosyasında gizlenmiş/şüpheli kod (%s)" % ad, rel, kanit, anahtar=ad)
    for h in js_dis_alanlar(t):
        if not ctx.bizim(h) and not ctx.izinli(h):
            ctx.js_dis_alan[h].add(rel)
            if ctx.bilinen(h):
                B.ekle("yüksek", "BILINEN_ALAN_METIN", "Dosyada daha önce bulunan yabancı alan adı geçiyor: %s" % h, rel, h, anahtar=h)
    if SIR_KALIP.search(t):
        B.ekle("yüksek", "SIR", "Gizli anahtar / veritabanı parolası kalıbı", rel, "", anahtar="sir")


def css_incele(ctx, rel, t):
    B = ctx.bul
    for m in re.finditer(r"@import\s+(?:url\()?\s*['\"]?((?:https?:)?//[^'\")\s;]+)", t, re.I):
        h = host_of(m.group(1))
        if h and not ctx.bizim(h) and not ctx.izinli(h):
            B.ekle("orta", "CSS_IMPORT", "CSS başka sunucudan @import ediyor: %s" % h, rel, m.group(0), anahtar=h)
    kod_rx = r"expression\s*\(|[;{\s]behavior\s*:\s*url|-moz-binding|url\(\s*['\"]?javascript:"
    if re.search(kod_rx, t, re.I):
        m = re.search(kod_rx, t, re.I)
        B.ekle("orta", "CSS_KOD", "CSS içinde kod çalıştırabilen yapı", rel, temiz(t[max(0, m.start() - 30): m.end() + 60]), anahtar="css-kod")
    for m in re.finditer(r"url\(\s*['\"]?data:(text/html|application/javascript|text/javascript|application/x-javascript)", t, re.I):
        B.ekle("yüksek", "CSS_DATA", "CSS içinde data: URI ile %s" % m.group(1), rel, m.group(0), anahtar=m.group(1))
    for h in js_dis_alanlar(t):
        if not ctx.bizim(h) and not ctx.izinli(h):
            ctx.js_dis_alan[h].add(rel)
            if ctx.bilinen(h):
                B.ekle("yüksek", "BILINEN_ALAN_METIN", "Dosyada daha önce bulunan yabancı alan adı geçiyor: %s" % h, rel, h, anahtar=h)


def xml_incele(ctx, rel, ext, t):
    B = ctx.bul
    if re.search(r"<script\b|\bon[a-z]{3,12}\s*=\s*[\"']|javascript:|<foreignObject", t, re.I) and ext in ("svg", "xsl", "xslt", "xml"):
        m = re.search(r"<script\b|\bon[a-z]{3,12}\s*=\s*[\"']|javascript:|<foreignObject", t, re.I)
        B.ekle("yüksek", "XML_SCRIPT", "%s dosyasında script/olay kodu" % ext.upper(), rel, temiz(t[max(0, m.start() - 30): m.end() + 80]), anahtar=ext)
    if re.search(r"<!ENTITY|<!DOCTYPE[^>]*\[", t):
        B.ekle("orta", "XML_ENTITY", "XML dış varlık (ENTITY) tanımı", rel, "", anahtar="entity")
    if "sitemap" in rel.lower() and ext == "xml":
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", t):
            h = host_of(loc)
            if h and ctx.site and not ctx.bizim(h):
                B.ekle("yüksek", "SITEMAP_DIS", "Sitemap'te başka alan adına ait adres: %s" % h, rel, loc, anahtar=h)
            if SPAM.search(urllib.parse.unquote(loc)):
                B.ekle("orta", "SITEMAP_SPAM", "Sitemap'te spam kelimeli adres", rel, loc, anahtar="sitemap-spam")
    for h in js_dis_alanlar(t):
        if ext in ("svg", "xsl", "xslt") and not ctx.bizim(h) and not ctx.izinli(h) and not re.search(r"w3\.org|purl\.org|inkscape|sodipodi|adobe\.com|ns\.|creativecommons\.org|schemas|sitemaps\.org", h):
            ctx.js_dis_alan[h].add(rel)
    if any(d in t for d in BILINEN_ALAN):
        B.ekle("yüksek", "BILINEN_ALAN_METIN", "Dosyada daha önce bulunan yabancı alan adı geçiyor", rel, "", anahtar="xml-ioc")


PDF_ANAHTAR = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|AA|EmbeddedFiles?|RichMedia|SubmitForm|ImportData|XFA|GoToR|GoToE)\b")


def pdf_incele(ctx, rel, data):
    B = ctx.bul
    bulunan = Counter()

    def tara(b):
        for m in PDF_ANAHTAR.finditer(b):
            bulunan[m.group(1).decode()] += 1

    norm = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data[:60_000_000])
    tara(norm)
    n = 0
    for m in re.finditer(rb"stream\r?\n", norm):
        if n >= 3000:
            break
        bas = norm[max(0, m.start() - 400): m.start()]
        if b"/FlateDecode" not in bas or re.search(rb"/Subtype\s*/Image|/DCTDecode|/JPXDecode|/CCITTFax|/JBIG2", bas):
            continue
        son = norm.find(b"endstream", m.end())
        if son < 0:
            continue
        n += 1
        try:
            d = zlib.decompressobj().decompress(norm[m.end():son], 8_000_000)
            tara(d)
        except Exception:
            pass
    agir = {k: v for k, v in bulunan.items() if k in ("JavaScript", "JS", "Launch", "EmbeddedFile", "EmbeddedFiles", "RichMedia", "ImportData")}
    if agir:
        sev = "yüksek" if any(k in agir for k in ("Launch", "EmbeddedFile", "EmbeddedFiles", "RichMedia")) else "orta"
        B.ekle(sev, "PDF_AKTIF", "PDF içinde çalıştırılabilir/gömülü öğe: %s" % ", ".join(sorted(agir)), rel, str(dict(bulunan)), anahtar=",".join(sorted(agir)))
    elif bulunan.get("OpenAction") or bulunan.get("AA") or bulunan.get("SubmitForm") or bulunan.get("XFA"):
        B.ekle("düşük", "PDF_EYLEM", "PDF'te otomatik eylem/form: %s" % ", ".join(sorted(k for k in bulunan)), rel, str(dict(bulunan)), anahtar="pdf-eylem")


def ooxml_incele(ctx, rel, data):
    B = ctx.bul
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        B.ekle("orta", "OFFICE_BOZUK", "Office dosyası geçerli bir ZIP değil", rel, "", anahtar="bozuk")
        return
    bilgi = z.infolist()
    isimler = [i.filename for i in bilgi]
    toplam = sum(i.file_size for i in bilgi)
    if toplam > 400_000_000 or (len(data) > 0 and toplam / max(1, len(data)) > 200):
        B.ekle("orta", "ZIP_BOMBA", "Sıkıştırma oranı olağandışı (zip bombası şüphesi)", rel, "açılmış %d bayt" % toplam, anahtar="zipbomb")
    low = [n.lower() for n in isimler]
    if any(n.endswith("vbaproject.bin") for n in low):
        B.ekle("yüksek", "OFFICE_MAKRO", "Office dosyasında VBA makrosu", rel, "vbaProject.bin", anahtar="makro")
    if any("activex" in n for n in low):
        B.ekle("yüksek", "OFFICE_ACTIVEX", "Office dosyasında ActiveX", rel, "", anahtar="activex")
    if any("/embeddings/" in n or n.startswith("embeddings/") for n in low):
        B.ekle("orta", "OFFICE_GOMULU", "Office dosyasında gömülü nesne", rel, "", anahtar="gomulu")
    for n in isimler:
        if n.endswith(".rels"):
            try:
                t = z.read(n)[:300000].decode("utf-8", "replace")
            except Exception:
                continue
            for m in re.finditer(r"<Relationship\b[^>]*>", t):
                r = m.group(0)
                if 'TargetMode="External"' not in r:
                    continue
                tgt = re.search(r'Target="([^"]*)"', r)
                tip = re.search(r'Type="[^"]*/([A-Za-z]+)"', r)
                tgt, tip = (tgt.group(1) if tgt else ""), (tip.group(1) if tip else "")
                if tgt.lower().startswith("mailto:") or tip == "hyperlink":
                    continue
                sev = "yüksek" if tip in ("attachedTemplate", "oleObject", "externalLink", "frame") else "orta"
                B.ekle(sev, "OFFICE_DIS", "Office dosyası dışarıdan kaynak çekiyor (%s)" % tip, rel, tgt[:150], anahtar=tip)


def eski_office_incele(ctx, rel, data):
    B = ctx.bul
    if data[:4] != b"\xd0\xcf\x11\xe0":
        B.ekle("orta", "MAGIC", "Dosya uzantısı ile içeriği uyuşmuyor (eski Office bekleniyor)", rel, data[:8].hex(), anahtar="oleuyus")
        return
    for pat, ad in ((b"_VBA_PROJECT", "VBA"), (b"V\x00B\x00A\x00", "VBA"), (b"M\x00a\x00c\x00r\x00o\x00s\x00", "Macros"),
                    (b"AutoOpen", "AutoOpen"), (b"Document_Open", "Document_Open"), (b"WScript.Shell", "WScript.Shell")):
        if pat in data:
            B.ekle("yüksek", "OFFICE_MAKRO", "Eski Office dosyasında makro/otomatik çalışan kod belirtisi (%s)" % ad, rel, ad, anahtar="makro-eski")
            return


def zip_incele(ctx, rel, data):
    B = ctx.bul
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        isimler = z.namelist()[:300]
    except Exception:
        return
    kotu = [n for n in isimler if n.rsplit(".", 1)[-1].lower() in (RISKLI_SUNUCU | RISKLI_CALISTIRILABILIR)]
    if kotu:
        B.ekle("yüksek", "ZIP_ICERIK", "Arşivin içinde çalıştırılabilir/sunucu kodu var", rel, ", ".join(kotu[:5]), anahtar="zip-kotu")


def yazdirilabilir_mi(b):
    if not b:
        return False
    return sum(1 for x in b if x in (9, 10, 13) or 32 <= x < 127) / len(b) >= 0.85


def ikili_denetim(ctx, rel, data):
    for i, m in enumerate(IKILI_KOD.finditer(data)):
        if i >= 40:
            break
        if yazdirilabilir_mi(data[m.end(): m.end() + 80]):
            kanit = data[max(0, m.start() - 30): m.end() + 60].decode("latin-1")
            ctx.bul.ekle("yüksek", "IKILI_KOD", "Görsel/font dosyasının içinde okunabilir kod kalıbı", rel, kanit,
                         anahtar=m.group(0)[:12].decode("latin-1").lower())
            return


def icerik_tani(b):
    for ad, imza in (("JPEG", b"\xff\xd8\xff"), ("PNG", b"\x89PNG"), ("GIF", b"GIF8"), ("PDF", b"%PDF"), ("ZIP", b"PK\x03\x04")):
        if b.startswith(imza):
            return ad
    if b.startswith(b"RIFF") and b[8:12] == b"WEBP":
        return "WEBP"
    if re.match(rb"\s*(?:<\?php|<script|<html|<!doctype)", b[:64], re.I) or b[:2] == b"MZ" or b[:4] == b"\x7fELF" or b[:2] == b"#!":
        return "KOD"
    return None


def dosya_incele(ctx, rel, p, boyut, sembolik):
    B = ctx.bul
    ad = rel.rsplit("/", 1)[-1]
    ext = ad.rsplit(".", 1)[-1].lower() if "." in ad else ""
    ctx.tur[ext or "(yok)"] += 1
    if sembolik:
        B.ekle("orta", "SEMBOLIK", "Sembolik bağ (başka yere işaret edebilir)", rel, os.readlink(p), anahtar="symlink")
        return
    if ad.startswith(".") and ad not in (".nojekyll",) and not rel.startswith(".well-known/"):
        B.ekle("orta", "GIZLI_DOSYA", "Nokta ile başlayan gizli dosya", rel, ad, anahtar="gizli-dosya")
    parcalar = ad.lower().split(".")
    if len(parcalar) >= 3 and parcalar[-2] in (RISKLI_SUNUCU | RISKLI_CALISTIRILABILIR) and parcalar[-1] in (GORSEL_UZ | {"txt", "pdf"}):
        B.ekle("yüksek", "CIFT_UZANTI", "Çift uzantılı dosya (örn. .php.jpg)", rel, ad, anahtar="cift")
    if ext in RISKLI_SUNUCU:
        B.ekle("yüksek", "RISKLI_UZANTI", "Statik sitede sunucu tarafı betik dosyası (.%s)" % ext, rel, ad, anahtar="srv-" + ext)
    elif ext in RISKLI_CALISTIRILABILIR:
        B.ekle("yüksek", "RISKLI_UZANTI", "Çalıştırılabilir dosya (.%s)" % ext, rel, ad, anahtar="exe-" + ext)
    elif ext in RISKLI_YEDEK or ad.lower() in ("htaccess", ".htaccess", ".user.ini"):
        B.ekle("orta", "RISKLI_UZANTI", "Yedek/yapılandırma/arşiv dosyası (.%s)" % ext, rel, ad, anahtar="yedek-" + ext)
    if SHELL_AD.match(ad.rsplit(".", 1)[0]) and ext in (RISKLI_SUNUCU | {"txt", "html", "htm"}):
        B.ekle("yüksek", "SHELL_AD", "Bilinen web shell dosya adına benziyor", rel, ad, anahtar="shell-ad")
    if rel.startswith("wp-content/uploads/") and ext not in (GORSEL_UZ | FONT_UZ | OFFICE_X | OFFICE_ESKI | {"pdf", "mp3", "mp4", "webm", "ogg", "wav", "m4a", "avi", "mov", "wmv", "txt", "csv", "json", "css", "svg", "zip", "xml", ""}):
        B.ekle("orta", "UPLOADS_TUR", "wp-content/uploads içinde beklenmeyen dosya türü (.%s)" % ext, rel, ad, anahtar="up-" + ext)
    if ext in ("html", "htm", "js", "txt") and rel.startswith("wp-content/uploads/"):
        B.ekle("orta", "UPLOADS_KOD", "wp-content/uploads içinde HTML/JS/CSS/TXT dosyası (yükleme klasörü genelde yalnızca medya içerir)", rel, ad, anahtar="up-kod")
    if boyut == 0:
        B.ekle("bilgi", "BOS_DOSYA", "Boş dosya", rel, "", anahtar="bos")
        return
    if ext in HTML_UZ:
        return  # önce işlendi
    if boyut > 150_000_000:
        B.ekle("bilgi", "BUYUK", "150 MB üstü dosya içerik taramasına alınmadı", rel, str(boyut), anahtar="buyuk")
        return
    with open(p, "rb") as f:
        data = f.read()
    # magic
    mg = MAGIC.get(ext)
    if mg and not any(data.startswith(x) for x in mg):
        tani = icerik_tani(data)
        if tani == "KOD":
            sev, bas = "yüksek", "Dosya uzantısı (.%s) görsel/belge görünümünde ama içeriği kod" % ext
        elif tani in ("JPEG", "PNG", "GIF", "WEBP") and ext in GORSEL_UZ:
            sev, bas = "düşük", "Yanlış uzantılı görsel (içerik gerçek bir görsel, adı başka uzantıda)"
        else:
            sev, bas = "orta", "Dosya uzantısı (.%s) ile içeriği uyuşmuyor" % ext
        B.ekle(sev, "MAGIC", bas, rel, "içerik: %s · %s" % (tani or "bilinmiyor", data[:16].hex()), anahtar="magic-" + sev + (ext if sev != "düşük" else ""))
    elif ext == "webp" and data[8:12] != b"WEBP":
        B.ekle("orta", "MAGIC", "Dosya uzantısı (.webp) ile içeriği uyuşmuyor", rel, data[:16].hex(), anahtar="magic-webp")
    elif ext == "eot" and len(data) >= 36 and data[34:36] != b"LP":
        B.ekle("düşük", "MAGIC", "EOT font başlığı beklenen biçimde değil", rel, "", anahtar="magic-eot")
    if ext in METIN_UZ:
        t = metin_oku(data)
        if ext in JS_UZ:
            if rel not in ctx.dogrulanan:
                js_incele(ctx, rel, t)
        elif ext in CSS_UZ:
            if rel not in ctx.dogrulanan:
                css_incele(ctx, rel, t)
        elif ext in XML_UZ:
            xml_incele(ctx, rel, ext, t)
        else:
            if SIR_KALIP.search(t):
                B.ekle("yüksek", "SIR", "Gizli anahtar / veritabanı parolası kalıbı", rel, "", anahtar="sir")
            if re.search(r"<\?php|<script\b", t[:200000]) and ext in ("txt", "json", "map", "md", "csv"):
                B.ekle("orta", "METIN_KOD", ".%s dosyasında kod kalıbı" % ext, rel, "", anahtar="metin-kod-" + ext)
            for d in BILINEN_ALAN:
                if d in t:
                    B.ekle("yüksek", "BILINEN_ALAN_METIN", "Dosyada daha önce bulunan yabancı alan adı geçiyor: %s" % d, rel, d, anahtar=d)
        return
    if ext == "pdf":
        pdf_incele(ctx, rel, data)
        for m in re.finditer(rb"<\?php[\s]", data):
            if yazdirilabilir_mi(data[m.end(): m.end() + 80]):
                B.ekle("yüksek", "IKILI_KOD", "PDF içinde PHP kodu", rel, "<?php", anahtar="pdf-php")
                break
        return
    if ext in OFFICE_X:
        ooxml_incele(ctx, rel, data)
        return
    if ext in OFFICE_ESKI:
        eski_office_incele(ctx, rel, data)
        return
    if ext in ("zip", "jar", "apk"):
        zip_incele(ctx, rel, data)
        return
    ikili_denetim(ctx, rel, data)


# --------------------------------------------------------------------------- ağ yardımcıları
class YonlendirmeYok(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_al(url, timeout=25, max_bayt=2_000_000, takip=True, basliklar=None):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(basliklar or {})
    req = urllib.request.Request(url, headers=h)
    op = urllib.request.build_opener() if takip else urllib.request.build_opener(YonlendirmeYok)
    try:
        r = op.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        r = e
    st = getattr(r, "status", None) or getattr(r, "code", 0)
    try:
        body = r.read(max_bayt)
    except Exception:
        body = b""
    return st, dict(r.headers.items()), body


def http_json(url, timeout=40, deneme=3):
    son = None
    for i in range(deneme):
        try:
            st, _h, body = http_al(url, timeout=timeout, max_bayt=40_000_000)
            if st == 200:
                return json.loads(body.decode("utf-8", "replace"))
            if st in (404, 403):
                return None
            son = RuntimeError("HTTP %s" % st)
        except Exception as e:
            son = e
        time.sleep(2 * (i + 1))
    raise son


def surum_anahtari(v):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v))


# --------------------------------------------------------------------------- WordPress bütünlük (online)
def md5_sha(p):
    m, s = hashlib.md5(), hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            m.update(b)
            s.update(b)
    return m.hexdigest(), s.hexdigest()


def sag_toplam_esles(girdi, md5, sha):
    """Resmi liste girdisi (str | dict | list) yerel md5/sha256 ile eşleşiyor mu."""
    if isinstance(girdi, str):
        return girdi in (md5, sha)
    if isinstance(girdi, dict):
        for v in girdi.values():
            if sag_toplam_esles(v, md5, sha):
                return True
        return False
    if isinstance(girdi, list):
        return any(sag_toplam_esles(v, md5, sha) for v in girdi)
    return False


KOD_UZ = JS_UZ | CSS_UZ | HTML_UZ | {"svg", "xml", "xsl", "php", "json"}


def cekirdek_dogrula(ctx, api):
    B = ctx.bul
    if not ctx.wp_surum:
        ctx.butunluk.append({"bilesen": "WordPress çekirdeği", "surum": "-", "not": "sayfalarda sürüm bilgisi yok"})
        return
    surum = ctx.wp_surum.most_common(1)[0][0]
    adaylar = [surum]
    if surum.count(".") >= 2:
        adaylar.append(".".join(surum.split(".")[:2]))
    elif surum.count(".") == 1:
        adaylar.append(surum + ".0")
    cs, kullanilan = None, None
    for v in adaylar:
        j = http_json("%s/core/checksums/1.0/?version=%s&locale=en_US" % (api, v))
        if j and isinstance(j.get("checksums"), dict) and j["checksums"]:
            cs, kullanilan = j["checksums"], v
            break
    if not cs:
        ctx.butunluk.append({"bilesen": "WordPress çekirdeği", "surum": surum, "not": "wordpress.org'da bu sürümün sağlama listesi bulunamadı"})
        return
    ctx.bilgi.setdefault("api_ornek", []).append("çekirdek %s: %d kayıt, ilk 2: %s" % (kullanilan, len(cs), temiz(list(cs.items())[:2], 200)))
    es = fark = yok = 0
    for rel, p, boyut, sem in ctx.dosyalar:
        if sem or not (rel.startswith("wp-includes/") or rel.startswith("wp-admin/")):
            continue
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        resmi = cs.get(rel)
        if resmi is None:
            yok += 1
            if ext in KOD_UZ and ext not in ("json",):
                B.ekle("orta", "CEKIRDEK_FAZLA", "WordPress çekirdeğinin resmi sürümünde bulunmayan kod dosyası", rel, "WP %s" % kullanilan, anahtar="cekirdek-fazla")
            continue
        md5, sha = md5_sha(p)
        if sag_toplam_esles(resmi, md5, sha):
            es += 1
            ctx.dogrulanan.add(rel)
        else:
            fark += 1
            sev = "yüksek" if ext in KOD_UZ else "düşük"
            B.ekle(sev, "CEKIRDEK_FARK", "WordPress çekirdek dosyası resmi sürümden farklı", rel, "WP %s resmi sağlama toplamıyla uyuşmuyor" % kullanilan, anahtar="cekirdek-fark-" + sev)
    ctx.butunluk.append({"bilesen": "WordPress çekirdeği", "surum": kullanilan, "karsilastirilan": es + fark, "eslesen": es, "farkli": fark, "listede_yok": yok})


def eklenti_dosyalari(ctx, slug):
    on = "wp-content/plugins/%s/" % slug
    return [(rel, p, b) for rel, p, b, s in ctx.dosyalar if rel.startswith(on) and not s]


def eklenti_dogrula(ctx, slug, api, dl):
    B = ctx.bul
    dosyalar = eklenti_dosyalari(ctx, slug)
    if not dosyalar:
        return
    temel = re.sub(r"-(?:trunk|master|main|dev)$", "", slug)
    adaylar = [v for v, _ in ctx.ver.get(("plugins", slug), Counter()).most_common()]
    ek = []
    try:
        info = http_json("%s/plugins/info/1.0/%s.json" % (api, temel))
        if info is None:
            # eski uç nokta bulamadıysa yeni uç noktayı da dene
            j2 = http_json("%s/plugins/info/1.2/?action=plugin_information&request%%5Bslug%%5D=%s" % (api, temel))
            if isinstance(j2, dict) and j2.get("slug"):
                info = j2
        if info and isinstance(info.get("versions"), dict):
            ek = sorted((v for v in info["versions"] if v != "trunk"), key=surum_anahtari, reverse=True)[:25]
            if info.get("version") and info["version"] not in ek:
                ek.insert(0, info["version"])
        elif not info:
            ctx.butunluk.append({"bilesen": "eklenti: " + slug, "surum": ",".join(adaylar[:2]) or "-", "not": "wordpress.org'da bulunamadı (ticari/özel eklenti): dosyalar yalnızca gizleme taramasından geçti"})
            return
    except Exception as e:
        ek = []
    tum = []
    for v in adaylar + ek:
        if v not in tum:
            tum.append(v)
    yerel = {}
    for rel, p, b in dosyalar:
        yerel[rel[len("wp-content/plugins/%s/" % slug):]] = (rel, p)
    hesap = {}

    def dene(v):
        try:
            return v, http_json("%s/plugin-checksums/%s/%s.json" % (dl, temel, v))
        except Exception as e:
            return v, e

    en_iyi = None
    with cf.ThreadPoolExecutor(6) as ex:
        sonuclar = list(ex.map(dene, tum))
    for v, j in sonuclar:
        if not isinstance(j, dict) or not isinstance(j.get("files"), dict):
            continue
        if len(ctx.bilgi.setdefault("api_ornek", [])) < 6 and not any(x.startswith("eklenti %s " % slug) for x in ctx.bilgi["api_ornek"]):
            ctx.bilgi["api_ornek"].append("eklenti %s %s: anahtarlar %s; %d dosya; ilk: %s" % (
                slug, v, list(j.keys())[:6], len(j["files"]), temiz(list(j["files"].items())[:1], 160)))
        es = fark = 0
        for alt, (rel, p) in yerel.items():
            g = j["files"].get(alt)
            if g is None:
                continue
            if rel not in hesap:
                hesap[rel] = md5_sha(p)
            if sag_toplam_esles(g, *hesap[rel]):
                es += 1
            else:
                fark += 1
        skor = (es, surum_anahtari(v))
        if es + fark >= 1 and (en_iyi is None or skor > en_iyi[0]):
            en_iyi = (skor, v, j, es, fark)
    if not en_iyi:
        ctx.butunluk.append({"bilesen": "eklenti: " + slug, "surum": ",".join(adaylar[:2]) or "-", "not": "resmi sağlama listesi alınamadı veya hiç dosya eşleşmedi"})
        return
    _s, v, j, es, fark = en_iyi
    oran = es / max(1, es + fark)
    ctx.butunluk.append({"bilesen": "eklenti: " + slug, "surum": v, "karsilastirilan": es + fark, "eslesen": es, "farkli": fark,
                         "not": "" if oran >= 0.5 else "hiçbir resmi sürümle yeterince eşleşmedi"})
    for alt, (rel, p) in yerel.items():
        g = j["files"].get(alt)
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if g is None:
            if ext in KOD_UZ and ext != "json":
                B.ekle("orta", "EKLENTI_FAZLA", "Eklentinin resmi sürümünde bulunmayan kod dosyası (%s)" % slug, rel, "resmi %s sürümünde yok" % v, anahtar="fazla-" + slug)
            continue
        if sag_toplam_esles(g, *(hesap.get(rel) or md5_sha(p))):
            ctx.dogrulanan.add(rel)
        elif ext in KOD_UZ:
            sev = "yüksek" if oran >= 0.6 else "orta"
            B.ekle(sev, "EKLENTI_FARK", "Eklenti dosyası resmi %s sürümünden farklı" % v, rel, "%s: resmi sağlama toplamıyla uyuşmuyor (%d/%d dosya eşleşti)" % (slug, es, es + fark), anahtar="fark-%s-%s" % (slug, sev))


def butunluk_kontrol(ctx, api, dl):
    try:
        cekirdek_dogrula(ctx, api)
    except Exception as e:
        ctx.butunluk.append({"bilesen": "WordPress çekirdeği", "surum": "-", "not": "doğrulanamadı: %s" % temiz(e, 150)})
    plug = sorted({rel.split("/")[2] for rel, _p, _b, _s in ctx.dosyalar if rel.startswith("wp-content/plugins/") and rel.count("/") >= 3})
    for slug in plug:
        try:
            eklenti_dogrula(ctx, slug, api, dl)
        except Exception as e:
            ctx.butunluk.append({"bilesen": "eklenti: " + slug, "surum": "-", "not": "doğrulanamadı: %s" % temiz(e, 150)})
    tema = sorted({rel.split("/")[2] for rel, _p, _b, _s in ctx.dosyalar if rel.startswith("wp-content/themes/") and rel.count("/") >= 3})
    for t in tema:
        ctx.butunluk.append({"bilesen": "tema: " + t, "surum": ",".join(v for v, _ in ctx.ver.get(("themes", t), Counter()).most_common(1)) or "-",
                             "not": "özel/ticari tema: resmi sağlama listesi yok, yalnızca gizleme taramasından geçti"})


# --------------------------------------------------------------------------- canlı site ve dış kontroller
def parmak(body):
    """Gövdenin sayı/belirteç farklarından bağımsız kısa parmak izi (iki yanıt aynı sayfa mı diye bakmak için)."""
    t = body.decode("latin-1", "replace")
    t = re.sub(r"[0-9A-Fa-f]{12,}", "#", t)
    t = re.sub(r"\d+", "0", t)
    t = re.sub(r"\s+", " ", t)
    return hashlib.sha1(t.encode("latin-1", "replace")).hexdigest()[:12]


def canli_kontrol(ctx, host, sucuri=True, taban=None):
    B = ctx.bul
    sonuc = {"yollar": [], "sucuri": None, "ioc": []}
    taban = taban or "https://%s/" % host

    def al(yol):
        try:
            st, h, body = http_al(taban + yol, timeout=20, max_bayt=60000, takip=False)
            return {"yol": yol, "durum": st, "tip": h.get("Content-Type", "").split(";")[0].strip(), "bayt": len(body), "parmak": parmak(body)}
        except Exception as e:
            return {"yol": yol, "durum": -1, "tip": "", "bayt": 0, "parmak": "", "hata": temiz(e, 80)}

    def dene(item):
        yol, tur = item
        time.sleep(0.2)
        try:
            st, h, body = http_al(taban + yol, timeout=20, max_bayt=60000, takip=False)
            return yol, tur, st, h.get("Content-Type", ""), h.get("Location", ""), body
        except Exception as e:
            return yol, tur, -1, "", "", temiz(e, 80).encode()

    # Var olmayan adreslere (kanarya) ve ana sayfaya verilen yanıtlar: site her adrese 200 dönüyorsa ya da tarama sırasında bir
    # güvenlik duvarı istekleri engelleyip aynı sayfayı gösteriyorsa, 200 yanıtı bir dosyanın var olduğunu kanıtlamaz.
    rnd = os.urandom(4).hex()
    kan_bas = [al("__tarama-yok-%s.php" % rnd), al("__tarama-yok-%s" % rnd), al("__tarama-yok-%s.txt" % rnd)]
    ana = al("")
    with cf.ThreadPoolExecutor(2) as ex:
        res = list(ex.map(dene, YOLLAR))
    kan_son = [al("__tarama-yok-%s-b.php" % rnd), al("__tarama-yok-%s-b" % rnd)]
    referans = [k for k in kan_bas + kan_son + [ana] if k["durum"] == 200]
    sonuc["kanarya"] = {"basta": [[k["durum"], k["tip"], k["bayt"]] for k in kan_bas], "sonda": [[k["durum"], k["tip"], k["bayt"]] for k in kan_son]}

    def referans_gibi(st, ct, body):
        if st != 200:
            return False
        ct = ct.split(";")[0].strip()
        pf, n = parmak(body), len(body)
        return any(k["tip"] == ct and (k["parmak"] == pf or abs(k["bayt"] - n) <= max(64, int(k["bayt"] * 0.03))) for k in referans)

    sayac_ca = 0
    for yol, tur, st, ct, loc, body in res:
        ca = referans_gibi(st, ct, body)
        sonuc["yollar"].append({"yol": yol, "tur": tur, "durum": st, "tip": ct.split(";")[0], "yonlendirme": loc[:100], **({"catch_all": True} if ca else {})})
        if ca:
            sayac_ca += 1
            continue
        if tur == "shell" and st == 200:
            B.ekle("yüksek", "CANLI_SHELL", "Canlı sitede şüpheli dosya yanıt veriyor: /%s" % yol, None, "HTTP %s %s" % (st, ct), anahtar=yol)
        elif tur == "gizli" and st == 200:
            B.ekle("yüksek", "CANLI_GIZLI", "Canlı sitede yedek/yapılandırma dosyası açık: /%s" % yol, None, "HTTP %s %s" % (st, ct), anahtar=yol)
        elif tur == "bilgi" and st == 200 and yol.endswith("/") and b"Index of" in body[:2000]:
            B.ekle("orta", "CANLI_DIZIN", "Dizin listeleme açık: /%s" % yol, None, "Index of", anahtar=yol)
        elif tur == "bilgi" and st == 200 and not yol.endswith("/"):
            B.ekle("orta", "CANLI_WP", "Statik sitede WordPress/PHP uç noktası yanıt veriyor: /%s" % yol, None, "HTTP 200 %s" % ct, anahtar=yol)
    sonuc["catch_all_sayisi"] = sayac_ca
    if sayac_ca:
        if any(k["durum"] == 200 for k in kan_bas):
            B.ekle("düşük", "CANLI_CATCHALL", "Canlı site var olmayan adreslere de 200 yanıtı veriyor (%d yoklama bu yüzden değerlendirilemedi)" % sayac_ca, None,
                   "kanarya: %s" % sonuc["kanarya"]["basta"], anahtar="catchall",
                   aciklama="Site her adrese aynı sayfayı döndürüyor (yumuşak 404); 200 yanıtından 'dosya var' sonucu çıkarılamaz. Yoklama yalnızca farklı yanıtlar için geçerlidir.")
        else:
            B.ekle("düşük", "CANLI_ENGEL", "Yoklama sırasında site, var olmayan adreslere de 200 sayfa döndürmeye başladı (%d yoklama güvenilir değil)" % sayac_ca, None,
                   "kanarya başta: %s, sonda: %s" % (sonuc["kanarya"]["basta"], sonuc["kanarya"]["sonda"]), anahtar="engel",
                   aciklama="İlk istekler normal yanıtlanıp sonrakiler aynı sayfaya dönüyorsa sunucunun güvenlik duvarı/hız sınırı taramayı engelliyor olabilir. Bu sonuç dosya varlığı kanıtı değildir; birkaç dakika sonra yeniden çalıştırın.")
    if sucuri:
        try:
            st, _h, body = http_al("https://sitecheck.sucuri.net/api/v3/?scan=%s" % host, timeout=90, max_bayt=400000)
            try:
                j = json.loads(body.decode("utf-8", "replace"))
            except Exception:
                j = None
            ozet = {"http": st}
            if isinstance(j, dict):
                for k in ("warnings", "blacklists", "recommendations", "malware", "scan"):
                    if k in j:
                        ozet[k] = j[k]
                sonuc["sucuri_ham"] = json.dumps(j, ensure_ascii=False)[:60000]
            else:
                ozet["govde"] = body[:300].decode("utf-8", "replace")
            sonuc["sucuri"] = ozet
        except Exception as e:
            sonuc["sucuri"] = {"hata": temiz(e, 150)}
    for url, h in list(ctx.dis_script_url.items())[:6]:
        ent = {"url": url, "alan": h}
        try:
            ent["dns"] = sorted({x[4][0] for x in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)})
        except Exception as e:
            ent["dns"] = "çözümlenemiyor (%s)" % temiz(e, 60)
        if ent["dns"] and not isinstance(ent["dns"], str):
            try:
                st, hd, body = http_al(url if url.startswith("http") else "https:" + url, timeout=20, max_bayt=300000, takip=False)
                t = body.decode("utf-8", "replace")
                sk, isr = js_isaretleri(t, ctx)
                ent.update({"http": st, "tip": hd.get("Content-Type", "").split(";")[0], "bayt": len(body),
                            "sha256": hashlib.sha256(body).hexdigest(), "skor": sk, "isaretler": [a for a, _b in isr][:5],
                            "yonlendirme": hd.get("Location", "")[:120],
                            "ozellikler": [n for n, rx in (("eval", r"\beval\s*\("), ("atob", r"\batob\s*\("), ("document.write", r"document\.write"),
                                                          ("location", r"location\s*[.=]"), ("createElement(script)", r"createElement\(\s*['\"]script"),
                                                          ("XMLHttpRequest/fetch", r"XMLHttpRequest|fetch\s*\("), ("iframe", r"iframe")) if re.search(rx, t)]})
            except Exception as e:
                ent["http"] = "alınamadı (%s)" % temiz(e, 80)
        sonuc["ioc"].append(ent)
    ctx.dis_kontrol = sonuc


# Google Tag Manager: kapsayıcı (gtm.js) sitenin dosyalarında değil Google'da durur. Yönetim hesabı ele geçirilirse
# sitenin kendi dosyalarına dokunmadan her sayfaya kod eklenebilir; bu yüzden sayfalarda geçen kimlikler indirilip bakılır.
GTM_ETIKET = re.compile(r'"function"\s*:\s*"(__[A-Za-z0-9_]+)"')
GTM_OZEL = re.compile(r'"vtp_(?:html|javascript)"\s*:\s*(?:\[\s*"template"\s*,\s*)?"((?:[^"\\]|\\.)*)"', re.S)
GTM_ATTR_ALAN = re.compile(r"""(?:src|href|action)\s*=\s*["']?\s*(?:https?:)?//([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})""", re.I)
GTM_ZARARSIZ = re.compile(r"(?:^|\.)(?:schema\.org|w3\.org|sun\.com|mozilla\.org|apache\.org|example\.com|example\.org)$")


def js_kacis_coz(s):
    """JS/JSON dize kaçışlarını (\\uXXXX, \\xXX, \\/ vb.) çözer; GTM kapsayıcısındaki HTML bu biçimde saklanır."""
    def f(m):
        g = m.group(0)
        c = g[1]
        if c == "u" and len(g) == 6:
            return chr(int(g[2:], 16))
        if c == "x" and len(g) == 4:
            return chr(int(g[2:], 16))
        return {"n": "\n", "t": "\t", "r": "\r"}.get(c, c)
    return yol_temiz(re.sub(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", f, s, flags=re.S))


def gtm_incele(ctx, gid, body):
    """İndirilmiş bir GTM kapsayıcısını inceler: etiket türleri, özel HTML/JS içindeki yabancı alan adları ve kod işaretleri.
    Sonuç sözlüğünü döndürür, bulguları ctx'e ekler. Kapsayıcı içeriği saklanmaz."""
    B = ctx.bul
    ham = body.decode("utf-8", "replace")
    ent = {"bayt": len(body), "sha256": hashlib.sha256(body).hexdigest()[:16],
           "etiket_turleri": dict(Counter(GTM_ETIKET.findall(ham)).most_common(10))}
    mv = re.search(r'"version"\s*:\s*"([0-9]{1,6})"', ham)
    if mv:
        ent["yayin_surumu"] = mv.group(1)
    tum = js_kacis_coz(ham)
    ozel = [js_kacis_coz(m.group(1)) for m in GTM_OZEL.finditer(ham)]
    ent["ozel_kod_parcasi"] = len(ozel)

    def yabanci(h):
        h = h.lower().rstrip(".")
        return not ctx.izinli(h) and not ctx.bizim(h) and not GTM_ZARARSIZ.search(h)

    ozel_alan = set()
    for p in ozel:
        ozel_alan |= {h.lower() for h in JS_URL_ALAN.findall(p)} | {h.lower() for h in GTM_ATTR_ALAN.findall(p)}
    tum_alan = {h.lower() for h in JS_URL_ALAN.findall(tum)}
    ent["yabanci_alan_ozel_kod"] = sorted(h for h in ozel_alan if yabanci(h))[:15]
    ent["yabanci_alan_diger"] = sorted(h for h in tum_alan - ozel_alan if yabanci(h))[:15]
    kucuk = tum.lower()
    bilinen = [d for d in BILINEN_ALAN if d in kucuk]
    if bilinen:
        ent["bilinen_alan"] = bilinen
        B.ekle("yüksek", "GTM_BILINEN", "GTM kapsayıcısı (%s) bu projede daha önce bulunan yabancı alan adını içeriyor: %s" % (gid, ", ".join(bilinen)),
               None, ", ".join(bilinen), anahtar=gid)
    en_sk, en_isr = 0, []
    for p in ozel[:80]:
        sk, isr = js_isaretleri(p[:300000], ctx)
        if sk > en_sk:
            en_sk, en_isr = sk, isr
    ent["kod_skoru"] = en_sk
    if en_sk >= 5:
        B.ekle("orta", "GTM_KOD", "GTM kapsayıcısındaki özel kodda şüpheli belirtiler (%s)" % gid, None,
               "; ".join(a for a, _b in en_isr[:3]), anahtar=gid,
               aciklama="Özel HTML/JS etiketi gizlenmiş kod, dış script yükleme ya da yönlendirme belirtisi taşıyor; etiketi GTM panelinde açıp kimin eklediğini doğrulayın.")
    elif ent["yabanci_alan_ozel_kod"] or en_sk >= 3:
        B.ekle("düşük", "GTM_OZEL_ALAN", "GTM özel kodu tanınmayan sunuculara başvuruyor (%s): %s" % (gid, ", ".join(ent["yabanci_alan_ozel_kod"][:6]) or "script yükleyici"),
               None, "; ".join(a for a, _b in en_isr[:2]), anahtar=gid,
               aciklama="Pazarlama/analiz araçları böyle yükleme yapar. Bunların sitenin sahibi tarafından eklendiğini ve GTM hesabına yalnızca yetkililerin eriştiğini doğrulayın.")
    return ent


def gtm_kontrol(ctx, taban="https://www.googletagmanager.com"):
    sonuc = []
    for gid, n in ctx.gtm.most_common(5):
        ent = {"id": gid, "sayfa": n}
        try:
            st, _h, body = http_al("%s/gtm.js?id=%s" % (taban, gid), timeout=30, max_bayt=3_000_000)
            ent["http"] = st
            if st == 200 and body:
                ent.update(gtm_incele(ctx, gid, body))
        except Exception as e:
            ent["hata"] = temiz(e, 120)
        sonuc.append(ent)
    if len(ctx.gtm) > 1:
        ctx.bul.ekle("düşük", "GTM_COKLU", "Sayfalarda birden fazla GTM kimliği var: %s" % ", ".join(sorted(ctx.gtm)[:6]), None, "", anahtar="coklu",
                     aciklama="Hangisinin sitenin sahibine ait olduğunu doğrulayın; tanımadığınız bir kimlik sonradan eklenmiş olabilir.")
    ctx.bilgi["gtm"] = sonuc


# --------------------------------------------------------------------------- ClamAV günlüğü
def clamav_oku(ctx, yol):
    o = {"var": False}
    try:
        t = open(yol, encoding="utf-8", errors="replace").read()
    except OSError as e:
        return {"var": False, "hata": str(e)}
    o["var"] = True
    for ln in t.splitlines():
        m = re.match(r"^(.*): (\S+) FOUND$", ln)
        if m:
            dosya = m.group(1)
            dosya = re.sub(r"^.*?/site/", "", dosya) if "/site/" in dosya else dosya
            ctx.bul.ekle("yüksek", "CLAMAV", "ClamAV zararlı yazılım imzası: %s" % m.group(2), dosya, ln, anahtar=m.group(2))
        for k, rx in (("tarandi", r"Scanned files:\s*(\d+)"), ("bulasik", r"Infected files:\s*(\d+)"), ("hatali", r"Total errors:\s*(\d+)"),
                      ("veri", r"Data scanned:\s*(.+)"), ("sure", r"Time:\s*(.+)")):
            m = re.match(rx, ln.strip())
            if m:
                o[k] = m.group(1).strip()
    m = re.search(r"^(ClamAV [^\n]+)$", t, re.M)
    if m:
        o["surum"] = m.group(1).strip()
    m = re.search(r"Known viruses:\s*(\d+)", t)
    if m:
        o["imza"] = m.group(1)
    if "tarandi" not in o:
        hata = next((ln for ln in t.splitlines() if re.search(r"ERROR|No supported database|Can't|cannot", ln, re.I)), "özet satırı yok")
        o["var"] = False
        o["hata"] = "ClamAV özet vermedi: " + temiz(hata, 150)
    return o


# --------------------------------------------------------------------------- rapor
def mb(n):
    return "%.1f" % (n / 1048576)


def rapor_yaz(ctx, args, sure):
    bul = ctx.bul.liste()
    sayi = ctx.bul.sayilar()
    simdi = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    toplam_b = sum(b for _r, _p, b, _s in ctx.dosyalar)
    cl = ctx.bilgi.get("clamav") or {}
    L = []
    w = L.append
    w("# Virüs ve zararlı kod taraması: %s" % (args.ad or ctx.site or "site"))
    w("")
    w("- Tarih: %s · süre: %d sn · tarayıcı sürümü %s" % (simdi, sure, SURUM))
    w("- Taranan: %d dosya, %s MB%s" % (len(ctx.dosyalar), mb(toplam_b), (" · kaynak: " + args.kaynak) if args.kaynak else ""))
    w("- Alan adı: %s · çevrimiçi kontroller: %s" % (ctx.site or "?", "açık" if args.online else "kapalı"))
    w("- **Özet: yüksek %d · orta %d · düşük %d · bilgi %d**" % (sayi["yüksek"], sayi["orta"], sayi["düşük"], sayi["bilgi"]))
    if cl.get("var"):
        w("- ClamAV: %s dosya tarandı, **bulaşık: %s** (%s%s)" % (cl.get("tarandi", "?"), cl.get("bulasik", "?"), cl.get("surum", "sürüm ?"),
                                                                 (", %s imza" % cl["imza"]) if cl.get("imza") else ""))
    elif args.clamav_log:
        w("- ClamAV: sonuç okunamadı (%s)" % cl.get("hata", "günlük yok"))
    w("")
    w("Bu rapor otomatik taramadır; her bulgu zararlı demek değildir. Her bulgunun yanında kanıt satırı vardır.")
    w("")
    for sev in ("yüksek", "orta", "düşük", "bilgi"):
        grup = [b for b in bul if b["sev"] == sev]
        if not grup:
            continue
        w("## %s (%d)" % (sev.capitalize() if sev != "yüksek" else "Yüksek", len(grup)))
        w("")
        for b in grup:
            w("### %s" % b["baslik"])
            w("- Kural: `%s` · dosya: %d · adet: %d" % (b["kural"], b["dosya_sayisi"], b["adet"]))
            if b.get("aciklama"):
                w("- %s" % b["aciklama"])
            if b["kanit"]:
                w("- Kanıt: `%s`" % b["kanit"])
            if b["dosyalar"]:
                ornek = ", ".join("`%s`" % d for d in b["dosyalar"][:10])
                w("- Örnek dosyalar: %s%s" % (ornek, " …" if b["dosya_sayisi"] > 10 else ""))
            w("")
    # bütünlük
    if ctx.butunluk:
        w("## WordPress dosya bütünlüğü (wordpress.org resmi sağlama toplamlarıyla)")
        w("")
        w("| Bileşen | Sürüm | Karşılaştırılan | Eşleşen | Farklı | Not |")
        w("|---|---|---|---|---|---|")
        for r in ctx.butunluk:
            w("| %s | %s | %s | %s | %s | %s |" % (r.get("bilesen"), r.get("surum", ""), r.get("karsilastirilan", ""), r.get("eslesen", ""), r.get("farkli", ""), r.get("not", "")))
        w("")
        w("Doğrulanan (resmi dosyayla birebir aynı) dosya sayısı: %d" % len(ctx.dogrulanan))
        w("")
        for x in ctx.bilgi.get("api_ornek", []):
            w("- tanı: %s" % x)
        w("")
    # dış sunucular
    w("## Dış sunucular (sitenin kendi alan adı dışında)")
    w("")
    for tur in ("script", "iframe", "form", "stil", "koşullu yorum", "görsel/medya", "a"):
        d = ctx.dis.get(tur)
        if not d:
            continue
        w("**%s** (%d alan adı)" % ({"a": "bağlantı (a href)"}.get(tur, tur), len(d)))
        w("")
        for h, sayfalar in sorted(d.items(), key=lambda x: -len(x[1]))[:25]:
            w("- `%s`: %d sayfa%s" % (h, len(sayfalar), " (tanınan servis)" if ctx.izinli(h) else ""))
        w("")
    if ctx.js_dis_alan:
        w("**JS/CSS/SVG dosyalarında geçen, tanınmayan alan adları** (yorum satırlarındaki lisans/belge adresleri de olabilir)")
        w("")
        for h, d in sorted(ctx.js_dis_alan.items(), key=lambda x: -len(x[1]))[:40]:
            w("- `%s`: %d dosya, ör. `%s`" % (h, len(d), sorted(d)[0]))
        w("")
    # canlı
    dk = ctx.dis_kontrol
    if dk:
        w("## Canlı site ve dış kontroller")
        w("")
        if dk.get("yollar"):
            cevap = Counter(y["durum"] for y in dk["yollar"])
            w("- Yaygın web shell/yedek/yapılandırma yolları yoklandı (%d yol): yanıt dağılımı %s" % (len(dk["yollar"]), dict(cevap)))
            if dk.get("kanarya"):
                w("  - var olmayan adres denemesi (kanarya) yanıtları: başta %s, sonda %s" % (dk["kanarya"]["basta"], dk["kanarya"]["sonda"]))
            if dk.get("catch_all_sayisi"):
                w("  - %d yoklama, var olmayan adreslere/ana sayfaya verilen yanıtla aynı olduğu için değerlendirilmedi" % dk["catch_all_sayisi"])
            acik = [y for y in dk["yollar"] if y["durum"] not in (404, 403, -1) and not y.get("catch_all")]
            for y in acik:
                w("  - `/%s` → HTTP %s %s %s" % (y["yol"], y["durum"], y["tip"], y["yonlendirme"]))
        if dk.get("sucuri") is not None:
            w("- Sucuri SiteCheck: `%s`" % temiz(json.dumps(dk["sucuri"], ensure_ascii=False), 700))
        for e in dk.get("ioc", []):
            w("- Bulunan yabancı script adresi yoklaması: `%s`" % temiz(json.dumps(e, ensure_ascii=False), 700))
        w("")
    if ctx.bilgi.get("gtm"):
        w("## Google Tag Manager kapsayıcıları")
        w("")
        for e in ctx.bilgi["gtm"]:
            w("- `%s`" % temiz(json.dumps(e, ensure_ascii=False), 1300))
        w("")
    if ctx.html:
        w("## Dosya türleri")
        w("")
        w(", ".join("%s: %d" % (k, v) for k, v in ctx.tur.most_common(20)))
        w("")
    if ctx.hatalar:
        w("## Okunamayan / hata veren dosyalar")
        w("")
        for h in ctx.hatalar:
            w("- %s" % h)
        w("")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True, help="taranacak klasör (örn. site)")
    ap.add_argument("--site-host", default="", help="sitenin alan adı (örn. example.com)")
    ap.add_argument("--cikti", required=True, help="rapor klasörü")
    ap.add_argument("--ad", default="", help="rapor başlığında görünecek ad")
    ap.add_argument("--kaynak", default="", help="kaynak açıklaması (dal/commit)")
    ap.add_argument("--online", action="store_true", help="wordpress.org sağlama toplamı karşılaştırması")
    ap.add_argument("--canli", action="store_true", help="canlı site yoklamaları ve Sucuri (--site-host gerekir)")
    ap.add_argument("--clamav-log", default="", help="clamscan çıktısı")
    ap.add_argument("--wp-api", default="https://api.wordpress.org")
    ap.add_argument("--wp-dl", default="https://downloads.wordpress.org")
    a = ap.parse_args()
    t0 = time.time()
    ctx = Ctx(a)
    if not os.path.isdir(ctx.root):
        print("klasör yok:", ctx.root, file=sys.stderr)
        return 2
    # envanter
    for d, dn, fn in os.walk(ctx.root, followlinks=False):
        dn[:] = sorted(x for x in dn if x != ".git")
        for x in dn:
            if os.path.islink(os.path.join(d, x)):
                ctx.bul.ekle("orta", "SEMBOLIK", "Sembolik bağ (başka yere işaret edebilir)", os.path.relpath(os.path.join(d, x), ctx.root), "", anahtar="symlink-dir")
        for f in sorted(fn):
            p = os.path.join(d, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            ctx.dosyalar.append((os.path.relpath(p, ctx.root).replace(os.sep, "/"), p, st.st_size, stat.S_ISLNK(st.st_mode)))
    ctx.dosyalar.sort()
    # alan adı bilinmiyorsa canonical'dan bul
    # 1. geçiş: HTML
    for rel, p, boyut, sem in ctx.dosyalar:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext in HTML_UZ and not sem:
            try:
                with open(p, "rb") as f:
                    t = metin_oku(f.read())
                sonuc = analiz_html(ctx, rel, t)
                if sonuc is not None:
                    ctx.html[rel] = sonuc
            except Exception as e:
                ctx.hata(rel, e)
    toplu_html_sonuclari(ctx)
    # WordPress bütünlük (doğrulanan dosyalar 2. geçişte atlanır)
    if a.online:
        butunluk_kontrol(ctx, a.wp_api.rstrip("/"), a.wp_dl.rstrip("/"))
    # 2. geçiş: tüm dosyalar
    for rel, p, boyut, sem in ctx.dosyalar:
        try:
            dosya_incele(ctx, rel, p, boyut, sem)
        except Exception as e:
            ctx.hata(rel, e)
    # JS dosyalarında bulunan yabancı script adreslerinin yoklanması için (yalnızca HTML'den gelenler)
    if a.canli and a.site_host:
        try:
            canli_kontrol(ctx, a.site_host)
        except Exception as e:
            ctx.dis_kontrol = {"hata": temiz(e, 200)}
        try:
            gtm_kontrol(ctx)
        except Exception as e:
            ctx.bilgi["gtm"] = [{"hata": temiz(e, 150)}]
    if a.clamav_log:
        ctx.bilgi["clamav"] = clamav_oku(ctx, a.clamav_log)
    os.makedirs(a.cikti, exist_ok=True)
    md = rapor_yaz(ctx, a, int(time.time() - t0))
    with open(os.path.join(a.cikti, "virus_taramasi.md"), "w", encoding="utf-8") as f:
        f.write(md)
    js = {
        "surum": SURUM, "ad": a.ad, "kaynak": a.kaynak, "alan_adi": ctx.site,
        "tarih": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dosya_sayisi": len(ctx.dosyalar), "ozet": ctx.bul.sayilar(),
        "clamav": ctx.bilgi.get("clamav"), "butunluk": ctx.butunluk, "gtm": ctx.bilgi.get("gtm"),
        "dogrulanan_dosya": len(ctx.dogrulanan), "dis_kontrol": {k: v for k, v in ctx.dis_kontrol.items() if k != "sucuri_ham"},
        "bulgular": ctx.bul.liste(),
        "dis_sunucular": {t: {h: sorted(s)[:5] for h, s in d.items()} for t, d in ctx.dis.items()},
        "hatalar": ctx.hatalar,
    }
    with open(os.path.join(a.cikti, "virus_taramasi.json"), "w", encoding="utf-8") as f:
        json.dump(js, f, ensure_ascii=False, indent=1)
    if ctx.dis_kontrol.get("sucuri_ham"):
        with open(os.path.join(a.cikti, "sucuri.json"), "w", encoding="utf-8") as f:
            f.write(ctx.dis_kontrol["sucuri_ham"])
    s = ctx.bul.sayilar()
    print("ÖZET yüksek=%d orta=%d düşük=%d bilgi=%d | dosya=%d doğrulanan=%d | %d sn" % (
        s["yüksek"], s["orta"], s["düşük"], s["bilgi"], len(ctx.dosyalar), len(ctx.dogrulanan), time.time() - t0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
