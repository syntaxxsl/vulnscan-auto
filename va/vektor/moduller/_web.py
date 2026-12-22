# -*- coding: utf-8 -*-
"""Web tespit modülleri için ortak yardımcılar: parametre noktaları, URL kurma, yanıt karşılaştırma.

Modül yükleyici `_` ile başlayan dosyaları modül olarak yüklemez.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

ATLANAN_GIRDILER = {"submit", "button", "reset", "image", "file", "checkbox", "radio", "password"}
_UZUN_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{20,}")
# Durum değiştirebilecek bağlantı/parametre adları taranmaz.
RISKLI_ADLAR = re.compile(
    r"(sil|delete|remove|logout|signout|cikis|çıkış|iptal|cancel|onayla|execute|exec|cmd|shell|upload|yukle|admin|parola|password|sifre|şifre)",
    re.I,
)


class _BaglantiToplayici(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.baglantilar: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href") or ""
        if href:
            self.baglantilar.append(href)


class _FormToplayici(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.formlar: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "params": {},
            }
            self.formlar.append(self._form)
        elif self._form is not None and tag == "input":
            tur = (a.get("type") or "text").lower()
            ad = a.get("name") or ""
            if ad and tur not in ATLANAN_GIRDILER:
                self._form["params"].setdefault(ad, a.get("value", ""))
        elif self._form is not None and tag in ("textarea", "select"):
            ad = a.get("name") or ""
            if ad:
                self._form["params"].setdefault(ad, "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _url_kur(url: str, ciftler: list[tuple[str, str]]) -> str:
    parca = urlsplit(url)
    return urlunsplit((parca.scheme, parca.netloc, parca.path, urlencode(ciftler, doseq=True), ""))


def nokta_url(url: str, ad: str, deger: str) -> str:
    """URL'deki `ad` parametresini `deger` yapar; diğer parametreler korunur."""
    parca = urlsplit(url)
    ciftler = parse_qsl(parca.query, keep_blank_values=True)
    if any(k == ad for k, _ in ciftler):
        ciftler = [(k, deger if k == ad else v) for k, v in ciftler]
    else:
        ciftler.append((ad, deger))
    return _url_kur(url, ciftler)


def url_noktalari(hedef: str, sinir: int = 6) -> list[dict]:
    """Hedef URL'nin sorgu parametrelerini döndürür."""
    parca = urlsplit(hedef)
    ciftler = parse_qsl(parca.query, keep_blank_values=True)
    taban = _url_kur(hedef, ciftler)
    noktalar = []
    for ad, deger in ciftler:
        if ad and len(noktalar) < sinir:
            noktalar.append({"taban": taban, "parametre": ad, "deger": deger, "kaynak": "url"})
    return noktalar


def form_noktalari(yanit, hedef: str, form_siniri: int = 3, param_siniri: int = 6,
                   nokta_siniri: int = 8) -> list[dict]:
    """GET formlarındaki metin alanlarını döndürür. POST formlarına dokunulmaz."""
    if yanit is None or "html" not in yanit.baslik("content-type", "").lower():
        return []
    toplayici = _FormToplayici()
    try:
        toplayici.feed(yanit.metin[:400_000])
    except Exception:
        return []
    noktalar: list[dict] = []
    for form in toplayici.formlar:
        if form["method"] != "get" or not form["params"]:
            continue
        if form["action"]:
            eylem = urljoin(hedef, form["action"])
        else:
            parca = urlsplit(hedef)
            eylem = urlunsplit((parca.scheme, parca.netloc, parca.path, "", ""))
        parca = urlsplit(eylem)
        ciftler = parse_qsl(parca.query, keep_blank_values=True)
        adlar = {k for k, _ in ciftler}
        for k, v in form["params"].items():
            if k not in adlar:
                ciftler.append((k, v))
        taban = _url_kur(eylem, ciftler)
        for ad, deger in form["params"].items():
            if len(noktalar) >= nokta_siniri:
                return noktalar
            noktalar.append({"taban": taban, "parametre": ad, "deger": deger, "kaynak": "form"})
        if len(toplayici.formlar) > form_siniri and toplayici.formlar.index(form) >= form_siniri:
            break
    return noktalar


def baglanti_noktalari(yanit, hedef: str, param_siniri: int = 6, baglanti_siniri: int = 8) -> list[dict]:
    """Sayfadaki aynı alan adına giden ve sorgu parametresi taşıyan bağlantıları döndürür."""
    if yanit is None or "html" not in yanit.baslik("content-type", "").lower():
        return []
    toplayici = _BaglantiToplayici()
    try:
        toplayici.feed(yanit.metin[:400_000])
    except Exception:
        return []
    host = (urlsplit(hedef).hostname or "").lower()
    noktalar: list[dict] = []
    gorulen: set[str] = set()
    for href in toplayici.baglantilar[:baglanti_siniri]:
        if len(noktalar) >= param_siniri:
            break
        if href.startswith(("#", "mailto:", "javascript:", "tel:")) or RISKLI_ADLAR.search(href):
            continue
        tam = urljoin(hedef, href)
        parca = urlsplit(tam)
        if parca.scheme not in ("http", "https") or (parca.hostname or "").lower() != host:
            continue
        for ad, deger in parse_qsl(parca.query, keep_blank_values=True):
            if not ad or ad in gorulen or RISKLI_ADLAR.search(ad):
                continue
            gorulen.add(ad)
            noktalar.append({"taban": tam, "parametre": ad, "deger": deger, "kaynak": "bağlantı"})
            if len(noktalar) >= param_siniri:
                break
    return noktalar


def normalize(metin: str) -> str:
    """Dinamik belirteçleri (uzun token) ve boşlukları sadeleştirir."""
    return re.sub(r"\s+", " ", _UZUN_TOKEN.sub("T", metin or "")).strip()


def fark_orani(a: str, b: str) -> float:
    en_uzun = max(1, len(a), len(b))
    return abs(len(a) - len(b)) / en_uzun


def baglam_ozeti(metin: str, eslesme, once: int = 80, sonra: int = 120) -> str:
    if eslesme is None:
        return ""
    bas = max(0, eslesme.start() - once)
    bit = min(len(metin), eslesme.end() + sonra)
    return re.sub(r"\s+", " ", metin[bas:bit]).strip()
