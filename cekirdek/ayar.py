# -*- coding: utf-8 -*-
"""Yapılandırma: config.yaml dosyası + ortam değişkenleri."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml

KOK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VARSAYILAN_KESIF_SORGULARI = [".env dosya", "admin panel", "backup.sql", "wp-content"]


def _bool(deger, varsayilan=False):
    if deger is None:
        return varsayilan
    if isinstance(deger, bool):
        return deger
    return str(deger).strip().lower() in ("1", "true", "yes", "evet", "acik", "on")


def _env(ad, varsayilan=""):
    deger = os.environ.get(ad)
    return varsayilan if deger is None or deger == "" else deger


def _ilk_proxy(deger):
    if not deger:
        return None
    return str(deger).split(",")[0].strip() or None


@dataclass
class Ayar:
    data_dir: str = "."
    db_yolu: str = "tarama.db"
    rapor_dizini: str = "raporlar"
    eszamanli_limit: int = 20
    modul_zaman_asimi: float = 30.0
    istek_zaman_asimi: float = 10.0
    deneme_sayisi: int = 3
    deneme_bekleme: float = 0.5
    onbellek_ttl: float = 60.0
    hedef_limit: int = 20
    max_yanit_boyutu: int = 2_000_000

    proxy: Optional[str] = None
    tor_proxy: Optional[str] = None
    proxy_zorunlu: bool = False

    admin_user: str = "admin"
    admin_pass: str = "admin"
    api_token: str = ""
    gizli_anahtar: str = ""
    oturum_suresi: int = 86400

    ozel_ag_izin: bool = False

    moduller: Dict[str, bool] = field(default_factory=dict)
    modul_oncelik: Dict[str, int] = field(default_factory=dict)

    rate_limit_istek: int = 8
    portlar: List[int] = field(default_factory=lambda: [21, 22, 80, 443, 3306, 8080])
    konteyner_portlari: List[int] = field(default_factory=lambda: [2375, 6443, 10250])

    tg_token: str = ""
    tg_chat: str = ""
    tg_grup_chat: str = ""
    openai_key: str = ""

    kesif_acik: bool = False
    kesif_sorgulari: List[str] = field(default_factory=lambda: list(VARSAYILAN_KESIF_SORGULARI))
    kesif_hedef_sayisi: int = 5

    @property
    def etkin_proxy(self) -> Optional[str]:
        return self.tor_proxy or self.proxy

    def modul_acik(self, ad: str) -> bool:
        return bool(self.moduller.get(ad, True))

    def modul_onceligi(self, ad: str, varsayilan: int = 50) -> int:
        return int(self.modul_oncelik.get(ad, varsayilan))


def yukle(yol: Optional[str] = None) -> Ayar:
    """config.yaml dosyasını ve ortam değişkenlerini okuyup Ayar nesnesi üretir."""
    ham_yol = yol or os.environ.get("CONFIG_PATH") or os.path.join(KOK, "config.yaml")
    ham: dict = {}
    if ham_yol and os.path.exists(ham_yol):
        with open(ham_yol, "r", encoding="utf-8") as dosya:
            ham = yaml.safe_load(dosya) or {}

    tarama = ham.get("tarama") or {}
    proxy_b = ham.get("proxy") or {}
    auth = ham.get("auth") or {}
    guvenlik = ham.get("guvenlik") or {}
    moduller = ham.get("moduller") or {}
    kesif = ham.get("kesif") or {}
    bildirim = ham.get("bildirim") or {}
    llm = ham.get("llm") or {}

    a = Ayar()
    a.data_dir = _env("DATA_DIR", ham.get("veri_dizini", "."))
    db_env = os.environ.get("DB_PATH", "")
    if db_env:
        a.db_yolu = db_env if os.path.isabs(db_env) else os.path.join(a.data_dir, db_env)
    else:
        a.db_yolu = os.path.join(a.data_dir, "tarama.db")
    a.rapor_dizini = os.path.join(a.data_dir, "raporlar")

    a.eszamanli_limit = int(_env("ESZAMANLI_LIMIT", tarama.get("eszamanli_limit", 20)))
    a.modul_zaman_asimi = float(_env("MODUL_ZAMAN_ASIMI", tarama.get("modul_zaman_asimi", 30)))
    a.istek_zaman_asimi = float(tarama.get("istek_zaman_asimi", 10))
    a.deneme_sayisi = int(tarama.get("deneme_sayisi", 3))
    a.deneme_bekleme = float(tarama.get("deneme_bekleme", 0.5))
    a.onbellek_ttl = float(tarama.get("onbellek_ttl", 60))
    a.hedef_limit = int(tarama.get("hedef_limit", 20))
    a.rate_limit_istek = int(tarama.get("rate_limit_istek", 8))
    if tarama.get("portlar"):
        a.portlar = [int(p) for p in tarama["portlar"]]
    if tarama.get("konteyner_portlari"):
        a.konteyner_portlari = [int(p) for p in tarama["konteyner_portlari"]]

    a.proxy = _ilk_proxy(_env("PROXY") or proxy_b.get("http"))
    a.tor_proxy = _ilk_proxy(_env("TOR_PROXY") or proxy_b.get("tor"))
    a.proxy_zorunlu = _bool(_env("PROXY_ZORUNLU", proxy_b.get("zorunlu", False)))

    a.admin_user = _env("ADMIN_USER", auth.get("kullanici", "admin"))
    a.admin_pass = _env("ADMIN_PASS", auth.get("sifre", "admin"))
    a.api_token = _env("API_TOKEN", auth.get("api_token", ""))
    a.oturum_suresi = int(_env("OTURUM_SURESI", auth.get("oturum_suresi", 86400)))
    a.gizli_anahtar = _env("SECRET_KEY") or hashlib.sha256(
        ("vulnscan-auto:" + a.admin_pass).encode("utf-8")
    ).hexdigest()

    a.ozel_ag_izin = _bool(_env("OZEL_AG_IZIN", guvenlik.get("ozel_ag_izin", False)))

    a.moduller = {str(k): bool(v) for k, v in (moduller.get("acik") or {}).items()}
    a.modul_oncelik = {str(k): int(v) for k, v in (moduller.get("oncelik") or {}).items()}

    a.tg_token = _env("TG_TOKEN", bildirim.get("token", ""))
    a.tg_chat = _env("TG_CHAT", bildirim.get("chat", ""))
    a.tg_grup_chat = _env("TG_GROUP_CHAT", bildirim.get("grup_chat", ""))
    a.openai_key = _env("OPENAI_KEY", llm.get("openai_key", ""))

    a.kesif_acik = _bool(_env("KESIF_ACIK", kesif.get("acik", False)))
    if kesif.get("sorgular"):
        a.kesif_sorgulari = [str(s) for s in kesif["sorgular"]]
    a.kesif_hedef_sayisi = int(_env("KESIF_HEDEF_SAYISI", kesif.get("hedef_sayisi", 5)))
    return a
