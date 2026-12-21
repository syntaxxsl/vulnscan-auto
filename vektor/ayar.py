# -*- coding: utf-8 -*-
"""Ayarlar: ortam değişkenleri + config.yaml."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml

KOK = Path(__file__).resolve().parent.parent


def _dogru(metin: str | None) -> bool:
    return str(metin or "").strip().lower() in ("1", "true", "evet", "yes", "acik")


def _yaml_oku(yol: Path) -> dict:
    if not yol.exists():
        return {}
    with open(yol, "r", encoding="utf-8") as dosya:
        veri = yaml.safe_load(dosya) or {}
    return veri if isinstance(veri, dict) else {}


@dataclass
class Ayarlar:
    data_dir: str = "./data"
    veritabani_url: str = ""
    gizli_anahtar: str = ""
    admin_eposta: str = "admin@vektor.local"
    admin_sifre: str = ""
    admin_ad: str = "Yönetici"
    org_adi: str = "Kişisel"
    proxy: str = ""
    ozel_ag_izin: bool = False
    erisim_dakika: int = 15
    yenileme_gun: int = 7
    eszamanli_limit: int = 5
    modul_zaman_asimi: float = 30.0
    istek_zaman_asimi: float = 10.0
    en_cok_hedef: int = 20
    deneme_sayisi: int = 2
    portlar: list = field(default_factory=lambda: [21, 22, 80, 443, 3306, 5432, 6379, 8080, 8443, 2375, 10250])
    alt_alan_kelimeleri: list = field(default_factory=lambda: ["www", "mail", "dev", "staging", "test", "admin", "api", "vpn", "intranet"])
    rapor_dizini: str = ""
    kapsam: bool = False  # test modu
    test_modu: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_sifre: str = ""
    smtp_gonderen: str = ""
    smtp_tls: bool = True
    bildirim_eposta: str = ""
    telegram_token: str = ""
    telegram_chat: str = ""
    ai_url: str = ""
    ai_anahtar: str = ""
    ai_model: str = "gpt-4o-mini"
    eklenti_dizini: str = ""

    @property
    def etkin_proxy(self) -> str:
        return (self.proxy or "").strip() or None

    @property
    def email_etkin(self) -> bool:
        return bool(self.smtp_host and self.bildirim_eposta)

    @property
    def telegram_etkin(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat)

    @property
    def ai_etkin(self) -> bool:
        return bool(self.ai_url)


def yukle(config_yolu: str | None = None) -> Ayarlar:
    ham = _yaml_oku(Path(config_yolu or os.environ.get("VEKTOR_CONFIG") or (KOK / "config.yaml")))
    tarama = ham.get("tarama") or {}
    guvenlik = ham.get("guvenlik") or {}

    data_dir = os.environ.get("VEKTOR_DATA_DIR") or "./data"
    db_url = os.environ.get("VEKTOR_DB_URL") or f"sqlite:///{Path(data_dir).expanduser().resolve() / 'vektor.db'}"
    ayar = Ayarlar(
        data_dir=data_dir,
        veritabani_url=db_url,
        gizli_anahtar=os.environ.get("VEKTOR_SECRET_KEY") or secrets.token_urlsafe(48),
        admin_eposta=(os.environ.get("VEKTOR_ADMIN_EMAIL") or "admin@vektor.local").strip().lower(),
        admin_sifre=os.environ.get("VEKTOR_ADMIN_PASSWORD") or "",
        admin_ad=os.environ.get("VEKTOR_ADMIN_NAME") or "Yönetici",
        org_adi=os.environ.get("VEKTOR_ORG_NAME") or "Kişisel",
        proxy=os.environ.get("VEKTOR_PROXY") or "",
        ozel_ag_izin=_dogru(os.environ.get("VEKTOR_OZEL_AG_IZIN")) or bool(guvenlik.get("ozel_ag_izin", False)),
        erisim_dakika=int(os.environ.get("VEKTOR_ERISIM_DAKIKA") or guvenlik.get("oturum_dakika") or 15),
        yenileme_gun=int(os.environ.get("VEKTOR_YENILEME_GUN") or guvenlik.get("yenileme_gun") or 7),
        eszamanli_limit=int(tarama.get("eszamanli_limit") or 5),
        modul_zaman_asimi=float(tarama.get("modul_zaman_asimi") or 30),
        istek_zaman_asimi=float(tarama.get("istek_zaman_asimi") or 10),
        en_cok_hedef=int(tarama.get("en_cok_hedef") or 20),
        deneme_sayisi=int(tarama.get("deneme_sayisi") or 2),
        portlar=list(tarama.get("portlar") or [21, 22, 80, 443, 3306, 5432, 6379, 8080, 8443, 2375, 10250]),
        alt_alan_kelimeleri=list(tarama.get("alt_alan_kelime_listesi") or ["www", "mail", "dev", "staging", "test", "admin", "api", "vpn", "intranet"]),
        smtp_host=(os.environ.get("VEKTOR_SMTP_HOST") or "").strip(),
        smtp_port=int(os.environ.get("VEKTOR_SMTP_PORT") or 587),
        smtp_user=os.environ.get("VEKTOR_SMTP_USER") or "",
        smtp_sifre=os.environ.get("VEKTOR_SMTP_PASSWORD") or "",
        smtp_gonderen=os.environ.get("VEKTOR_SMTP_FROM") or "",
        smtp_tls=_dogru(os.environ.get("VEKTOR_SMTP_TLS", "true")),
        bildirim_eposta=(os.environ.get("VEKTOR_NOTIFY_EMAIL") or "").strip(),
        telegram_token=(os.environ.get("VEKTOR_TELEGRAM_TOKEN") or "").strip(),
        telegram_chat=(os.environ.get("VEKTOR_TELEGRAM_CHAT_ID") or "").strip(),
        ai_url=(os.environ.get("VEKTOR_AI_URL") or "").strip(),
        ai_anahtar=(os.environ.get("VEKTOR_AI_KEY") or "").strip(),
        ai_model=(os.environ.get("VEKTOR_AI_MODEL") or "gpt-4o-mini").strip(),
        eklenti_dizini=(os.environ.get("VEKTOR_PLUGIN_DIR") or str(KOK / "eklentiler")).strip(),
    )
    ayar.rapor_dizini = str(Path(ayar.data_dir).expanduser().resolve() / "raporlar")
    ayar.kapsam = True
    return ayar
