# -*- coding: utf-8 -*-
"""TLS sertifika ve protokol denetimi."""
from __future__ import annotations

import asyncio
import socket
import ssl
import time
from urllib.parse import urlsplit

MODUL_ADI = "tls"
BASLIK = "TLS sertifika denetimi"
KATEGORI = "ag"
ONCELIK = 10
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "Sertifika konusu, kalan gün, TLS sürümü ve zayıf protokol desteğini denetler"


def konu_metni(subject) -> str:
    parcalar = []
    for rdn in subject or ():
        ciftler = rdn if (rdn and isinstance(rdn[0], tuple)) else (rdn,)
        for anahtar, deger in ciftler:
            parcalar.append(f"{anahtar}={deger}")
    return ", ".join(parcalar) or "bilinmiyor"


def _sertifika_getir(host: str, port: int):
    baglam = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=6) as baglanti:
        with baglam.wrap_socket(baglanti, server_hostname=host) as guvenli:
            return guvenli.getpeercert(), guvenli.version(), guvenli.cipher()


def _zayif_protokol_dene(host: str, port: int, surum) -> bool:
    baglam = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    baglam.check_hostname = False
    baglam.verify_mode = ssl.CERT_NONE
    try:
        baglam.minimum_version = surum
        baglam.maximum_version = surum
    except (ValueError, ssl.SSLError):
        return False
    try:
        with socket.create_connection((host, port), timeout=4) as baglanti:
            with baglam.wrap_socket(baglanti, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


async def calistir(hedef, ctx):
    parca = urlsplit(hedef)
    if parca.scheme != "https":
        ctx.bulgu("TLS denetimi atlandı (hedef HTTP)", kanit=hedef, onem="info")
        return
    host = parca.hostname
    port = parca.port or 443
    try:
        sertifika, surum, sifre = await asyncio.to_thread(_sertifika_getir, host, port)
    except ssl.SSLCertVerificationError as hata:
        ctx.bulgu(
            "TLS sertifika doğrulama hatası",
            aciklama="Sunucu sertifikası güvenilir bir sertifika otoritesi tarafından doğrulanamadı.",
            kanit=str(hata), onem="medium",
            cozum="Sunucuya geçerli ve zinciri tam bir sertifika kurun.",
            cwe="CWE-295",
        )
        return
    except (ssl.SSLError, OSError) as hata:
        ctx.bulgu("TLS bağlantısı kurulamadı", kanit=f"{type(hata).__name__}: {hata}", onem="low")
        return

    kalan = None
    bitis = (sertifika or {}).get("notAfter")
    if bitis:
        try:
            kalan = int((ssl.cert_time_to_seconds(bitis) - time.time()) // 86400)
        except ValueError:
            kalan = None
    sifre_adi = sifre[0] if sifre else "bilinmiyor"
    ctx.bulgu(
        "TLS sertifikası",
        kanit=f"konu: {konu_metni(sertifika.get('subject'))}; sürüm: {surum}; şifre: {sifre_adi}; "
              f"geçerlilik: {bitis}; kalan: {kalan} gün",
        onem="info",
    )
    if kalan is not None and kalan < 0:
        ctx.bulgu(
            "TLS sertifikasının süresi dolmuş",
            kanit=f"notAfter={bitis}; kalan={kalan} gün", onem="critical",
            cozum="Sertifikayı hemen yenileyin.",
            cwe="CWE-298",
        )
    elif kalan is not None and kalan < 30:
        ctx.bulgu(
            "TLS sertifikası 30 gün içinde bitiyor",
            kanit=f"notAfter={bitis}; kalan={kalan} gün", onem="medium",
            cozum="Sertifika yenilemeyi otomatikleştirin.",
            cwe="CWE-298",
        )

    zayiflar = []
    for ad, surum_sabit in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
                            ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
        if surum_sabit is None:
            continue
        hata = await asyncio.to_thread(_zayif_protokol_dene, host, port, surum_sabit)
        if hata:
            zayiflar.append(ad)
    if zayiflar:
        ctx.bulgu(
            "Zayıf TLS protokolü destekleniyor",
            kanit=f"Desteklenen eski sürümler: {', '.join(zayiflar)}",
            onem="medium",
            cozum="Yalnızca TLS 1.2 ve TLS 1.3'e izin verin.",
            cwe="CWE-326",
        )
