# -*- coding: utf-8 -*-
MODUL_ADI = "tls"
KATEGORI = "ag"
ONCELIK = 20
ACIKLAMA = "TLS sertifikasını asenkron (bloklamayan) biçimde denetler"

import asyncio
import socket
import ssl
import time
from urllib.parse import urlsplit


def konu_metni(subject) -> str:
    parcalar = []
    for rdn in subject or ():
        ciftler = rdn if (rdn and isinstance(rdn[0], tuple)) else (rdn,)
        for anahtar, deger in ciftler:
            parcalar.append(f"{anahtar}={deger}")
    return ", ".join(parcalar) or "bilinmiyor"


def _sertifika_getir(host, port):
    baglam = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=6) as baglanti:
        with baglam.wrap_socket(baglanti, server_hostname=host) as guvenli:
            return guvenli.getpeercert(), guvenli.version()


async def calistir(hedef, ctx):
    parca = urlsplit(hedef)
    if parca.scheme != "https":
        ctx.log.info("Hedef HTTP; TLS denetimi atlandı")
        return
    host = parca.hostname
    port = parca.port or 443
    try:
        sertifika, surum = await asyncio.to_thread(_sertifika_getir, host, port)
    except ssl.SSLCertVerificationError as hata:
        await ctx.bulgu("TLS sertifika doğrulama hatası", kanit=str(hata), onem="orta")
        return
    except (ssl.SSLError, OSError) as hata:
        await ctx.bulgu(
            "TLS bağlantısı kurulamadı",
            kanit=f"{type(hata).__name__}: {hata}",
            onem="dusuk",
        )
        return
    kalan = None
    bitis = (sertifika or {}).get("notAfter")
    if bitis:
        try:
            kalan = int((ssl.cert_time_to_seconds(bitis) - time.time()) // 86400)
        except ValueError:
            kalan = None
    await ctx.bulgu(
        "TLS sertifikası",
        kanit=f"konu: {konu_metni(sertifika.get('subject'))}; sürüm: {surum}; geçerlilik: {bitis}; kalan: {kalan} gün",
        onem="bilgi",
        tip="bilgi",
    )
    if kalan is not None and kalan < 0:
        await ctx.bulgu("TLS sertifikasının süresi dolmuş", kanit=f"notAfter={bitis}", onem="kritik")
    elif kalan is not None and kalan < 30:
        await ctx.bulgu("TLS sertifikası 30 gün içinde bitiyor", kanit=f"notAfter={bitis}; kalan={kalan} gün", onem="orta")
