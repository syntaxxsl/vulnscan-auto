# -*- coding: utf-8 -*-
"""HIBP ihlal listesi sorgusu (alan adı bazlı)."""
from __future__ import annotations

import ipaddress

MODUL_ADI = "hibp"
BASLIK = "Sızıntı verisi (HIBP)"
KATEGORI = "kesif"
ONCELIK = 30
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "Have I Been Pwned ihlal listesinde alan adına ait kayıtları arar"


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        return
    except ValueError:
        pass
    url = "https://haveibeenpwned.com/api/v3/breaches?domain=" + domain
    try:
        yanit = await ctx.getir(url, headers={"User-Agent": "Vektor/1.0"}, timeout=15, deneme=1)
    except Exception as hata:
        ctx.bulgu("HIBP sorgusu yapılamadı", kanit=str(hata), onem="info")
        return
    if yanit.durum == 401 or yanit.durum == 403:
        ctx.bulgu("HIBP: API anahtarı gerekiyor", kanit=f"HTTP {yanit.durum}", onem="info")
        return
    if yanit.durum == 429:
        ctx.bulgu("HIBP: istek sınırı aşıldı", kanit="HTTP 429", onem="info")
        return
    if yanit.durum == 404:
        ctx.bulgu("HIBP: ihlal kaydı yok", kanit=f"{domain} için bilinen ihlal yok", onem="info")
        return
    if yanit.durum != 200:
        ctx.bulgu("HIBP sorgusu yanıt vermedi", kanit=f"HTTP {yanit.durum}", onem="info")
        return
    try:
        kayitlar = yanit.json()
    except ValueError:
        ctx.bulgu("HIBP yanıtı okunamadı", kanit=yanit.metin[:200], onem="info")
        return
    if not isinstance(kayitlar, list) or not kayitlar:
        ctx.bulgu("HIBP: ihlal kaydı yok", kanit=f"{domain} için bilinen ihlal yok", onem="info")
        return
    adlar = [f"{k.get('Name', '?')} ({k.get('BreachDate', '?')})" for k in kayitlar[:15]]
    ctx.bulgu(
        "Alan adı sızıntı verilerinde görünüyor",
        aciklama="HIBP veritabanına göre bu alan adına ait hesaplar veri ihlallerinde yer almış.",
        kanit=f"{len(kayitlar)} ihlal: " + "; ".join(adlar),
        onem="medium",
        cozum="Etkilenen hesap sahiplerine şifre sıfırlama bildirimi gönderin ve 2FA'yı zorunlu kılın.",
        cwe="CWE-522",
    )
