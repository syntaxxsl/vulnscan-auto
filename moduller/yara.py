# -*- coding: utf-8 -*-
MODUL_ADI = "yara"
KATEGORI = "analiz"
ONCELIK = 30
ACIKLAMA = "Sayfada kredi kartı ve T.C. kimlik numarası kalıpları arar (Luhn/checksum doğrulamalı)"

import re

from cekirdek.istemci import IstekHatasi

KART_KALIBI = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
TCKN_KALIBI = re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)")


def luhn_gecerli(rakamlar: str) -> bool:
    toplam = 0
    ters = rakamlar[::-1]
    for i, karakter in enumerate(ters):
        basamak = int(karakter)
        if i % 2 == 1:
            basamak *= 2
            if basamak > 9:
                basamak -= 9
        toplam += basamak
    return toplam % 10 == 0


def tckn_gecerli(rakamlar: str) -> bool:
    if len(rakamlar) != 11 or rakamlar[0] == "0":
        return False
    basamaklar = [int(x) for x in rakamlar]
    tek = sum(basamaklar[0:9:2]) * 7 - sum(basamaklar[1:8:2])
    if tek % 10 != basamaklar[9]:
        return False
    return sum(basamaklar[:10]) % 10 == basamaklar[10]


def maskele(rakamlar: str) -> str:
    if len(rakamlar) <= 4:
        return "*" * len(rakamlar)
    return rakamlar[:2] + "*" * (len(rakamlar) - 6) + rakamlar[-4:]


async def calistir(hedef, ctx):
    try:
        yanit = await ctx.sayfa()
    except IstekHatasi as hata:
        ctx.log.warning("Ana sayfa alınamadı: %s", hata)
        return
    metin = yanit.metin
    kartlar, tcler = [], []
    for eslesme in KART_KALIBI.finditer(metin):
        rakamlar = re.sub(r"\D", "", eslesme.group(0))
        if 13 <= len(rakamlar) <= 19 and luhn_gecerli(rakamlar):
            kartlar.append(maskele(rakamlar))
    for eslesme in TCKN_KALIBI.finditer(metin):
        if tckn_gecerli(eslesme.group(0)):
            tcler.append(maskele(eslesme.group(0)))
    if kartlar:
        await ctx.bulgu(
            "Kredi kartı numarası benzeri dizi bulundu",
            kanit="Luhn doğrulamalı eşleşme: " + ", ".join(kartlar[:3]),
            onem="yuksek",
        )
    if tcler:
        await ctx.bulgu(
            "T.C. kimlik numarası benzeri dizi bulundu",
            kanit="Doğrulama algoritmasından geçen eşleşme: " + ", ".join(tcler[:3]),
            onem="yuksek",
        )
