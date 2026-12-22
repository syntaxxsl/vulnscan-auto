# -*- coding: utf-8 -*-
"""Yansıyan XSS tespiti (zararsız): benzersiz işaretleyici ve çalışmayan etiket dener.

Komut dosyası (<script>) veya olay işleyici (onerror vb.) göndermez; yalnızca
HTML kaçışının yapılıp yapılmadığını `"><vktx>` dizisiyle kontrol eder.
"""
from __future__ import annotations

import secrets

from ._web import baglanti_noktalari, form_noktalari, nokta_url, url_noktalari

MODUL_ADI = "xss"
BASLIK = "Yansıyan XSS tespiti (zararsız)"
KATEGORI = "web"
ONCELIK = 35
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = ("URL ve GET formu parametrelerine benzersiz işaretleyici ve çalışmayan bir etiket gönderip "
            "girdinin HTML kaçışı yapılmadan yansıtılıp yansıtılmadığını denetler. Komut dosyası çalıştırmaz.")

NOKTA_SINIRI = 5
ISTEK_SINIRI = 14
ZAMAN_ASIMI = 10
ETIKET = "<vktx>"
KAPANIS = '"><vktx>'


async def calistir(hedef, ctx):
    noktalar = url_noktalari(hedef)
    try:
        sayfa = await ctx.getir(hedef, timeout=ZAMAN_ASIMI)
    except Exception:
        sayfa = None
    noktalar += form_noktalari(sayfa, hedef)
    noktalar += baglanti_noktalari(sayfa, hedef)
    gorulen = set()
    tekil = []
    for n in noktalar:
        anahtar = (n["taban"], n["parametre"])
        if anahtar in gorulen:
            continue
        gorulen.add(anahtar)
        tekil.append(n)
    isaret = "vktr" + secrets.token_hex(3)
    istek = 0

    for n in tekil[:NOKTA_SINIRI]:
        if istek >= ISTEK_SINIRI:
            break
        parametre = n["parametre"]
        onceki = n["deger"] or ""
        ilk_deger = (onceki + " " + isaret).strip()
        try:
            ilk = await ctx.getir(nokta_url(n["taban"], parametre, ilk_deger), timeout=ZAMAN_ASIMI)
        except Exception:
            istek += 1
            continue
        istek += 1
        if "html" not in ilk.baslik("content-type", "").lower():
            continue
        if isaret not in ilk.metin:
            continue

        if istek >= ISTEK_SINIRI:
            break
        deneme_degeri = ilk_deger + KAPANIS
        deneme_url = nokta_url(n["taban"], parametre, deneme_degeri)
        try:
            ikinci = await ctx.getir(deneme_url, timeout=ZAMAN_ASIMI)
        except Exception:
            istek += 1
            continue
        istek += 1
        metin = ikinci.metin
        ham_deseni = isaret + KAPANIS
        if ham_deseni in metin:
            konum = metin.find(ham_deseni)
            ctx.bulgu(
                f"Yansıyan XSS şüphesi: {parametre} parametresi",
                aciklama=("Parametre değeri HTML kaçışı yapılmadan sayfaya yansıtılıyor. "
                          "Gönderilen çalışmayan etiket ham HTML olarak göründü; bu, girdinin sayfaya "
                          "olduğu gibi yazıldığını gösterir. Elle doğrulayın."),
                kanit=(f"parametre={parametre} ({n['kaynak']}); gönderilen değer={deneme_degeri[:120]}; "
                       f"yanıtta görülen: {parca(metin, konum, len(ham_deseni))}"),
                onem="medium",
                cozum="Çıktıyı bağlama uygun kaçışlayın (HTML, öznitelik, JavaScript, URL); CSP ile satır içi betikleri kısıtlayın.",
                cwe="CWE-79",
                owasp="A03:2021 - Injection",
                url=deneme_url,
            )


def parca(metin: str, konum: int, uzunluk: int) -> str:
    bas = max(0, konum - 100)
    bit = min(len(metin), konum + uzunluk + 100)
    return " ".join(metin[bas:bit].split())[:300]
