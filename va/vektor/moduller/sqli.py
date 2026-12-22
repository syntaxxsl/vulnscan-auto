# -*- coding: utf-8 -*-
"""SQL enjeksiyonu tespiti (zararsız): hata imzası ve mantıksal yanıt farkı arar.

Veri çekmez, sorgu yığmaz, yazma/silme/gecikme denemez. Yalnızca tırnak ve
`' AND '1'='1` / `' AND '1'='2` karşılaştırması yapar.
"""
from __future__ import annotations

import re

from ._web import baglanti_noktalari, baglam_ozeti, fark_orani, form_noktalari, normalize, nokta_url, url_noktalari

MODUL_ADI = "sqli"
BASLIK = "SQL enjeksiyonu tespiti (zararsız)"
KATEGORI = "web"
ONCELIK = 30
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = ("URL ve GET formu parametrelerine tırnak ile mantıksal (1=1 / 1=2) bozucu değer gönderir; "
            "veritabanı hata mesajı veya yanıt farkı arar. Veri çekmez, yazma/yığma/gecikme denemez.")

NOKTA_SINIRI = 4
ISTEK_SINIRI = 20
ZAMAN_ASIMI = 10

HATA_IMZALARI = re.compile(
    r"(you have an error in your sql syntax|warning:\s*mysql|mysql_fetch|mysqli_|unclosed quotation mark"
    r"|quoted string not properly terminated|sqlstate\[[0-9a-z]{5}\]|ora-\d{5}|odbc[^\n]{0,40}driver"
    r"|sqlite3?\.?(operational)?error|sqlite error|pg_query|postgresql[^\n]{0,20}error"
    r"|syntax error at or near|microsoft ole db|system\.data\.sqlite|invalid query"
    r"|sql command not properly ended|column count doesn't match|unknown column"
    r"|syntax error in your sql|division by zero|unterminated quoted string)",
    re.I,
)


async def calistir(hedef, ctx):
    noktalar = url_noktalari(hedef)
    try:
        sayfa = await ctx.getir(hedef, timeout=ZAMAN_ASIMI)
    except Exception:
        sayfa = None
    noktalar += form_noktalari(sayfa, hedef)
    noktalar += baglanti_noktalari(sayfa, hedef)
    # aynı taban + parametre ikilisini bir kez dene
    gorulen = set()
    tekil = []
    for n in noktalar:
        anahtar = (n["taban"], n["parametre"])
        if anahtar in gorulen:
            continue
        gorulen.add(anahtar)
        tekil.append(n)
    istek = 0

    for n in tekil[:NOKTA_SINIRI]:
        if istek >= ISTEK_SINIRI:
            break
        parametre = n["parametre"]
        deger = n["deger"] or "1"
        try:
            temel = await ctx.getir(n["taban"], timeout=ZAMAN_ASIMI)
        except Exception:
            continue
        istek += 1
        temel_metin = normalize(temel.metin[:60_000])
        temel_imza = bool(HATA_IMZALARI.search(temel.metin))
        hata_bulundu = False

        for ek, etiket in (("'", "tek tırnak"), ('"', "çift tırnak")):
            if istek >= ISTEK_SINIRI:
                break
            deneme = nokta_url(n["taban"], parametre, deger + ek)
            try:
                yanit = await ctx.getir(deneme, timeout=ZAMAN_ASIMI)
            except Exception:
                istek += 1
                continue
            istek += 1
            eslesme = HATA_IMZALARI.search(yanit.metin)
            if eslesme and not temel_imza:
                ctx.bulgu(
                    f"SQL enjeksiyonu şüphesi (hata tabanlı): {parametre} parametresi",
                    aciklama=("Parametreye " + etiket + " eklenince yanıt veritabanı hata mesajı içeriyor. "
                              "Bu durum girdinin SQL sorgusuna ham katıldığını gösterir. Doğrulama için elle kontrol edin."),
                    kanit=(f"parametre={parametre} ({n['kaynak']}); deneme değeri={deger + ek}; "
                           f"durum={yanit.durum}; hata: {baglam_ozeti(yanit.metin, eslesme)}"),
                    onem="high",
                    cozum="Parametreli sorgu (prepared statement) kullanın; kullanıcı girdisini sorguya birleştirmeyin ve ayrıntılı veritabanı hatalarını gizleyin.",
                    cwe="CWE-89",
                    owasp="A03:2021 - Injection",
                    url=deneme,
                )
                hata_bulundu = True
                break
        if hata_bulundu:
            continue

        if istek + 2 > ISTEK_SINIRI:
            continue
        dogru_url = nokta_url(n["taban"], parametre, deger + "' AND '1'='1")
        yanlis_url = nokta_url(n["taban"], parametre, deger + "' AND '1'='2")
        try:
            y_dogru = await ctx.getir(dogru_url, timeout=ZAMAN_ASIMI)
            y_yanlis = await ctx.getir(yanlis_url, timeout=ZAMAN_ASIMI)
        except Exception:
            istek += 2
            continue
        istek += 2
        dogru_metin = normalize(y_dogru.metin[:60_000])
        yanlis_metin = normalize(y_yanlis.metin[:60_000])
        # İki bozucu değerin uzunluğu aynıdır; yanıtların farklı olması içeriğin sorguya bağlı değiştiğini gösterir.
        yanlis_farkli = (y_yanlis.durum != y_dogru.durum or fark_orani(dogru_metin, yanlis_metin) >= 0.06)
        if yanlis_farkli and y_dogru.metin and y_yanlis.metin:
            ctx.bulgu(
                f"SQL enjeksiyonu şüphesi (mantıksal fark): {parametre} parametresi",
                aciklama=("' AND '1'='1 eklenince yanıt normal sayfayla aynı kalıyor, ' AND '1'='2 eklenince "
                          "yanıt belirgin değişiyor (durum veya uzunluk). Bu durum koşulun sorguya katıldığına işaret eder. "
                          "Yanlış alarm olabileceği için elle doğrulayın."),
                kanit=(f"parametre={parametre} ({n['kaynak']}); temel durum={temel.durum}, uzunluk={len(temel_metin)}; "
                       f"1=1 durum={y_dogru.durum}, uzunluk={len(dogru_metin)}; "
                       f"1=2 durum={y_yanlis.durum}, uzunluk={len(yanlis_metin)}"),
                onem="medium",
                cozum="Parametreli sorgu (prepared statement) kullanın; girdiyi doğrulayın ve sorguya birleştirmeyin.",
                cwe="CWE-89",
                owasp="A03:2021 - Injection",
                url=yanlis_url,
            )
