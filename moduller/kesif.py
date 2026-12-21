# -*- coding: utf-8 -*-
MODUL_ADI = "kesif"
KATEGORI = "kesif"
ONCELIK = 30
ACIKLAMA = "Hedefin tarama listesine alındığını kaydeder; otomatik keşif fonksiyonunu içerir"

import re
import urllib.parse

import aiohttp

from cekirdek.istemci import VARSAYILAN_UA, geri_cekilme_suresi

BAGLANTI_KALIBI = re.compile(r'href="([^"]+)"')
VARSAYILAN_SORGULAR = [".env dosya", "admin panel", "backup.sql", "wp-content"]


async def calistir(hedef, ctx):
    await ctx.bulgu(
        "Hedef tarama listesine alındı",
        kanit=f"Hedef: {hedef}",
        onem="bilgi",
        tip="bilgi",
    )


def _sonuc_linkleri(html: str):
    """DuckDuckGo HTML sonuç sayfasından hedef bağlantılarını ayıklar."""
    hedefler = []
    for ham in BAGLANTI_KALIBI.findall(html):
        aday = ham
        if "uddg=" in aday:
            parcali = urllib.parse.urlsplit(aday)
            degerler = urllib.parse.parse_qs(parcali.query).get("uddg")
            if not degerler:
                continue
            aday = degerler[0]
        elif aday.startswith("//"):
            aday = "https:" + aday
        if not aday.startswith(("http://", "https://")):
            continue
        parca = urllib.parse.urlsplit(aday)
        if not parca.netloc or "duckduckgo.com" in parca.netloc:
            continue
        kok = f"{parca.scheme}://{parca.netloc}"
        if kok not in hedefler:
            hedefler.append(kok)
    return hedefler


async def hedefleri_kesfet(ayar, log):
    """DuckDuckGo aramalarından hedef listesi üretir. Sonuç yoksa boş liste döner."""
    sorgular = ayar.kesif_sorgulari or VARSAYILAN_SORGULAR
    hedefler = []
    # Keşif istekleri de yapılandırılmış proxy üzerinden gider
    async with aiohttp.ClientSession(headers={"User-Agent": VARSAYILAN_UA}, trust_env=False) as oturum:
        for sorgu in sorgular:
            if len(hedefler) >= ayar.kesif_hedef_sayisi:
                break
            adres = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(sorgu)
            for deneme in range(1, max(1, ayar.deneme_sayisi) + 1):
                try:
                    async with oturum.get(
                        adres, timeout=aiohttp.ClientTimeout(total=12), proxy=ayar.etkin_proxy
                    ) as yanit:
                        if yanit.status != 200:
                            log.warning("Keşif HTTP %s döndü: %s", yanit.status, sorgu)
                            break
                        html = await yanit.text()
                    for kok in _sonuc_linkleri(html):
                        if kok not in hedefler:
                            hedefler.append(kok)
                        if len(hedefler) >= ayar.kesif_hedef_sayisi:
                            break
                    break
                except (aiohttp.ClientError, OSError, TimeoutError) as hata:
                    if deneme >= ayar.deneme_sayisi:
                        log.warning("Keşif isteği başarısız (%s): %s", sorgu, type(hata).__name__)
                    else:
                        import asyncio
                        await asyncio.sleep(geri_cekilme_suresi(deneme, ayar.deneme_bekleme))
    log.info("Keşif tamamlandı: %s hedef", len(hedefler))
    return hedefler[: ayar.kesif_hedef_sayisi]
