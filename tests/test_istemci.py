# -*- coding: utf-8 -*-
import asyncio

import aiohttp
import pytest
from aioresponses import aioresponses

from cekirdek import istemci


class SahteIcerik:
    def __init__(self, veri):
        self.veri = veri

    async def read(self, n=-1):
        return self.veri


class SahteCerezler:
    def values(self):
        return []


class SahteYanit:
    def __init__(self, durum=200, govde=b"ok", basliklar=None, url="http://hedef/"):
        self.status = durum
        self.headers = basliklar or {}
        self.content = SahteIcerik(govde)
        self.url = url
        self.cookies = SahteCerezler()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class SahteOturum:
    def __init__(self, yanitlar):
        self.yanitlar = list(yanitlar)
        self.cagrilar = []

    def request(self, method, url, **kw):
        self.cagrilar.append({"method": method, "url": url, **kw})
        sonraki = self.yanitlar.pop(0)
        if isinstance(sonraki, Exception):
            raise sonraki
        return sonraki


async def test_istek_proxy_ve_basliklar(ayar):
    ayar.proxy = "http://proxy:8080"
    oturum = SahteOturum([SahteYanit(200, b"merhaba", {"Server": "Deneme/1", "X-A": "1"})])
    yanit = await istemci.istek_yap(oturum, ayar, None, "dizin", "GET", "http://hedef/")
    assert yanit.durum == 200 and yanit.metin == "merhaba"
    assert yanit.baslik("server") == "Deneme/1"
    cagri = oturum.cagrilar[0]
    assert cagri["proxy"] == "http://proxy:8080"
    assert cagri["headers"]["User-Agent"] == istemci.VARSAYILAN_UA
    assert cagri["allow_redirects"] is True


async def test_istek_proxy_ezilebilir(ayar):
    ayar.proxy = "http://proxy:8080"
    oturum = SahteOturum([SahteYanit()])
    await istemci.istek_yap(oturum, ayar, None, "test", "GET", "http://hedef/", proxy=None)
    assert oturum.cagrilar[0]["proxy"] is None


async def test_istek_yeniden_deneme(ayar):
    ayar.deneme_sayisi = 3
    oturum = SahteOturum(
        [aiohttp.ClientError("ağ"), SahteYanit(503, b"gecici"), SahteYanit(200, b"tamam")]
    )
    yanit = await istemci.istek_yap(oturum, ayar, None, "test", "GET", "http://hedef/")
    assert yanit.durum == 200 and yanit.metin == "tamam"
    assert len(oturum.cagrilar) == 3


async def test_istek_deneme_bitince_hata(ayar):
    ayar.deneme_sayisi = 2
    oturum = SahteOturum([asyncio.TimeoutError(), asyncio.TimeoutError()])
    with pytest.raises(istemci.IstekHatasi):
        await istemci.istek_yap(oturum, ayar, None, "test", "GET", "http://hedef/")
    assert len(oturum.cagrilar) == 2


async def test_istek_iptal_edilirse(ayar):
    iptal = asyncio.Event()
    iptal.set()
    oturum = SahteOturum([SahteYanit()])
    with pytest.raises(istemci.IptalHatasi):
        await istemci.istek_yap(oturum, ayar, iptal, "test", "GET", "http://hedef/")
    assert oturum.cagrilar == []


def test_geri_cekilme_artar():
    d1 = istemci.geri_cekilme_suresi(1, 0.5)
    d2 = istemci.geri_cekilme_suresi(2, 0.5)
    d3 = istemci.geri_cekilme_suresi(3, 0.5)
    assert d1 < d2 < d3
    assert istemci.geri_cekilme_suresi(20, 1.0) == 10.0


async def test_istek_yap_gercek_oturum_aioresponses(ayar):
    with aioresponses() as m:
        m.get("http://hedef.test/sayfa", status=503, body="yogun")
        m.get("http://hedef.test/sayfa", status=200, body="iyi", headers={"X-Test": "evet"})
        async with aiohttp.ClientSession() as oturum:
            yanit = await istemci.istek_yap(oturum, ayar, None, "test", "GET", "http://hedef.test/sayfa")
    assert yanit.durum == 200 and yanit.metin == "iyi" and yanit.baslik("x-test") == "evet"
