# -*- coding: utf-8 -*-
import asyncio
import time

import pytest

from cekirdek import db
from cekirdek.kayit import MODULLER
from cekirdek.motor import Motor, MotorHatasi


@pytest.fixture
def motor(ayar, sahte_ws):
    return Motor(ayar, sahte_ws)


def modul_sec(ayar, *adlar):
    for ad in MODULLER:
        ayar.moduller[ad] = False
    for ad in adlar:
        ayar.moduller[ad] = True


def sahte_modul(ad, davranis):
    class SahteModul:
        MODUL_ADI = ad
        KATEGORI = "test"
        ONCELIK = 10
        ACIKLIK = "test modülü"

        async def calistir(self, hedef, ctx):
            await davranis(hedef, ctx)

    return SahteModul()


async def test_tam_tarama_ve_rapor(yerel_sunucu, ayar, motor, tmp_path):
    modul_sec(ayar, "dizin", "kimlik", "rapor")
    sonuc = await motor.basla([yerel_sunucu["url"]], "test-kullanici")
    tarama_id = sonuc["tarama_id"]
    assert sonuc["hedefler"] == [yerel_sunucu["url"] + "/"]
    assert motor.durum["calisiyor"] is True
    await asyncio.wait_for(motor._gorev, 20)
    assert motor.durum["calisiyor"] is False
    assert motor.durum["durum"] == "tamam"
    assert motor.durum["bulgu_sayisi"] >= 2
    satirlar = db.db_rapor(tarama_id)
    moduller = {s["modul"] for s in satirlar}
    assert {"dizin", "kimlik", "rapor"} <= moduller
    durumlar = {d["modul"]: d["durum"] for d in db.db_modul_durumlari(tarama_id)}
    assert durumlar == {"dizin": "tamam", "kimlik": "tamam", "rapor": "tamam"}
    tarama = db.db_taramalar()[0]
    assert tarama["id"] == tarama_id and tarama["durum"] == "tamam" and tarama["aktor"] == "test-kullanici"
    assert (tmp_path / "raporlar" / tarama_id).is_dir()
    assert any(m["tip"] == "tamam" for m in motor.ws.mesajlar)
    assert any(m["tip"] == "tarama_bitti" for m in motor.ws.mesajlar)


async def test_sayfa_onbellegi_tek_istek(yerel_sunucu, ayar, motor):
    modul_sec(ayar, "kimlik", "crawler", "cve")
    baslangic = yerel_sunucu["durum"]["ana_sayac"]
    await motor.basla([yerel_sunucu["url"]])
    await asyncio.wait_for(motor._gorev, 20)
    assert yerel_sunucu["durum"]["ana_sayac"] - baslangic == 1
    assert motor.onbellek.istatistik()["isabet"] >= 2


async def test_iptal_aktif_modulu_keser(yerel_sunucu, ayar, motor, monkeypatch):
    async def uyu(hedef, ctx):
        await asyncio.sleep(20)

    monkeypatch.setitem(MODULLER, "yavas_test", sahte_modul("yavas_test", uyu))
    modul_sec(ayar, "yavas_test")
    sonuc = await motor.basla([yerel_sunucu["url"]])
    await asyncio.sleep(0.3)
    assert motor.durum["calisiyor"] is True
    bas = time.monotonic()
    assert motor.iptal_et("test") is True
    await asyncio.wait_for(motor._gorev, 5)
    assert time.monotonic() - bas < 3
    assert motor.durum["durum"] == "iptal"
    durumlar = db.db_modul_durumlari(sonuc["tarama_id"])
    assert any(d["modul"] == "yavas_test" and d["durum"] == "iptal" for d in durumlar)
    assert db.db_taramalar()[0]["durum"] == "iptal"
    assert motor.iptal_et("test") is False


async def test_modul_zaman_asimi(yerel_sunucu, ayar, motor, monkeypatch):
    async def uyu(hedef, ctx):
        await asyncio.sleep(5)

    monkeypatch.setitem(MODULLER, "yavas_test", sahte_modul("yavas_test", uyu))
    ayar.modul_zaman_asimi = 0.2
    modul_sec(ayar, "yavas_test")
    sonuc = await motor.basla([yerel_sunucu["url"]])
    await asyncio.wait_for(motor._gorev, 10)
    durumlar = db.db_modul_durumlari(sonuc["tarama_id"])
    assert durumlar[0]["durum"] == "zaman_asimi"
    assert "zaman aşımı" in durumlar[0]["mesaj"]
    assert motor.durum["durum"] == "tamam"


async def test_modul_hatasi_taramayi_durdurmaz(yerel_sunucu, ayar, motor, monkeypatch):
    async def patla(hedef, ctx):
        raise ValueError("patladi")

    async def calis(hedef, ctx):
        await ctx.bulgu("test bulgusu", "kanit", "orta")

    monkeypatch.setitem(MODULLER, "patlak_test", sahte_modul("patlak_test", patla))
    monkeypatch.setitem(MODULLER, "calisan_test", sahte_modul("calisan_test", calis))
    modul_sec(ayar, "patlak_test", "calisan_test")
    sonuc = await motor.basla([yerel_sunucu["url"]])
    await asyncio.wait_for(motor._gorev, 10)
    durumlar = {d["modul"]: d for d in db.db_modul_durumlari(sonuc["tarama_id"])}
    assert durumlar["patlak_test"]["durum"] == "hata"
    assert "patladi" in durumlar["patlak_test"]["mesaj"]
    assert durumlar["calisan_test"]["durum"] == "tamam"
    assert db.db_rapor(sonuc["tarama_id"])[0]["bulgu"] == "test bulgusu"
    assert motor.durum["durum"] == "tamam"


async def test_atlandi_durumu_kaydedilir(yerel_sunucu, ayar, motor, monkeypatch):
    async def atla(hedef, ctx):
        ctx.atlandi("anahtar yok")

    monkeypatch.setitem(MODULLER, "atlanan_test", sahte_modul("atlanan_test", atla))
    modul_sec(ayar, "atlanan_test")
    sonuc = await motor.basla([yerel_sunucu["url"]])
    await asyncio.wait_for(motor._gorev, 10)
    durumlar = db.db_modul_durumlari(sonuc["tarama_id"])
    assert durumlar[0]["durum"] == "atlandi" and "anahtar yok" in durumlar[0]["mesaj"]


async def test_ssrf_reddi(yerel_sunucu, ayar, motor):
    ayar.ozel_ag_izin = False
    with pytest.raises(MotorHatasi) as hata:
        await motor.basla(["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/"])
    assert "Geçerli hedef yok" in str(hata.value)
    assert "özel veya ayrılmış IP" in str(hata.value)
    assert motor.durum["calisiyor"] is False
    assert db.db_audit()[0]["islem"] == "hedef_reddedildi"


async def test_gecersiz_hedef_listesi_reddedilir(ayar, motor):
    with pytest.raises(MotorHatasi):
        await motor.basla(["ftp://example.com/"])


async def test_proxy_zorunlu(ayar, motor):
    ayar.proxy_zorunlu = True
    ayar.proxy = None
    ayar.tor_proxy = None
    with pytest.raises(MotorHatasi) as hata:
        await motor.basla(["https://example.com/"])
    assert "PROXY" in str(hata.value)


async def test_kesif_kapaliyken_hedef_zorunlu(ayar, motor):
    ayar.kesif_acik = False
    with pytest.raises(MotorHatasi) as hata:
        await motor.basla(None)
    assert "keşif" in str(hata.value).lower()


async def test_ayni_anda_ikinci_tarama_reddedilir(yerel_sunucu, ayar, motor, monkeypatch):
    async def uyu(hedef, ctx):
        await asyncio.sleep(10)

    monkeypatch.setitem(MODULLER, "yavas_test", sahte_modul("yavas_test", uyu))
    modul_sec(ayar, "yavas_test")
    await motor.basla([yerel_sunucu["url"]])
    await asyncio.sleep(0.2)
    with pytest.raises(MotorHatasi) as hata:
        await motor.basla([yerel_sunucu["url"]])
    assert "Zaten çalışan" in str(hata.value)
    motor.iptal_et("test")
    await asyncio.wait_for(motor._gorev, 5)


async def test_modul_oncelik_sirasi(ayar, motor):
    sira = [m.MODUL_ADI for m in motor._sirali_moduller()]
    assert sira.index("dizin") < sira.index("crawler") < sira.index("rapor") < sira.index("bildirim")
    assert sira.index("port") < sira.index("dns")
    ayar.modul_oncelik = {"rapor": 1}
    sira2 = [m.MODUL_ADI for m in motor._sirali_moduller()]
    assert sira2[0] == "rapor"
    ayar.moduller = {"dizin": False}
    assert "dizin" not in [m.MODUL_ADI for m in motor._sirali_moduller()]
