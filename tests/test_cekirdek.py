# -*- coding: utf-8 -*-
import asyncio
import logging
import sqlite3

import pytest

from cekirdek import auth, db, hedef
from cekirdek.ayar import Ayar, yukle
from cekirdek.kayit import MODULLER, modul_bilgisi
from cekirdek.loglama import JsonBicim, kayit_kur, logger_al
from cekirdek.onbellek import Onbellek


def test_ayar_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ESZAMANLI_LIMIT", "7")
    monkeypatch.setenv("ADMIN_PASS", "ortam-sifresi")
    monkeypatch.setenv("PROXY", "http://p1:8080,http://p2:8080")
    monkeypatch.setenv("API_TOKEN", "tok-123")
    a = yukle()
    assert a.eszamanli_limit == 7
    assert a.admin_pass == "ortam-sifresi"
    assert a.etkin_proxy == "http://p1:8080"
    assert a.api_token == "tok-123"
    assert a.db_yolu == str(tmp_path / "tarama.db")
    assert a.rapor_dizini == str(tmp_path / "raporlar")


def test_ayar_yaml_dosyasi(tmp_path):
    yol = tmp_path / "config.yaml"
    yol.write_text(
        "tarama:\n  eszamanli_limit: 5\n  modul_zaman_asimi: 12\n"
        "proxy:\n  zorunlu: true\n  tor: socks5://127.0.0.1:9050\n"
        "guvenlik:\n  ozel_ag_izin: true\n"
        "moduller:\n  acik:\n    llm: false\n  oncelik:\n    dizin: 1\n",
        encoding="utf-8",
    )
    a = yukle(str(yol))
    assert a.eszamanli_limit == 5
    assert a.modul_zaman_asimi == 12.0
    assert a.proxy_zorunlu is True
    assert a.etkin_proxy == "socks5://127.0.0.1:9050"
    assert a.ozel_ag_izin is True
    assert a.modul_acik("llm") is False
    assert a.modul_onceligi("dizin", 50) == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://metadata.google.internal/",
        "http://sunucu.local/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://example.com:22/",
        "javascript:alert(1)",
    ],
)
def test_hedef_ssrf_engeli(url):
    with pytest.raises(hedef.HedefHatasi):
        hedef.url_normallestir(url)


def test_hedef_normalizasyon():
    assert hedef.url_normallestir("example.com") == "https://example.com/"
    assert hedef.url_normallestir("http://example.com:8080/yol?x=1#a") == "http://example.com:8080/yol"
    assert hedef.url_normallestir("http://127.0.0.1:9999/", ozel_ag_izin=True) == "http://127.0.0.1:9999/"
    assert hedef.ip_guvenli("93.184.216.34") is True
    assert hedef.ip_guvenli("127.0.0.1") is False
    assert hedef.ip_guvenli("::ffff:127.0.0.1") is False
    assert hedef.ip_guvenli("127.0.0.1", ozel_ag_izin=True) is True


async def test_hedef_dogrula_ozel_ag(ayar):
    ayar.ozel_ag_izin = False
    with pytest.raises(hedef.HedefHatasi):
        await hedef.dogrula("http://127.0.0.1:8000/", ayar)
    ayar.ozel_ag_izin = True
    assert await hedef.dogrula("http://127.0.0.1:8000", ayar) == "http://127.0.0.1:8000/"


async def test_onbellek_tek_istek():
    sayac = {"n": 0}

    async def uretici():
        sayac["n"] += 1
        await asyncio.sleep(0.05)
        return {"deger": sayac["n"]}

    onbellek = Onbellek(ttl=60, azami=10)
    sonuclar = await asyncio.gather(*[onbellek.al("anahtar", uretici) for _ in range(6)])
    assert sayac["n"] == 1
    assert all(s == {"deger": 1} for s in sonuclar)
    assert onbellek.istatistik()["isabet"] == 5
    await onbellek.al("anahtar", uretici)
    assert sayac["n"] == 1


async def test_onbellek_ttl_dolunca_yenilenir():
    sayac = {"n": 0}

    async def uretici():
        sayac["n"] += 1
        return sayac["n"]

    onbellek = Onbellek(ttl=0.05, azami=10)
    assert await onbellek.al("k", uretici) == 1
    await asyncio.sleep(0.08)
    assert await onbellek.al("k", uretici) == 2


async def test_onbellek_hata_onbelleklenmez():
    async def patlak():
        raise RuntimeError("boom")

    onbellek = Onbellek(ttl=60)
    with pytest.raises(RuntimeError):
        await onbellek.al("k", patlak)
    assert onbellek.istatistik()["kayit"] == 0


def test_auth_token_ve_sifre(ayar):
    token = auth.token_uret("admin", ayar, sure=60)
    assert auth.token_dogrula(token, ayar) == "admin"
    assert auth.token_dogrula(token + "x", ayar) is None
    assert auth.token_dogrula("bozuk", ayar) is None
    baska = Ayar(**{**ayar.__dict__, "gizli_anahtar": "baska"})
    assert auth.token_dogrula(token, baska) is None
    eski = auth.token_uret("admin", ayar, sure=-10)
    assert auth.token_dogrula(eski, ayar) is None
    assert auth.sifre_dogrula("admin", "gizli-sifre", ayar) is True
    assert auth.sifre_dogrula("admin", "yanlis", ayar) is False
    assert auth.sifre_dogrula("baska", "gizli-sifre", ayar) is False


def test_log_json_alani(capsys):
    import json

    kayit = logging.LogRecord("vulnscan.dizin", logging.INFO, __file__, 1, "merhaba %s", ("dunya",), None)
    kayit.modul = "dizin"
    kayit.hedef = "https://example.com"
    veri = json.loads(JsonBicim().format(kayit))
    assert veri["mesaj"] == "merhaba dunya"
    assert veri["modul"] == "dizin"
    assert veri["hedef"] == "https://example.com"
    assert veri["seviye"] == "INFO"
    logger_al("deneme").info("calisiyor")


def test_modul_kayit_defteri():
    assert len(MODULLER) == 25
    for beklenen in ("dizin", "port", "kimlik", "jwt", "dns", "tls", "rapor", "kesif"):
        assert beklenen in MODULLER
    bilgi = modul_bilgisi(MODULLER["dizin"])
    assert bilgi["ad"] == "dizin" and bilgi["kategori"] == "web" and bilgi["aciklama"]


def test_db_wal_ve_goc(ayar, tmp_path):
    con = sqlite3.connect(ayar.db_yolu)
    assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    con.close()

    eski_yol = tmp_path / "eski.db"
    con = sqlite3.connect(eski_yol)
    con.execute(
        "CREATE TABLE sonuclar(id INTEGER PRIMARY KEY AUTOINCREMENT, hedef TEXT, modul TEXT,"
        " kategori TEXT, bulgu TEXT, kanit TEXT, onem TEXT, zaman TEXT)"
    )
    con.execute(
        "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, islem TEXT, detay TEXT, zaman TEXT)"
    )
    con.execute("INSERT INTO sonuclar(hedef,modul,kategori,bulgu,kanit,onem,zaman) VALUES('h','m','k','b','','orta','z')")
    con.commit()
    con.close()
    db.db_init(str(eski_yol))
    satirlar = db.db_rapor()
    assert satirlar[0]["tip"] == "bulgu"
    assert satirlar[0]["hedef"] == "h"
    db.db_ayarla(ayar.db_yolu)


def test_db_yaz_oku_audit(ayar):
    db.db_tarama_baslat("t9", "admin", ["https://example.com"])
    db.db_yaz("https://example.com", "dizin", "web", "Açık yol", "kanıt", "yuksek", "bulgu", "t9", "https://example.com/.env")
    db.db_modul_durumu("t9", "https://example.com", "dizin", "tamam", "", 12)
    db.db_tarama_bitir("t9", "tamam")
    db.db_audit_yaz("admin", "test", "detay")
    satirlar = db.db_rapor("t9")
    assert len(satirlar) == 1
    assert satirlar[0]["kanit"] == "kanıt" and satirlar[0]["url"].endswith("/.env")
    assert db.db_modul_durumlari("t9")[0]["durum"] == "tamam"
    assert db.db_taramalar()[0]["durum"] == "tamam"
    assert db.db_audit()[0]["aktor"] == "admin"
    assert len(db.db_hedef_sonuclari("t9", "https://example.com")) == 1
