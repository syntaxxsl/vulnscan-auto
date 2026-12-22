# -*- coding: utf-8 -*-
"""Çekirdek birim testleri: kapsam, güvenlik, kanıt zinciri."""
from __future__ import annotations

import pytest

from vektor import guvenlik
from vektor.ayar import Ayarlar
from vektor.db import Finding, Organization, Retest, Scan, ScanTimeline, Target, User, simdi
from vektor.kapsam import (
    HedefHatasi,
    dogrula,
    hedef_duzenle,
    ip_guvenli,
    kapsam_denetle,
    kapsam_eslesir,
    url_normallestir,
)


# ------------------------------------------------------------------ kapsam / SSRF

def test_ozel_ip_engeli():
    assert ip_guvenli("8.8.8.8") is True
    assert ip_guvenli("127.0.0.1") is False
    assert ip_guvenli("10.0.0.5") is False
    assert ip_guvenli("169.254.169.254") is False
    assert ip_guvenli("127.0.0.1", ozel_ag_izin=True) is True


def test_url_normallestir_hatalari():
    assert url_normallestir("ornek.com") == "https://ornek.com/"
    with pytest.raises(HedefHatasi):
        url_normallestir("ftp://ornek.com")
    with pytest.raises(HedefHatasi):
        url_normallestir("https://kullanici:sifre@ornek.com")
    with pytest.raises(HedefHatasi):
        url_normallestir("http://127.0.0.1/")
    with pytest.raises(HedefHatasi):
        url_normallestir("http://localhost/")
    with pytest.raises(HedefHatasi):
        url_normallestir("https://ornek.com:9999/")


async def test_url_cozumlenen_ozel_ip_engellenir(monkeypatch):
    async def sahte_getaddrinfo(host, port, **kw):
        return [(2, 1, 6, "", ("10.1.2.3", port))]

    import asyncio
    dongu = asyncio.get_running_loop()
    monkeypatch.setattr(dongu, "getaddrinfo", sahte_getaddrinfo)
    with pytest.raises(HedefHatasi):
        await dogrula("https://ornek.com/", ozel_ag_izin=False)
    assert await dogrula("https://ornek.com/", ozel_ag_izin=True) == "https://ornek.com/"


def test_hedef_duzenle_turleri():
    assert hedef_duzenle("domain", "Ornek.COM")["deger"] == "ornek.com"
    assert hedef_duzenle("ip", "8.8.8.8")["tur"] == "ip"
    assert hedef_duzenle("cidr", "8.8.8.0/24")["deger"] == "8.8.8.0/24"
    with pytest.raises(HedefHatasi):
        hedef_duzenle("ip", "127.0.0.1")
    with pytest.raises(HedefHatasi):
        hedef_duzenle("domain", "8.8.8.8")
    with pytest.raises(HedefHatasi):
        hedef_duzenle("cidr", "bozuk")
    with pytest.raises(HedefHatasi):
        hedef_duzenle("bilinmeyen", "ornek.com")


def test_kapsam_eslesme_ve_denetim():
    allow = [{"target_type": "domain", "value": "ornek.com"}]
    deny = [{"target_type": "domain", "value": "yasak.ornek.com"}]
    assert kapsam_eslesir("domain", "ornek.com", "ornek.com")
    assert kapsam_eslesir("domain", "ornek.com", "api.ornek.com")
    assert not kapsam_eslesir("domain", "ornek.com", "baskasite.com")
    assert kapsam_eslesir("cidr", "10.0.0.0/8", "x", "10.5.5.5")
    assert kapsam_eslesir("url", "https://ornek.com/yol", "api.ornek.com")
    izinli, _ = kapsam_denetle("api.ornek.com", allow, deny)
    assert izinli
    izinli, gerekce = kapsam_denetle("yasak.ornek.com", allow, deny)
    assert not izinli and "yasaklı" in gerekce
    izinli, gerekce = kapsam_denetle("baska.com", allow, deny)
    assert not izinli and "izinli kapsam" in gerekce
    izinli, _ = kapsam_denetle("baska.com", [], [])
    assert izinli


# ------------------------------------------------------------------ güvenlik

def test_sifre_hash_ve_politika():
    h = guvenlik.sifre_hashle("Test!2345")
    assert h != "Test!2345"
    assert guvenlik.sifre_dogrula("Test!2345", h)
    assert not guvenlik.sifre_dogrula("yanlis", h)
    assert guvenlik.sifre_politikasi("Test!2345") is None
    assert guvenlik.sifre_politikasi("kisa") is not None
    assert guvenlik.sifre_politikasi("sadeceharf") is not None
    assert guvenlik.sifre_politikasi("12345678") is not None
    assert guvenlik.sifre_politikasi("password1") is not None


def test_izinler():
    assert guvenlik.yetki_var("admin", "admin")
    assert guvenlik.yetki_var("tenant_admin", "users")
    assert not guvenlik.yetki_var("viewer", "scan")
    assert guvenlik.yetki_var("test_expert", "scan")
    assert not guvenlik.yetki_var("test_expert", "settings")


def test_jwt_erisim_ve_yenileme():
    ayar = Ayarlar(gizli_anahtar="gizli", erisim_dakika=15, yenileme_gun=7)
    u = User(id="u1", tenant_id="t1", email="a@b.com", password_hash="x", role="test_expert")
    erisim, jti1 = guvenlik.erisim_tokeni_uret(u, ayar)
    govde = guvenlik.token_coz(erisim, ayar, "erisim")
    assert govde["sub"] == "u1" and govde["rol"] == "test_expert" and govde["jti"] == jti1
    with pytest.raises(guvenlik.KimlikHatasi):
        guvenlik.token_coz(erisim, ayar, "yenileme")
    with pytest.raises(guvenlik.KimlikHatasi):
        guvenlik.token_coz(erisim + "bozuk", ayar)
    yenileme, jti2, bitis = guvenlik.yenileme_tokeni_uret(u, ayar)
    govde2 = guvenlik.token_coz(yenileme, ayar, "yenileme")
    assert govde2["jti"] == jti2 and bitis > simdi()


def test_totp_veyedek_kodlar():
    ayar = Ayarlar(gizli_anahtar="gizli-anahtar")
    sir, sifreli = guvenlik.totp_uret(ayar)
    assert sifreli != sir
    assert guvenlik.coz(sifreli, ayar) == sir
    kod = guvenlik.pyotp.TOTP(sir).now()
    assert guvenlik.totp_dogrula(sir, kod)
    assert not guvenlik.totp_dogrula(sir, "000000")
    duz, hashli = guvenlik.yedek_kodlar_uret(3)
    ok, kalan = guvenlik.yedek_kod_dogrula(duz[0], hashli)
    assert ok and len(kalan) == 2
    ok2, _ = guvenlik.yedek_kod_dogrula("yanlis-kod", kalan)
    assert not ok2


def test_api_anahtari():
    tam, onek, hashli = guvenlik.api_anahtari_uret()
    assert tam.startswith("vk_") and tam.startswith(onek)
    assert hashli != tam
    assert guvenlik.api_anahtari_dogrula(tam, hashli)
    assert not guvenlik.api_anahtari_dogrula(tam + "x", hashli)


# ------------------------------------------------------------------ kanıt zinciri

def test_kanit_zinciri_ve_kurcalama_tespiti(veritabani):
    from vektor.kanit import BASLANGIC_HASH, kanit_ekle, zincir_dogrula

    fabrika = veritabani["fabrika"]
    with fabrika() as o:
        org = o.query(Organization).first()
        f = Finding(tenant_id=org.id, module="test", title="Örnek", fingerprint_hash="a" * 64)
        o.add(f)
        o.flush()
        k1 = kanit_ekle(o, f.id, {"kanit": "birinci"})
        k2 = kanit_ekle(o, f.id, {"kanit": "ikinci"})
        o.commit()
        assert k1.prev_hash == BASLANGIC_HASH
        assert k2.prev_hash == k1.hash
        sonuc = zincir_dogrula(o, f.id)
        assert sonuc["gecerli"] is True and sonuc["kanit_sayisi"] == 2

    with fabrika() as o:
        k1 = o.get(type(k2), k1.id)
        k1.data = {"kanit": "degistirildi"}
        o.commit()

    with fabrika() as o:
        sonuc = zincir_dogrula(o, f.id)
        assert sonuc["gecerli"] is False and sonuc["kirik_id"] == k1.id


def test_denetim_kaydi_salt_okunur(veritabani):
    from sqlalchemy.exc import IntegrityError

    from vektor.db import AuditLog

    fabrika = veritabani["fabrika"]
    with fabrika() as o:
        o.add(AuditLog(action="test", entity_type="x"))
        o.commit()
        kayit_id = o.query(AuditLog).first().id
    with fabrika() as o:
        kayit = o.get(AuditLog, kayit_id)
        kayit.action = "degisti"
        with pytest.raises((IntegrityError, Exception)):
            o.commit()
        o.rollback()
    with fabrika() as o:
        kayit = o.get(AuditLog, kayit_id)
        o.delete(kayit)
        with pytest.raises((IntegrityError, Exception)):
            o.commit()
        o.rollback()
