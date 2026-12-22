# -*- coding: utf-8 -*-
"""Ek özellik testleri: yeni modüller/eklenti, PDF + RSA rapor, planlı retest, AI, SSRF, dışa aktarma."""
from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from conftest import giris_yap, tarama_bekle


def test_tum_moduller_ve_eklenti_yuklendi():
    from vektor.moduller import modulleri_al, eklenti_sayisi, modul_bilgisi

    moduller = modulleri_al()
    for ad in ("dns", "tls", "whois", "ct", "asn", "hibp", "headers", "subdomain", "port",
               "cloud", "ad", "iot", "mobil", "wireless", "robots",
               "sqli", "xss", "ssrf", "webshell"):
        assert ad in moduller, ad
    assert eklenti_sayisi() >= 1
    assert modul_bilgisi(moduller["robots"])["eklenti"] is True


def test_pdf_rapor_ve_rsa_imza(ayar, veritabani):
    from vektor import rapor
    from vektor.db import Finding, Organization, Scan

    fabrika = veritabani["fabrika"]
    with fabrika() as oturum:
        org = oturum.query(Organization).first()
        tarama = Scan(tenant_id=org.id, hedef="https://ornek.test/", mode="standard", status="completed")
        oturum.add(tarama)
        oturum.flush()
        oturum.add(Finding(
            tenant_id=org.id, scan_id=tarama.id, hedef="https://ornek.test/", module="headers",
            title="HSTS başlığı yok — ğüşıöç", description="Açıklama metni.", evidence_text="kanıt",
            remediation="Başlığı ekleyin.", severity="medium", fingerprint_hash="abc123", status="yeni",
        ))
        oturum.commit()
        scan_id = tarama.id

        icerik = rapor.rapor_icerigi(oturum, scan_id, "pdf")
        assert isinstance(icerik, bytes) and icerik.startswith(b"%PDF-1.4") and icerik.rstrip().endswith(b"%%EOF")
        with pytest.raises(ValueError):
            rapor.rapor_icerigi(oturum, scan_id, "docx")

    yol, ozet = rapor.rapor_yaz(ayar, "r1", scan_id, "pdf", icerik)
    assert yol.endswith(".pdf") and len(ozet) == 64
    imza = rapor.rapor_imzala(ayar, ozet)
    assert rapor.rapor_imza_dogrula(ayar, ozet, imza) is True
    assert rapor.rapor_imza_dogrula(ayar, "0" * 64, imza) is False
    assert rapor.rapor_imza_dogrula(ayar, ozet, "") is False
    assert "BEGIN PUBLIC KEY" in rapor.genel_anahtar_pem(ayar)


def test_guvenli_tcp_ssrf_engeli(ayar):
    from vektor.ag import BaglantiHatasi, tcp_baglan

    ayar.ozel_ag_izin = False
    with pytest.raises(BaglantiHatasi):
        asyncio.run(tcp_baglan(ayar, "127.0.0.1", 80, 1.0))
    with pytest.raises(BaglantiHatasi):
        asyncio.run(tcp_baglan(ayar, "localhost", 80, 1.0))


def test_ai_yerel_analiz():
    from vektor.ai import analiz_et, yerel_analiz
    from vektor.db import Finding

    bulgu = Finding(title="Test bulgusu", severity="high", module="headers", hedef="https://ornek.test/",
                    status="yeni", description="Açıklama", remediation="Düzeltme", cwe="CWE-319")
    metin = yerel_analiz(bulgu, [{"kanit": "kanıt metni"}])
    assert "Test bulgusu" in metin and "Önerilen adımlar" in metin and "CWE-319" in metin

    class BosAyar:
        ai_etkin = False

    sonuc = asyncio.run(analiz_et(BosAyar(), bulgu, []))
    assert sonuc["kaynak"] == "yerel" and "Test bulgusu" in sonuc["analiz"]


def test_planli_retest_calisir(ayar, veritabani):
    from vektor.db import Finding, Organization, Project, Retest, Scan, Target, simdi, User
    from vektor.zamanlayici import Zamanlayici

    fabrika = veritabani["fabrika"]
    with fabrika() as oturum:
        org = oturum.query(Organization).first()
        admin = oturum.query(User).first()
        proje = Project(tenant_id=org.id, name="Retest projesi")
        oturum.add(proje)
        oturum.flush()
        hedef = Target(tenant_id=org.id, project_id=proje.id, type="url", value="https://127.0.0.1/")
        oturum.add(hedef)
        oturum.flush()
        bulgu = Finding(tenant_id=org.id, target_id=hedef.id, hedef="https://127.0.0.1/", module="headers",
                        title="Planlı retest bulgusu", severity="low", fingerprint_hash="fp1", status="cozuldu")
        oturum.add(bulgu)
        oturum.flush()
        retest = Retest(finding_id=bulgu.id, status="pending", scheduled_at=simdi() - timedelta(minutes=1))
        oturum.add(retest)
        oturum.commit()
        retest_id, opening_id, hedef_id = retest.id, org.id, hedef.id

    class SahteMotor:
        def __init__(self):
            self.baslatilan = []

        def baslat(self, scan_id):
            self.baslatilan.append(scan_id)
            return True

    motor = SahteMotor()
    zamanlayici = Zamanlayici(ayar, fabrika, motor)
    asyncio.run(zamanlayici.zamanlanmis_retestleri_calistir())
    assert len(motor.baslatilan) == 1
    with fabrika() as oturum:
        retest = oturum.get(Retest, retest_id)
        assert retest.status == "running" and retest.scan_id == motor.baslatilan[0]
        tarama = oturum.get(Scan, retest.scan_id)
        assert tarama.status == "pending" and tarama.modules == ["headers"] and tarama.target_id == hedef_id
        assert tarama.tenant_id == opening_id


def test_gecersiz_planli_retest_tarihi(istemci, sahte_hedef):
    giris_yap(istemci)
    proje = istemci.post("/api/projects", json={"name": "Planlı"}).json()
    hedef = istemci.post("/api/targets", json={"project_id": proje["id"], "type": "url", "value": sahte_hedef["url"]}).json()
    tarama = istemci.post("/api/scans", json={"target_id": hedef["id"], "mode": "standard", "modules": ["headers"]}).json()
    detay = tarama_bekle(istemci, tarama["id"])
    fid = detay["bulgular"][0]["id"]
    eski = istemci.post(f"/api/findings/{fid}/retest", json={"scheduled_at": "2020-01-01T00:00:00Z"})
    assert eski.status_code == 400
    gecersiz = istemci.post(f"/api/findings/{fid}/retest", json={"scheduled_at": "yarin"})
    assert gecersiz.status_code == 400


def test_ai_analiz_ve_disa_aktarma_uclari(istemci, sahte_hedef):
    giris_yap(istemci)
    proje = istemci.post("/api/projects", json={"name": "Ek uçlar"}).json()
    hedef = istemci.post("/api/targets", json={"project_id": proje["id"], "type": "url", "value": sahte_hedef["url"]}).json()
    tarama = istemci.post("/api/scans", json={"target_id": hedef["id"], "mode": "standard", "modules": ["headers"]}).json()
    detay = tarama_bekle(istemci, tarama["id"])
    fid = detay["bulgular"][0]["id"]

    ai = istemci.post(f"/api/findings/{fid}/ai-analiz", json={"soru": "Önce ne yapmalıyım?"})
    assert ai.status_code == 200, ai.text
    assert ai.json()["kaynak"] == "yerel" and ai.json()["analiz"]

    dd = istemci.get("/api/export/findings?format=defectdojo")
    assert dd.status_code == 200 and dd.json()["findings"]
    assert dd.json()["findings"][0]["title"]
    jira = istemci.get("/api/export/findings?format=jira")
    assert jira.status_code == 200 and "Summary" in jira.text and "Priority" in jira.text
    assert istemci.get("/api/export/findings?format=xml").status_code == 400

    anahtar = istemci.get("/api/report-signing-key")
    assert anahtar.status_code == 200 and "BEGIN PUBLIC KEY" in anahtar.json()["acik_anahtar"]
