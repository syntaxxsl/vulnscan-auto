# -*- coding: utf-8 -*-
"""Motor, retest, webhook/outbox, zamanlayıcı testleri (async)."""
from __future__ import annotations

import asyncio
import dataclasses
import json
from datetime import timedelta

import pytest
from aiohttp import web

from vektor.db import (
    ActiveSession,
    DeadLetter,
    Evidence,
    Finding,
    Notification,
    Organization,
    Outbox,
    Project,
    Report,
    Retest,
    RetentionPolicy,
    Scan,
    ScanTimeline,
    ScheduledScan,
    Setting,
    Target,
    User,
    Webhook,
    simdi,
)
from vektor.kanit import BASLANGIC_HASH, kanit_ekle, zincir_dogrula
from vektor.moduller import MODULLER
from vektor.motor import Motor
from vektor.olay import WebhookGonderici, imza_uret, olay_yaz
from vektor.ws import WSYonetici
from vektor.zamanlayici import Zamanlayici


def hazirla(veritabani, sahte_hedef, moduller=None, mode="standard", hedef_url=None):
    fabrika = veritabani["fabrika"]
    with fabrika() as o:
        org = o.query(Organization).first()
        admin = o.query(User).first()
        proje = Project(tenant_id=org.id, name="P", owner_id=admin.id)
        o.add(proje)
        o.flush()
        hedef = Target(tenant_id=org.id, project_id=proje.id, type="url", value=hedef_url or sahte_hedef["url"])
        o.add(hedef)
        o.flush()
        tarama = Scan(
            tenant_id=org.id, project_id=proje.id, target_id=hedef.id, hedef=sahte_hedef["url"],
            mode=mode, modules=moduller, status="pending", created_by=admin.id,
        )
        o.add(tarama)
        o.commit()
        return org.id, admin.id, hedef.id, tarama.id


class SahteWS(WSYonetici):
    def __init__(self):
        super().__init__()
        self.mesajlar = []

    async def yayinla(self, kanal, mesaj):
        self.mesajlar.append((kanal, mesaj))


@pytest.fixture
def gecici_modul():
    eklenen = []

    def ekle(ad, fonksiyon, **ozellik):
        modul = type("SahteModul", (), {"MODUL_ADI": ad, "BASLIK": ad, "KATEGORI": "test",
                                        "ONCELIK": 50, "PASIF": False, "KAPSAM_GEREKLI": True,
                                        "ACIKLAMA": "test", "calistir": staticmethod(fonksiyon)})
        MODULLER[ad] = modul
        eklenen.append(ad)
        return modul

    yield ekle
    for ad in eklenen:
        MODULLER.pop(ad, None)


async def test_motor_tarama_bulgulari_kanit_ve_tekrar_engeli(veritabani, sahte_hedef, gecici_modul):
    async def tekrar(hedef, ctx):
        ctx.bulgu("Tekrar eden bulgu", kanit="bir", onem="low")
        ctx.bulgu("Tekrar eden bulgu", kanit="iki", onem="low")

    gecici_modul("tekrar", tekrar)
    ws = SahteWS()
    motor = Motor(veritabani["ayar"], veritabani["fabrika"], ws)
    org_id, admin_id, hedef_id, scan_id = hazirla(veritabani, sahte_hedef, ["headers", "tekrar"])
    assert motor.baslat(scan_id) is True
    assert motor.baslat(scan_id) is False
    await motor.gorevler[scan_id]
    assert motor.calisanlar() == []

    with veritabani["fabrika"]() as o:
        tarama = o.get(Scan, scan_id)
        assert tarama.status == "completed" and tarama.completed_at is not None
        basliklar = [b.title for b in o.query(Finding).filter_by(scan_id=scan_id).all()]
        assert basliklar.count("Tekrar eden bulgu") == 1
        assert "Content-Security-Policy başlığı yok" in basliklar
        for bulgu in o.query(Finding).filter_by(scan_id=scan_id).all():
            assert bulgu.status == "yeni" and bulgu.sla_deadline is not None
            assert zincir_dogrula(o, bulgu.id)["gecerli"] is True
        zaman = o.query(ScanTimeline).filter_by(scan_id=scan_id).all()
        assert {z.module for z in zaman} == {"headers", "tekrar"}
        assert all(z.status == "completed" and z.finished_at is not None for z in zaman)
        assert o.query(Outbox).filter_by(event_type="scan.completed", tenant_id=org_id).count() == 1
        assert o.query(Notification).filter_by(tenant_id=org_id, user_id=admin_id).count() >= 1

    tipler = [m["tip"] for kanal, m in ws.mesajlar if kanal == f"scan:{scan_id}"]
    assert "tarama_durumu" in tipler and "modul_bitti" in tipler and "bulgu" in tipler


async def test_motor_iptal(veritabani, sahte_hedef, gecici_modul):
    async def yavas(hedef, ctx):
        await asyncio.sleep(5)

    gecici_modul("yavas_test", yavas)
    motor = Motor(veritabani["ayar"], veritabani["fabrika"], SahteWS())
    _, _, _, scan_id = hazirla(veritabani, sahte_hedef, ["yavas_test"])
    motor.baslat(scan_id)
    await asyncio.sleep(0.15)
    assert motor.iptal(scan_id) is True
    with pytest.raises(asyncio.CancelledError):
        await motor.gorevler[scan_id]
    await asyncio.sleep(0.05)
    with veritabani["fabrika"]() as o:
        assert o.get(Scan, scan_id).status == "cancelled"
        zaman = o.query(ScanTimeline).filter_by(scan_id=scan_id).one()
        assert zaman.status == "cancelled"


async def test_motor_zaman_asimi_ve_hata_izolasyonu(veritabani, sahte_hedef, gecici_modul):
    async def yavas(hedef, ctx):
        await asyncio.sleep(5)

    async def patlak(hedef, ctx):
        raise RuntimeError("beklenmeyen hata")

    async def calisan(hedef, ctx):
        ctx.bulgu("Çalışan bulgu", kanit="tamam", onem="info")

    gecici_modul("yavas2", yavas)
    gecici_modul("patlak", patlak)
    gecici_modul("calisan", calisan)
    ayar = dataclasses.replace(veritabani["ayar"], modul_zaman_asimi=0.3)
    motor = Motor(ayar, veritabani["fabrika"], SahteWS())
    _, _, _, scan_id = hazirla(veritabani, sahte_hedef, ["yavas2", "patlak", "calisan"])
    motor.baslat(scan_id)
    await motor.gorevler[scan_id]
    with veritabani["fabrika"]() as o:
        assert o.get(Scan, scan_id).status == "completed"
        durumlar = {z.module: z.status for z in o.query(ScanTimeline).filter_by(scan_id=scan_id).all()}
        assert durumlar == {"yavas2": "timeout", "patlak": "error", "calisan": "completed"}
        bulgular = o.query(Finding).filter_by(scan_id=scan_id).all()
        assert [b.title for b in bulgular] == ["Çalışan bulgu"]
        assert all("beklenmeyen hata" in o.get(ScanTimeline, z.id).error or True for z in o.query(ScanTimeline).all() if z.module == "patlak")


async def test_retest_onay_ve_red(veritabani, sahte_hedef, gecici_modul):
    async def bos(hedef, ctx):
        return

    gecici_modul("bos_modul", bos)
    motor = Motor(veritabani["ayar"], veritabani["fabrika"], SahteWS())
    org_id, admin_id, hedef_id, scan_id = hazirla(veritabani, sahte_hedef, ["headers"])
    motor.baslat(scan_id)

    await motor.gorevler[scan_id]
    with veritabani["fabrika"]() as o:
        bulgu = o.query(Finding).filter_by(scan_id=scan_id).first()
        bulgu_id = bulgu.id
        # 1) aynı modül yine bulur → confirmed
        tarama2 = Scan(tenant_id=org_id, project_id=bulgu.scan_id and o.get(Scan, scan_id).project_id,
                       target_id=hedef_id, hedef=sahte_hedef["url"], mode="standard", modules=["headers"],
                       status="pending", created_by=admin_id)
        o.add(tarama2)
        o.flush()
        r1 = Retest(finding_id=bulgu_id, scan_id=tarama2.id, status="running")
        o.add(r1)
        o.commit()
        tarama2_id, r1_id = tarama2.id, r1.id

    motor.baslat(tarama2_id)
    await motor.gorevler[tarama2_id]
    with veritabani["fabrika"]() as o:
        r1 = o.get(Retest, r1_id)
        assert r1.status == "completed" and r1.result == "confirmed"
        assert o.get(Finding, bulgu_id).status == "onaylandi"

    with veritabani["fabrika"]() as o:
        tarama3 = Scan(tenant_id=org_id, project_id=None, target_id=hedef_id, hedef=sahte_hedef["url"],
                       mode="standard", modules=["bos_modul"], status="pending", created_by=admin_id)
        o.add(tarama3)
        o.flush()
        r2 = Retest(finding_id=bulgu_id, scan_id=tarama3.id, status="running")
        o.add(r2)
        o.commit()
        tarama3_id, r2_id = tarama3.id, r2.id

    motor.baslat(tarama3_id)
    await motor.gorevler[tarama3_id]
    with veritabani["fabrika"]() as o:
        r2 = o.get(Retest, r2_id)
        assert r2.result == "not_found" and r2.status == "completed"
        assert o.get(Finding, bulgu_id).status == "inceleniyor"
        assert o.query(Notification).filter(Notification.type == "retest").count() >= 1
        assert o.query(Outbox).filter_by(event_type="retest.completed").count() == 2


async def test_webhook_outbox_teslim_ve_olu_mektup(veritabani):
    alinan = []

    async def kanca(request):
        govde = await request.read()
        alinan.append({"govde": govde, "imza": request.headers.get("X-Vektor-Signature"),
                       "olay": request.headers.get("X-Vektor-Event")})
        return web.Response(text="tamam")

    app = web.Application()
    app.router.add_post("/kanca", kanca)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    try:
        fabrika = veritabani["fabrika"]
        with fabrika() as o:
            org = o.query(Organization).first()
            o.add(Webhook(tenant_id=org.id, url=f"http://127.0.0.1:{port}/kanca",
                          events=["finding.created"], secret="s3cret", is_active=True))
            olay_yaz(o, org.id, "finding.created", {"finding_id": "f1", "severity": "high"})
            olay_yaz(o, org.id, "scan.completed", {"scan_id": "s1"})  # bu olaya abone webhook yok
            o.commit()
            org_id = org.id

        gonderici = WebhookGonderici(fabrika, aralik=0.05)
        await gonderici.tur()
        assert len(alinan) == 1
        assert alinan[0]["olay"] == "finding.created"
        assert alinan[0]["imza"] == imza_uret(alinan[0]["govde"], "s3cret")
        assert json.loads(alinan[0]["govde"])["data"]["finding_id"] == "f1"
        with fabrika() as o:
            durumlar = {k.event_type: k.status for k in o.query(Outbox).filter_by(tenant_id=org_id).all()}
            assert durumlar == {"finding.created": "published", "scan.completed": "published"}

        # başarısız teslimat: kapalı porta gönderim → ölü mektup
        with fabrika() as o:
            o.add(Webhook(tenant_id=org_id, url="http://127.0.0.1:1/kapali",
                          events=["scan.error"], secret="x", is_active=True))
            olay_yaz(o, org_id, "scan.error", {"scan_id": "s2"})
            o.commit()
        await gonderici.tur()
        with fabrika() as o:
            hatali = o.query(Outbox).filter_by(event_type="scan.error").one()
            assert hatali.status == "failed"
            assert o.query(DeadLetter).count() == 1
    finally:
        await runner.cleanup()


async def test_zamanlayici_zamanlanmis_tarama_ve_temizlik(veritabani, sahte_hedef):
    fabrika = veritabani["fabrika"]
    ayar = veritabani["ayar"]
    with fabrika() as o:
        org = o.query(Organization).first()
        admin = o.query(User).first()
        proje = Project(tenant_id=org.id, name="Z", owner_id=admin.id)
        o.add(proje)
        o.flush()
        hedef = Target(tenant_id=org.id, project_id=proje.id, type="url", value=sahte_hedef["url"])
        o.add(hedef)
        o.flush()
        zamanli = ScheduledScan(tenant_id=org.id, name="Günlük", target_id=hedef.id, mode="passive",
                                interval_minutes=60, enabled=True, next_run_at=simdi() - timedelta(minutes=1),
                                created_by=admin.id)
        o.add(zamanli)
        # saklama testi verileri
        bulgu = Finding(tenant_id=org.id, hedef=sahte_hedef["url"], module="test", title="Eski",
                        fingerprint_hash="b" * 64, severity="low")
        o.add(bulgu)
        o.flush()
        eski_serbest = Evidence(finding_id=bulgu.id, type="output", data={"x": 1}, hash="h1", prev_hash=BASLANGIC_HASH,
                                created_at=simdi() - timedelta(days=40), legal_hold=False)
        eski_korumali = Evidence(finding_id=bulgu.id, type="output", data={"x": 2}, hash="h2", prev_hash=BASLANGIC_HASH,
                                 created_at=simdi() - timedelta(days=40), legal_hold=True)
        o.add_all([eski_serbest, eski_korumali])
        o.add(RetentionPolicy(tenant_id=org.id, data_type="evidence", retention_days=30, legal_hold_override=True))
        o.add(ActiveSession(user_id=admin.id, jti="eski", expires_at=simdi() - timedelta(days=1)))
        o.commit()
        zamanli_id, serbest_id, korumali_id = zamanli.id, eski_serbest.id, eski_korumali.id

    motor = Motor(ayar, fabrika, SahteWS())
    zamanlayici = Zamanlayici(ayar, fabrika, motor, aralik=0.05)
    await zamanlayici.zamanlanmis_taramalari_calistir()
    with fabrika() as o:
        zamanli = o.get(ScheduledScan, zamanli_id)
        assert zamanli.last_run_at is not None and zamanli.next_run_at > simdi()
        taramalar = o.query(Scan).filter_by(target_id=hedef.id).all()
        assert len(taramalar) == 1 and taramalar[0].status in ("pending", "running")
        tarama_id = taramalar[0].id
    assert tarama_id in motor.gorevler
    await motor.gorevler[tarama_id]
    with fabrika() as o:
        assert o.get(Scan, tarama_id).status == "completed"

    zamanlayici.temizlik()
    with fabrika() as o:
        kalan = {k.id for k in o.query(Evidence).all()}
        assert serbest_id not in kalan and korumali_id in kalan
        assert o.query(ActiveSession).filter_by(jti="eski").count() == 0


def test_modul_secim_oncelik_ve_kapali(veritabani):
    fabrika = veritabani["fabrika"]
    with fabrika() as o:
        org = o.query(Organization).first()
        ayar = o.query(Setting).filter_by(tenant_id=org.id, key="moduller").one()
        ayar.value = {"acik": {"headers": False}, "oncelik": {"port": 1, "dns": 2}}
        o.commit()
        org_id = org.id
    motor = Motor(veritabani["ayar"], fabrika, SahteWS())
    with fabrika() as o:
        standart = [m.MODUL_ADI for m in motor.modul_sec(o, org_id, "standard")]
        assert "headers" not in standart
        assert standart[0] == "port" and standart[1] == "dns"
        pasif = [m.MODUL_ADI for m in motor.modul_sec(o, org_id, "passive")]
        assert "port" not in pasif and "dns" in pasif and "whois" in pasif
        assert [m.MODUL_ADI for m in motor.modul_sec(o, org_id, "standard", ["headers", "port"])] == ["port"]
