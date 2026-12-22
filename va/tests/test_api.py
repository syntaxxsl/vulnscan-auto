# -*- coding: utf-8 -*-
"""API uçtan uca testleri (TestClient + yerel sahte hedef)."""
from __future__ import annotations

import pyotp
from fastapi import WebSocketDisconnect

from conftest import giris_yap, tarama_bekle


def test_saglik_ve_giris_akisi(istemci):
    assert istemci.get("/health").json()["durum"] == "ok"
    assert istemci.get("/api/auth/me").status_code == 401

    yanlis = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "yanlis"})
    assert yanlis.status_code == 401

    veri = giris_yap(istemci)
    assert veri["access_token"] and veri["refresh_token"]
    ben = istemci.get("/api/auth/me").json()
    assert ben["email"] == "admin@test.local" and "admin" in ben["izinler"]

    # yenileme rotasyonu: eski token bir daha kullanılamaz
    eski = veri["refresh_token"]
    y = istemci.post("/api/auth/refresh", json={"refresh_token": eski})
    assert y.status_code == 200
    yeni = y.json()["refresh_token"]
    assert yeni != eski
    eski_deneme = istemci.post("/api/auth/refresh", json={"refresh_token": eski})
    assert eski_deneme.status_code == 401
    assert istemci.post("/api/auth/refresh", json={"refresh_token": yeni}).status_code == 200

    oturumlar = istemci.get("/api/auth/sessions").json()["oturumlar"]
    assert len(oturumlar) == 1  # rotasyon sonrası yalnızca yeni oturum etkin
    assert istemci.delete(f"/api/auth/sessions/{oturumlar[0]['id']}").status_code == 200
    # oturumu iptal edilen erişim tokenı anında geçersiz olur (oturum listesi de 401 döner)
    assert istemci.get("/api/auth/me").status_code == 401
    assert istemci.get("/api/auth/sessions").status_code == 401
    giris_yap(istemci)
    assert istemci.post("/api/auth/logout", json={}).status_code == 200
    assert istemci.get("/api/auth/me").status_code == 401


def test_guvenlik_basliklari_ve_giris_kilidi(istemci):
    yanit = istemci.get("/health")
    assert yanit.headers.get("x-content-type-options") == "nosniff"
    assert yanit.headers.get("x-frame-options") == "DENY"
    assert "default-src 'self'" in yanit.headers.get("content-security-policy", "")
    assert yanit.headers.get("referrer-policy")
    sayfa = istemci.get("/")
    assert "frame-ancestors 'none'" in sayfa.headers.get("content-security-policy", "")

    # aynı IP + e-posta için 5 hatalı denemeden sonra geçici kilit (429)
    for _ in range(5):
        hatali = istemci.post("/api/auth/login", json={"email": "kilit@test.local", "password": "yanlis"})
        assert hatali.status_code == 401
    kilitli = istemci.post("/api/auth/login", json={"email": "kilit@test.local", "password": "yanlis"})
    assert kilitli.status_code == 429


def test_2fa_kurulum_giris_ve_kapatma(istemci):
    giris_yap(istemci)
    kurulum = istemci.post("/api/auth/2fa/setup").json()
    sir = kurulum["secret"]
    assert sir and "otpauth://" in kurulum["otpauth_uri"]
    kod = pyotp.TOTP(sir).now()
    hatali = istemci.post("/api/auth/2fa/verify", json={"code": "000000"})
    assert hatali.status_code == 400
    onay = istemci.post("/api/auth/2fa/verify", json={"code": kod})
    assert onay.status_code == 200
    yedekler = onay.json()["yedek_kodlar"]
    assert len(yedekler) == 8
    assert istemci.post("/api/auth/logout", json={}).status_code == 200

    # kod olmadan giriş reddedilir
    eksik = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345"})
    assert eksik.status_code == 400 and "adımlı" in eksik.json()["detail"]
    # yedek kod bir kez çalışır
    y1 = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345", "totp_code": yedekler[0]})
    assert y1.status_code == 200
    istemci.post("/api/auth/logout", json={})
    y2 = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345", "totp_code": yedekler[0]})
    assert y2.status_code == 401
    # normal TOTP kodu ile giriş
    kod2 = pyotp.TOTP(sir).now()
    y3 = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345", "totp_code": kod2})
    assert y3.status_code == 200
    # kapatma için şifre + kod
    kapali_yanlis = istemci.post("/api/auth/2fa/disable", json={"password": "yanlis", "code": kod2})
    assert kapali_yanlis.status_code == 400
    kapali = istemci.post("/api/auth/2fa/disable", json={"password": "Test!2345", "code": kod2})
    assert kapali.status_code == 200
    assert istemci.get("/api/auth/me").json()["totp_enabled"] is False


def test_rbac_ve_kullanici_yonetimi(istemci):
    giris_yap(istemci)
    assert istemci.post("/api/users", json={"email": "zayif", "password": "abc", "role": "viewer"}).status_code == 400
    assert istemci.post("/api/users", json={"email": "x@test.local", "password": "Test!2345", "role": "patron"}).status_code == 400
    yeni = istemci.post("/api/users", json={"email": "izleyici@test.local", "password": "Izle!2345", "role": "viewer", "full_name": "İzleyici"})
    assert yeni.status_code == 201
    uid = yeni.json()["id"]
    assert istemci.post("/api/users", json={"email": "izleyici@test.local", "password": "Izle!2345", "role": "viewer"}).status_code == 409

    istemci.post("/api/auth/logout", json={})
    giris_yap(istemci, "izleyici@test.local", "Izle!2345")
    assert istemci.get("/api/projects").status_code == 200
    assert istemci.post("/api/projects", json={"name": "Yetkisiz"}).status_code == 403
    assert istemci.get("/api/users").status_code == 403
    assert istemci.get("/api/admin/audit-logs").status_code == 403
    assert istemci.put("/api/admin/settings/x", json={"value": 1}).status_code == 403

    istemci.post("/api/auth/logout", json={})
    giris_yap(istemci)
    assert istemci.patch(f"/api/users/{uid}", json={"role": "test_expert"}).json()["role"] == "test_expert"
    assert istemci.patch(f"/api/users/{uid}", json={"is_active": False}).json()["is_active"] is False
    istemci.post("/api/auth/logout", json={})
    giris = istemci.post("/api/auth/login", json={"email": "izleyici@test.local", "password": "Izle!2345"})
    assert giris.status_code == 403
    giris_yap(istemci)
    assert istemci.delete(f"/api/users/{uid}").status_code == 200
    assert all(u["id"] != uid for u in istemci.get("/api/users").json()["kullanicilar"])


def test_proje_hedef_kapsam_ve_profil(istemci, sahte_hedef):
    giris_yap(istemci)
    proje = istemci.post("/api/projects", json={"name": "Test Projesi", "description": "deneme"}).json()
    pid = proje["id"]
    assert istemci.get(f"/api/projects/{pid}").status_code == 200

    # hedef türü doğrulama
    assert istemci.post("/api/targets", json={"project_id": pid, "type": "domain", "value": "127.0.0.1"}).status_code == 400
    assert istemci.post("/api/targets", json={"project_id": pid, "type": "ip", "value": "gecersiz-ip"}).status_code == 400
    assert istemci.post("/api/targets", json={"project_id": pid, "type": "url", "value": "ftp://x.com"}).status_code == 400
    hedef = istemci.post("/api/targets", json={"project_id": pid, "type": "url", "value": sahte_hedef["url"], "notes": "yerel"})
    assert hedef.status_code == 201
    hid = hedef.json()["id"]
    assert hedef.json()["value"] == sahte_hedef["url"]

    toplu = istemci.post("/api/targets/bulk", json={"project_id": pid, "targets": [
        {"type": "domain", "value": "ornek.com"}, {"type": "domain", "value": "bozuk hedef"}]}).json()
    assert len(toplu["eklenen"]) == 1 and len(toplu["hatali"]) == 1

    hedefler = istemci.get(f"/api/targets?project_id={pid}").json()["hedefler"]
    assert len(hedefler) == 2
    guncel = istemci.patch(f"/api/targets/{hid}", json={"priority": 1, "notes": "güncel"}).json()
    assert guncel["priority"] == 1 and guncel["version_no"] == 2

    # kapsam: yasaklı liste taramayı engeller
    kapsam = istemci.post("/api/scope-lists", json={"list_type": "deny", "target_type": "cidr", "value": "127.0.0.0/8"}).json()
    engel = istemci.post("/api/scans", json={"target_id": hid, "mode": "standard", "modules": ["headers"]})
    assert engel.status_code == 403 and "Kapsam dışı" in engel.json()["detail"]
    assert istemci.delete(f"/api/scope-lists/{kapsam['id']}").status_code == 200
    # izinli liste doluysa eşleşmeyen hedef reddedilir
    izin = istemci.post("/api/scope-lists", json={"list_type": "allow", "target_type": "domain", "value": "ornek.com"}).json()
    engel2 = istemci.post("/api/scans", json={"target_id": hid, "mode": "standard", "modules": ["headers"]})
    assert engel2.status_code == 403
    # pasif mod izinli liste aramaz
    pasif = istemci.post("/api/scans", json={"target_id": hid, "mode": "passive", "modules": ["headers"]})
    assert pasif.status_code == 201
    tarama_bekle(istemci, pasif.json()["id"])
    istemci.delete(f"/api/scope-lists/{izin['id']}")

    # kapsam dışı işaretli hedef taranamaz
    istemci.patch(f"/api/targets/{hid}", json={"scope_status": "out_of_scope"})
    assert istemci.post("/api/scans", json={"target_id": hid, "mode": "passive"}).status_code == 400
    istemci.patch(f"/api/targets/{hid}", json={"scope_status": "in_scope"})

    # profil
    assert istemci.post("/api/profiles", json={"name": "Bozuk", "modules": ["olmayan"], "mode": "standard"}).status_code == 400
    profil = istemci.post("/api/profiles", json={"name": "Sadece başlıklar", "modules": ["headers"], "mode": "standard"}).json()
    assert istemci.get("/api/profiles").json()["profiller"]
    assert istemci.patch(f"/api/profiles/{profil['id']}", json={"name": "Başlık profili", "modules": ["headers"], "mode": "standard"}).json()["name"] == "Başlık profili"
    # profille tarama
    t = istemci.post("/api/scans", json={"target_id": hid, "profile_id": profil["id"]})
    assert t.status_code == 201
    sonuc = tarama_bekle(istemci, t.json()["id"])
    assert sonuc["status"] == "completed"
    assert istemci.delete(f"/api/profiles/{profil['id']}").status_code == 200

    # modül listesi
    moduller = istemci.get("/api/modules").json()["moduller"]
    assert {m["ad"] for m in moduller} >= {"dns", "tls", "headers", "port"}

    # silme
    assert istemci.delete(f"/api/targets/{hid}").status_code == 200


def test_tam_tarama_bulgu_kanit_rapor_akisi(istemci, sahte_hedef):
    giris_yap(istemci)
    proje = istemci.post("/api/projects", json={"name": "Akış"}).json()
    hedef = istemci.post("/api/targets", json={"project_id": proje["id"], "type": "url", "value": sahte_hedef["url"]}).json()

    tarama = istemci.post("/api/scans", json={"target_id": hedef["id"], "mode": "standard", "modules": ["headers"]})
    assert tarama.status_code == 201
    scan_id = tarama.json()["id"]
    detay = tarama_bekle(istemci, scan_id)
    assert detay["status"] == "completed", detay
    assert len(detay["zaman_cizelgesi"]) == 1
    assert detay["zaman_cizelgesi"][0]["modul"] == "headers"

    bulgular = istemci.get(f"/api/findings?scan_id={scan_id}").json()
    assert bulgular["toplam"] >= 3
    basliklar = {b["title"] for b in bulgular["bulgular"]}
    assert "Content-Security-Policy başlığı yok" in basliklar
    assert "Sunucu sürümü başlıkta açıklanıyor" in basliklar
    bulgu = bulgular["bulgular"][0]
    fid = bulgu["id"]
    assert bulgu["sla_deadline"] and bulgu["fingerprint_hash"]

    # bulgu detayı + kanıt doğrulama
    bd = istemci.get(f"/api/findings/{fid}").json()
    assert len(bd["kanitlar"]) >= 1
    assert istemci.get(f"/api/evidence/verify?finding_id={fid}").json()["gecerli"] is True

    # durum güncelle, toplu işlem, yorum
    assert istemci.patch(f"/api/findings/{fid}", json={"status": "gecersiz"}).status_code == 400
    p = istemci.patch(f"/api/findings/{fid}", json={"status": "inceleniyor", "tags": ["web", "web"]}).json()
    assert p["status"] == "inceleniyor" and p["tags"] == ["web"]
    ids = [b["id"] for b in bulgular["bulgular"]]
    toplu = istemci.post("/api/findings/bulk", json={"ids": ids, "add_tags": ["ilk"]}).json()
    assert toplu["guncellenen"] == len(ids)
    yorum = istemci.post(f"/api/findings/{fid}/comments", json={"content": "İncelendi, düzeltme planlandı"})
    assert yorum.status_code == 201

    # manuel kanıt (dosyalı) + zincir
    ek = istemci.post(f"/api/findings/{fid}/evidence", data={"note": "Ekran görüntüsü notu"},
                      files={"file": ("ekran.txt", b"kanit icerigi", "text/plain")})
    assert ek.status_code == 201
    zincir = istemci.get(f"/api/evidence/verify?finding_id={fid}").json()
    assert zincir["gecerli"] is True and zincir["kanit_sayisi"] == len(bd["kanitlar"]) + 1

    # kalıcılık: yeni tarama aynı bulguları ayrı kayıtlar olarak bulur, karşılaştırma yapılır
    ikinci = istemci.post("/api/scans", json={"target_id": hedef["id"], "mode": "standard", "modules": ["headers"]}).json()
    tarama_bekle(istemci, ikinci["id"])
    karsilastir = istemci.get(f"/api/scans/compare?a={scan_id}&b={ikinci['id']}").json()
    assert karsilastir["sayim"]["yeni"] == 0 and karsilastir["sayim"]["kapanan"] == 0

    # retest: aynı bulgu yine bulunur → onaylandı
    istemci.patch(f"/api/findings/{fid}", json={"status": "yeni"})
    retest = istemci.post(f"/api/findings/{fid}/retest", json={})
    assert retest.status_code == 201
    tarama_bekle(istemci, retest.json()["scan_id"])
    bd2 = istemci.get(f"/api/findings/{fid}").json()
    assert bd2["status"] == "onaylandi"
    assert bd2["retestler"][0]["result"] == "confirmed"

    # raporlar (5 biçim) + token + indirme + hash/RSA imza doğrulama
    for bicim in ("json", "csv", "html", "md", "pdf"):
        r = istemci.post("/api/reports", json={"scan_id": scan_id, "format": bicim})
        assert r.status_code == 201, r.text
        rid = r.json()["id"]
        assert r.json()["hash"] and r.json()["imzali"] is True
        token = istemci.get(f"/api/reports/{rid}/token").json()["token"]
        indir = istemci.get(f"/api/reports/{rid}/download?token={token}")
        assert indir.status_code == 200 and len(indir.content) > 20
        if bicim == "json":
            import json
            icerik = json.loads(indir.content)
            assert icerik["ozet"]["toplam"] >= 3
        if bicim == "pdf":
            assert indir.content.startswith(b"%PDF-1.4")
        dogrula = istemci.get(f"/api/reports/{rid}/verify").json()
        assert dogrula["gecerli"] is True and dogrula["hash_gecerli"] is True and dogrula["imza_gecerli"] is True
    assert istemci.post("/api/reports", json={"scan_id": scan_id, "format": "docx"}).status_code == 400
    assert istemci.get("/api/reports").json()["raporlar"]

    # panel ve bildirimler
    panel = istemci.get("/api/dashboard").json()
    assert panel["sayaclar"]["tarama"] >= 2 and panel["sayaclar"]["hedef"] >= 1
    assert istemci.get("/api/notifications").json()["bildirimler"]

    # ayarlar: modül kapatma
    assert istemci.put("/api/admin/settings/moduller", json={"value": {"acik": {"olmayan": False}, "oncelik": {}}}).status_code == 400
    assert istemci.put("/api/admin/settings/moduller", json={"value": {"acik": {"headers": False}, "oncelik": {"headers": 5}}}).status_code == 200
    assert istemci.put("/api/admin/settings/moduller", json={"value": {"acik": {}, "oncelik": {}}}).status_code == 200
    assert istemci.put("/api/admin/sla-policies", json={"severity": "high", "resolution_hours": 48}).json()["resolution_hours"] == 48
    assert istemci.put("/api/admin/retention-policies", json={"data_type": "evidence", "retention_days": 30}).json()["retention_days"] == 30
    assert istemci.get("/api/admin/modules-health").json()["moduller"]
    assert istemci.get("/api/health").json()["durum"] == "ok"

    # denetim kaydı + dışa aktarma
    denetim = istemci.get("/api/admin/audit-logs?action=tarama_baslat").json()
    assert denetim["toplam"] >= 1
    csv_y = istemci.get("/api/admin/audit-logs/export?format=csv")
    assert csv_y.status_code == 200 and "tarama_baslat" in csv_y.text
    assert istemci.get("/api/admin/audit-logs/export?format=json").status_code == 200


def test_api_anahtari_ve_hiz(istemci, sahte_hedef):
    giris_yap(istemci)
    assert istemci.delete("/api/admin/api-keys/olmayan").status_code == 404
    anahtar = istemci.post("/api/admin/api-keys", json={"name": "robot", "permissions": ["read"], "expires_days": 30})
    assert anahtar.status_code == 201
    tam = anahtar.json()["anahtar"]
    assert tam.startswith("vk_")

    istemci.cookies.clear()
    assert istemci.get("/api/auth/me").status_code == 401
    assert istemci.get("/api/auth/me", headers={"X-API-Key": tam}).status_code == 200
    assert istemci.get("/api/auth/me", headers={"X-API-Key": "vk_yanlis"}).status_code == 401
    proje = istemci.post("/api/projects", json={"name": "API ile"}, headers={"X-API-Key": tam})
    assert proje.status_code == 201

    giris_yap(istemci)
    assert istemci.delete(f"/api/admin/api-keys/{anahtar.json()['id']}").status_code == 200
    istemci.cookies.clear()
    assert istemci.get("/api/auth/me", headers={"X-API-Key": tam}).status_code == 401


def test_websocket_yetki_ve_mesaj(istemci, sahte_hedef):
    try:
        with istemci.websocket_connect("/ws?kanal=system") as ws:
            ws.receive_json()
    except WebSocketDisconnect:
        pass
    else:
        raise AssertionError("Kimliksiz WebSocket reddedilmeliydi")
    veri = giris_yap(istemci)
    token = veri["access_token"]

    with istemci.websocket_connect(f"/ws?kanal=system&token={token}") as ws:
        assert ws.receive_json()["tip"] == "bagli"

    try:
        with istemci.websocket_connect(f"/ws?kanal=scan:olmayan&token={token}") as ws:
            ws.receive_json()
    except WebSocketDisconnect:
        pass
    else:
        raise AssertionError("Yetkisiz kanal reddedilmeliydi")

    proje = istemci.post("/api/projects", json={"name": "WS"}).json()
    hedef = istemci.post("/api/targets", json={"project_id": proje["id"], "type": "url", "value": sahte_hedef["url"]}).json()
    tarama = istemci.post("/api/scans", json={"target_id": hedef["id"], "mode": "standard", "modules": ["headers"]}).json()
    with istemci.websocket_connect(f"/ws?kanal=scan:{tarama['id']}&token={token}") as ws:
        mesaj = ws.receive_json()
        assert mesaj["tip"] == "bagli"
    tarama_bekle(istemci, tarama["id"])

    # admin olmayan kullanıcı "system" kanalına bağlanamaz (kiracı verisi sızmaz)
    assert istemci.post("/api/users", json={
        "email": "wsizleyici@test.local", "password": "Izle!2345", "role": "viewer"
    }).status_code == 201
    istemci.post("/api/auth/logout", json={})
    izleyici = giris_yap(istemci, "wsizleyici@test.local", "Izle!2345")
    try:
        with istemci.websocket_connect(f"/ws?kanal=system&token={izleyici['access_token']}") as ws:
            ws.receive_json()
    except WebSocketDisconnect:
        pass
    else:
        raise AssertionError("Admin olmayan kullanıcı system kanalına bağlanamamalıydı")


def test_oturum_ve_sifre_degistirme(istemci):
    giris_yap(istemci)
    assert istemci.post("/api/auth/change-password", json={"eski_sifre": "yanlis", "yeni_sifre": "Yeni!2345"}).status_code == 400
    assert istemci.post("/api/auth/change-password", json={"eski_sifre": "Test!2345", "yeni_sifre": "kisa"}).status_code == 400
    # ikinci bir oturum aç; çerezdeki oturum farklı olsun diye tekrar giriş yap
    diger_token = istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345"}).json()["access_token"]
    giris_yap(istemci)
    assert istemci.get("/api/auth/me", headers={"Authorization": f"Bearer {diger_token}"}).status_code == 200
    assert istemci.post("/api/auth/change-password", json={"eski_sifre": "Test!2345", "yeni_sifre": "Yeni!2345"}).status_code == 200
    # diğer oturumun erişim tokenı anında geçersiz, mevcut oturum açık kalır
    assert istemci.get("/api/auth/me", headers={"Authorization": f"Bearer {diger_token}"}).status_code == 401
    assert istemci.get("/api/auth/me").status_code == 200
    assert istemci.delete("/api/auth/sessions").json()["sayi"] >= 1
    assert istemci.get("/api/auth/me").status_code == 401
    assert istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Test!2345"}).status_code == 401
    assert istemci.post("/api/auth/login", json={"email": "admin@test.local", "password": "Yeni!2345"}).status_code == 200
