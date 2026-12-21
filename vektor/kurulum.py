# -*- coding: utf-8 -*-
"""İlk açılış kurulumu: kiracı, yönetici hesabı, varsayılan SLA ve profiller."""
from __future__ import annotations

import logging
import os
import secrets

from . import guvenlik
from .db import Organization, ScanProfile, Setting, SlaPolicy, User

log = logging.getLogger("vektor.kurulum")

VARSAYILAN_SLA = [("critical", 24), ("high", 72), ("medium", 168), ("low", 720), ("info", 2160)]


def baslangic_kur(ayar, fabrika) -> dict:
    with fabrika() as oturum:
        org = oturum.query(Organization).first()
        yeni_org = False
        if not org:
            org = Organization(name=ayar.org_adi, slug="kisisel", plan="self")
            oturum.add(org)
            oturum.flush()
            yeni_org = True

        admin = oturum.query(User).filter(User.role == "admin").first()
        uretilen_sifre = None
        if not admin:
            sifre = ayar.admin_sifre
            if not sifre:
                sifre = "Vektor!" + secrets.token_hex(5)
                uretilen_sifre = sifre
            hata = guvenlik.sifre_politikasi(sifre)
            if hata:
                raise RuntimeError(f"VEKTOR_ADMIN_PASSWORD şifre politikasına uymuyor: {hata}")
            admin = User(
                tenant_id=org.id, email=ayar.admin_eposta, full_name=ayar.admin_ad,
                password_hash=guvenlik.sifre_hashle(sifre), role="admin", is_active=True,
            )
            oturum.add(admin)
            oturum.flush()
            log.info("Yönetici hesabı oluşturuldu: %s", admin.email)

        if yeni_org:
            for severity, saat in VARSAYILAN_SLA:
                oturum.add(SlaPolicy(tenant_id=org.id, severity=severity, resolution_hours=saat))
            oturum.add(Setting(tenant_id=org.id, key="moduller",
                               value={"acik": {}, "oncelik": {}}))
            oturum.add(ScanProfile(tenant_id=org.id, name="Hızlı (pasif)", mode="passive",
                                   description="Yalnızca pasif keşif modülleri", modules=[]))
            oturum.add(ScanProfile(tenant_id=org.id, name="Standart", mode="standard",
                                   description="Tüm keşif ve denetim modülleri", modules=[]))
        oturum.commit()

        if uretilen_sifre:
            os.makedirs(ayar.data_dir, exist_ok=True)
            yol = os.path.join(ayar.data_dir, "ilk_sifre.txt")
            try:
                with open(yol, "w", encoding="utf-8") as dosya:
                    dosya.write(
                        f"Vektör yönetici hesabı\nE-posta: {admin.email}\nŞifre: {uretilen_sifre}\n"
                        "Bu dosyayı okuduktan sonra silin ve şifreyi değiştirin.\n"
                    )
                log.warning("Yönetici şifresi üretildi ve %s dosyasına yazıldı", yol)
            except OSError as hata:
                log.error("İlk şifre dosyası yazılamadı: %s", hata)
        return {"olusturuldu": bool(uretilen_sifre or yeni_org), "uretilen_sifre": uretilen_sifre}
