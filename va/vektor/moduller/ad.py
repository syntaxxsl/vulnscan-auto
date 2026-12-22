# -*- coding: utf-8 -*-
"""Active Directory / LDAP yüzey denetimi: portlar + anonim LDAP bağlaması."""
from __future__ import annotations

import asyncio

MODUL_ADI = "ad"
BASLIK = "Active Directory / LDAP yüzey denetimi"
KATEGORI = "kurumsal"
ONCELIK = 50
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "LDAP (389), LDAPS (636), Kerberos (88) portlarını ve anonim LDAP bağlamasına izin verilip verilmediğini denetler"

PORT_ADI = {389: "LDAP", 636: "LDAPS", 88: "Kerberos"}

# LDAPv3 BindRequest: messageID=1, sürüm 3, boş DN, basit kimlik doğrulama boş parola
ANONIM_BIND = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"


def _bind_basarili_mi(yanit: bytes) -> bool:
    if len(yanit) < 7 or yanit[0] != 0x30:
        return False
    # BindResponse: 0x61 <uzunluk> 0x0a 0x01 <resultCode>
    for i in range(len(yanit) - 4):
        if yanit[i] == 0x61 and yanit[i + 2] == 0x0A and yanit[i + 3] == 0x01:
            return yanit[i + 4] == 0
    return False


async def _anonim_bind(ctx, port: int, timeout: float = 3.0) -> bool:
    okuyucu, yazici = await ctx.baglan(port, timeout)
    try:
        yazici.write(ANONIM_BIND)
        await asyncio.wait_for(yazici.drain(), timeout=timeout)
        yanit = await asyncio.wait_for(okuyucu.read(256), timeout=timeout)
        return _bind_basarili_mi(yanit)
    finally:
        yazici.close()
        try:
            await yazici.wait_closed()
        except Exception:
            pass


async def calistir(hedef, ctx):
    acik = []
    for port in (389, 636, 88):
        try:
            okuyucu, yazici = await ctx.baglan(port, 2.0)
            yazici.close()
            try:
                await yazici.wait_closed()
            except Exception:
                pass
            acik.append(port)
        except asyncio.CancelledError:
            raise
        except Exception:
            continue
    if not acik:
        ctx.bulgu("AD/LDAP portu açık değil", kanit="denenen portlar: 389, 636, 88", onem="info")
        return
    ctx.bulgu(
        "Active Directory / LDAP portları açık",
        kanit=f"{ctx.domain}: " + ", ".join(f"{p}/{PORT_ADI[p]}" for p in acik),
        onem="info",
        cwe="CWE-284",
        cozum="Bu portları yalnızca iç ağdan erişilebilir yapın; dışarıya açık olması gerekiyorsa LDAPS kullanın.",
    )
    if 389 in acik:
        try:
            anonim = await _anonim_bind(ctx, 389)
        except asyncio.CancelledError:
            raise
        except Exception:
            anonim = False
        if anonim:
            ctx.bulgu(
                "LDAP anonim bağlama açık",
                aciklama="LDAP sunucusu boş kullanıcı adı ve parola ile bağlanmaya izin veriyor. Dizin şeması ve bazı nesneler kimlik doğrulaması olmadan okunabilir.",
                kanit=f"389/tcp anonim bind isteğine resultCode 0 yanıtı verildi: {ctx.domain}",
                onem="high",
                cwe="CWE-287",
                cozum="LDAP sunucusunda anonim bağlamayı kapatın ve yalnızca kimlik doğrulamalı erişime izin verin.",
            )
        else:
            ctx.bulgu("LDAP anonim bağlama kapalı", kanit="anonim bind reddedildi veya yanıt alınamadı", onem="info")
