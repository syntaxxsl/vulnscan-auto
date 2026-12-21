# -*- coding: utf-8 -*-
"""IoT servis yüzeyi denetimi: MQTT anonim bağlantı, telnet banner'ı, RTSP."""
from __future__ import annotations

import asyncio
import re

MODUL_ADI = "iot"
BASLIK = "IoT servis yüzeyi denetimi"
KATEGORI = "iot"
ONCELIK = 55
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = "MQTT (1883), MQTTS (8883), telnet (23), RTSP (554) portlarını; MQTT anonim bağlantısını ve telnet banner'ını denetler"

PORT_ADI = {1883: "MQTT", 8883: "MQTTS", 23: "Telnet", 554: "RTSP"}

# MQTT 3.1.1 CONNECT: protokol "MQTT", seviye 4, temiz oturum, keepalive 60, client id "vektor"
MQTT_CONNECT = b"\x10\x12\x00\x04MQTT\x04\x02\x00\x3c\x00\x06vektor"
IAC = re.compile(rb"\xff[\xf0-\xff]")


async def _port_acik(ctx, port: int) -> bool:
    try:
        okuyucu, yazici = await ctx.baglan(port, 2.0)
        yazici.close()
        try:
            await yazici.wait_closed()
        except Exception:
            pass
        return True
    except asyncio.CancelledError:
        raise
    except Exception:
        return False


async def _mqtt_anonim(ctx, port: int) -> bool:
    okuyucu, yazici = await ctx.baglan(port, 3.0)
    try:
        yazici.write(MQTT_CONNECT)
        await asyncio.wait_for(yazici.drain(), timeout=3.0)
        yanit = await asyncio.wait_for(okuyucu.read(16), timeout=3.0)
        # CONNACK: 0x20 0x02 <oturum bayrağı> <dönüş kodu>; 0 = kabul
        return len(yanit) >= 4 and yanit[0] == 0x20 and yanit[3] == 0
    finally:
        yazici.close()
        try:
            await yazici.wait_closed()
        except Exception:
            pass


async def _banner(ctx, port: int) -> str:
    okuyucu, yazici = await ctx.baglan(port, 3.0)
    try:
        try:
            veri = await asyncio.wait_for(okuyucu.read(256), timeout=2.0)
        except asyncio.TimeoutError:
            veri = b""
        return IAC.sub(b"", veri).decode("utf-8", errors="replace").strip()[:200]
    finally:
        yazici.close()
        try:
            await yazici.wait_closed()
        except Exception:
            pass


async def calistir(hedef, ctx):
    acik = []
    for port in PORT_ADI:
        if await _port_acik(ctx, port):
            acik.append(port)
    if not acik:
        ctx.bulgu("IoT portu açık değil", kanit="denenen portlar: 1883, 8883, 23, 554", onem="info")
        return
    ctx.bulgu(
        "IoT servis portları açık",
        kanit=f"{ctx.domain}: " + ", ".join(f"{p}/{PORT_ADI[p]}" for p in acik),
        onem="info",
        cwe="CWE-284",
        cozum="IoT servislerini yalnızca gerekli ağlardan erişilebilir yapın ve varsayılan kimlik bilgilerini değiştirin.",
    )
    if 1883 in acik:
        try:
            anonim = await _mqtt_anonim(ctx, 1883)
        except asyncio.CancelledError:
            raise
        except Exception:
            anonim = False
        if anonim:
            ctx.bulgu(
                "MQTT anonim bağlantı açık",
                kanit=f"1883/tcp MQTT CONNECT isteğine CONNACK dönüş kodu 0 (kabul) yanıtı verildi: {ctx.domain}",
                onem="high",
                cwe="CWE-306",
                cozum="MQTT aracısında anonim erişimi kapatın; kullanıcı adı/parola veya istemci sertifikası zorunlu kılın.",
            )
        else:
            ctx.bulgu("MQTT anonim bağlantı kapalı", kanit="CONNACK kabul edilmedi veya yanıt alınamadı", onem="info")
    if 23 in acik:
        try:
            metin = await _banner(ctx, 23)
        except asyncio.CancelledError:
            raise
        except Exception:
            metin = ""
        if metin:
            ctx.bulgu(
                "Telnet servisi açık ve banner veriyor",
                kanit=f"23/tcp banner: {metin[:160]}",
                onem="medium",
                cwe="CWE-319",
                cozum="Telnet'i kapatın ve yönetim için SSH kullanın.",
            )
        else:
            ctx.bulgu("Telnet portu açık", kanit=f"{ctx.domain}:23 bağlantı kabul ediyor (banner yok)", onem="medium",
                      cwe="CWE-319", cozum="Telnet'i kapatın ve yönetim için SSH kullanın.")
