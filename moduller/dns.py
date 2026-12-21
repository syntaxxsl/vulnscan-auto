# -*- coding: utf-8 -*-
MODUL_ADI = "dns"
KATEGORI = "ag"
ONCELIK = 20
ACIKLAMA = "Yetkili NS sunucularına TCP/53 ile gerçek AXFR denemesi yapar"

import asyncio
import ipaddress
import socket

import dns.asyncresolver
import dns.query


def _axfr_blokla(ip, domain, zaman_asimi):
    """dns.query.xfr senkron çalışır; ayrı iş parçacığında çağrılır."""
    kayitlar = []
    for mesaj in dns.query.xfr(ip, domain, timeout=5, lifetime=zaman_asimi):
        kayitlar.append(str(mesaj))
        if len(kayitlar) >= 500:
            break
    return kayitlar


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        ctx.log.info("Hedef bir IP adresi; DNS bölge transferi atlandı")
        return
    except ValueError:
        pass
    cozucu = dns.asyncresolver.Resolver()
    cozucu.timeout = 3
    cozucu.lifetime = 8
    try:
        cevap = await cozucu.resolve(domain, "NS")
        ns_adlari = [str(ad).rstrip(".") for ad in cevap]
    except Exception as hata:
        ctx.log.warning("NS kayıtları alınamadı: %s", hata)
        return
    if not ns_adlari:
        ctx.log.info("NS kaydı yok; AXFR denemesi yapılmadı")
        return
    dongu = asyncio.get_running_loop()
    for ns in ns_adlari[:3]:
        if ctx.iptal_mi:
            return
        try:
            bilgiler = await dongu.getaddrinfo(ns, 53, type=socket.SOCK_STREAM)
            ip = bilgiler[0][4][0]
        except (socket.gaierror, OSError, IndexError) as hata:
            ctx.log.warning("NS çözümlenemedi (%s): %s", ns, hata)
            continue
        try:
            kayitlar = await asyncio.wait_for(asyncio.to_thread(_axfr_blokla, ip, domain, 8), timeout=12)
        except Exception as hata:
            ctx.log.info("AXFR uygulanmadı/başarısız (%s): %s", ns, hata)
            continue
        if kayitlar:
            await ctx.bulgu(
                "DNS zone transfer (AXFR) açık",
                kanit=f"NS={ns} ({ip}); {len(kayitlar)} kayıt aktarıldı; örnek: {kayitlar[:3]}",
                onem="yuksek",
            )
            return
