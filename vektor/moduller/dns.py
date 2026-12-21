# -*- coding: utf-8 -*-
"""DNS keşfi ve yetkili sunucuya gerçek AXFR denemesi."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket

import dns.asyncresolver
import dns.query
import dns.resolver

MODUL_ADI = "dns"
BASLIK = "DNS keşfi ve bölge transferi"
KATEGORI = "ag"
ONCELIK = 10
PASIF = True
KAPSAM_GEREKLI = False
ACIKLAMA = "A, AAAA, MX, TXT, NS, CNAME kayıtlarını bulur; NS sunucularına TCP/53 AXFR dener (VEKTOR_PROXY varsa DoH kullanır)"

log = logging.getLogger("vektor.modul.dns")


def _axfr_blokla(ip: str, domain: str, zaman_asimi: float) -> list[str]:
    kayitlar = []
    for mesaj in dns.query.xfr(ip, domain, timeout=5, lifetime=zaman_asimi):
        kayitlar.append(str(mesaj))
        if len(kayitlar) >= 500:
            break
    return kayitlar


async def _doh_sorgu(ctx, domain: str, tur: str) -> list[str]:
    """Proxy etkinken DNS sorgusunu DNS-over-HTTPS (dns.google) üzerinden yapar."""
    import json as _json

    try:
        yanit = await ctx.getir(f"https://dns.google/resolve?name={domain}&type={tur}", timeout=8)
        if yanit.durum != 200:
            return []
        veri = _json.loads(yanit.metin)
        return [str(kayit.get("data", "")).strip('"') for kayit in veri.get("Answer") or [] if kayit.get("data")]
    except Exception as hata:
        log.info("DoH %s sorgusu başarısız (%s): %s", tur, domain, hata)
        return []


async def calistir(hedef, ctx):
    domain = ctx.domain
    if not domain:
        return
    try:
        ipaddress.ip_address(domain)
        ctx.bulgu("DNS: hedef IP adresi", kanit=domain, onem="info")
        return
    except ValueError:
        pass

    proxy_etkin = bool(ctx.ayar.etkin_proxy)
    cozucu = dns.asyncresolver.Resolver()
    cozucu.timeout = 3
    cozucu.lifetime = 8
    kayitlar: dict[str, list[str]] = {}
    ns_listesi: list[str] = []
    for tur in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
        if proxy_etkin:
            degerler = await _doh_sorgu(ctx, domain, tur)
        else:
            try:
                cevap = await cozucu.resolve(domain, tur)
                degerler = [str(kayit).strip('"') for kayit in cevap]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                continue
            except Exception as hata:
                log.info("DNS %s sorgusu başarısız (%s): %s", tur, domain, hata)
                continue
        if degerler:
            kayitlar[tur] = degerler
            if tur == "NS":
                ns_listesi = [ad.rstrip(".") for ad in degerler]

    if not kayitlar:
        ctx.bulgu("DNS kaydı bulunamadı", kanit=f"{domain} için A/AAAA/MX/TXT/NS/CNAME yanıtı yok", onem="low")
        return

    ozet = "; ".join(f"{tur}: {', '.join(degerler[:5])}" for tur, degerler in kayitlar.items())
    ctx.bulgu("DNS kayıtları", kanit=ozet, onem="info")

    if not ns_listesi:
        return
    if proxy_etkin:
        log.info("Proxy etkinken AXFR denenmedi (%s)", domain)
        return
    dongu = asyncio.get_running_loop()
    for ns in ns_listesi[:3]:
        try:
            bilgiler = await dongu.getaddrinfo(ns, 53, type=socket.SOCK_STREAM)
            ip = bilgiler[0][4][0]
        except (socket.gaierror, OSError, IndexError) as hata:
            log.info("NS çözümlenemedi (%s): %s", ns, hata)
            continue
        try:
            gelen = await asyncio.wait_for(asyncio.to_thread(_axfr_blokla, ip, domain, 8), timeout=12)
        except Exception as hata:
            log.info("AXFR uygulanmadı (%s): %s", ns, hata)
            continue
        if gelen:
            ctx.bulgu(
                "DNS bölge transferi (AXFR) açık",
                aciklama="Yetkili ad sunucusu bölge dosyasını herkese aktarıyor. Tüm alt alan adları ve kayıtlar görülebilir.",
                kanit=f"NS={ns} ({ip}); {len(gelen)} kayıt aktarıldı; örnek: {gelen[:2]}",
                onem="high",
                cozum="NS sunucularında AXFR isteklerini yalnızca güvenilir ikincil sunuculara izin verecek şekilde kısıtlayın.",
                cwe="CWE-200",
            )
            return
