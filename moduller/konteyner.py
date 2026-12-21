# -*- coding: utf-8 -*-
MODUL_ADI = "konteyner"
KATEGORI = "bulut"
ONCELIK = 20
ACIKLAMA = "Docker/Kubernetes yönetim portlarını asenkron bağlantıyla sınar (HTTP proxy kullanmaz)"

import asyncio


async def calistir(hedef, ctx):
    host = ctx.domain
    if not host:
        return
    adlar = {2375: "Docker API", 2376: "Docker API (TLS)", 6443: "Kubernetes API", 10250: "Kubelet API"}
    for port in ctx.ayar.konteyner_portlari:
        if ctx.iptal_mi:
            return
        try:
            okuyucu, yazici = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
        except (asyncio.TimeoutError, OSError) as hata:
            ctx.log.debug("Konteyner portu kapalı %s:%s (%s)", host, port, type(hata).__name__)
            continue
        try:
            ad = adlar.get(port, "Konteyner servisi")
            await ctx.bulgu(
                f"Açık {ad} portu: {port}",
                kanit=f"TCP {host}:{port} bağlantısı kuruldu",
                onem="kritik",
            )
        finally:
            yazici.close()
            try:
                await yazici.wait_closed()
            except OSError:
                pass
