# -*- coding: utf-8 -*-
MODUL_ADI = "port"
KATEGORI = "ag"
ONCELIK = 10
ACIKLAMA = "Yaygın TCP portlarını asenkron bağlantıyla sınar (HTTP proxy kullanmaz)"

import asyncio


async def calistir(hedef, ctx):
    host = ctx.domain
    if not host:
        return
    for port in ctx.ayar.portlar:
        if ctx.iptal_mi:
            return
        try:
            okuyucu, yazici = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
        except (asyncio.TimeoutError, OSError) as hata:
            ctx.log.debug("Port kapalı/erişilemez %s:%s (%s)", host, port, type(hata).__name__)
            continue
        try:
            await ctx.bulgu(
                f"Açık port: {port}",
                kanit=f"TCP {host}:{port} bağlantısı kuruldu",
                onem="orta",
            )
        finally:
            yazici.close()
            try:
                await yazici.wait_closed()
            except OSError:
                pass
