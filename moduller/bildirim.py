# -*- coding: utf-8 -*-
MODUL_ADI = "bildirim"
KATEGORI = "operasyon"
ONCELIK = 95
ACIKLAMA = "Telegram'a tarama bildirimi gönderir (TG_TOKEN + TG_CHAT/TG_GROUP_CHAT gerekir)"

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    token = ctx.ayar.tg_token
    sohbetler = [s for s in (ctx.ayar.tg_chat, ctx.ayar.tg_grup_chat) if s]
    if not token or not sohbetler:
        ctx.atlandi("TG_TOKEN veya TG_CHAT/TG_GROUP_CHAT tanımlı değil")
        return
    adres = f"https://api.telegram.org/bot{token}/sendMessage"
    metin = f"Tarama tamamlandı: {hedef}"
    for sohbet in sohbetler:
        if ctx.iptal_mi:
            return
        try:
            yanit = await ctx.istek("POST", adres, json={"chat_id": sohbet, "text": metin}, timeout=8)
        except IstekHatasi as hata:
            ctx.log.warning("Telegram bildirimi gönderilemedi (%s): %s", sohbet, type(hata).__name__)
            continue
        if yanit.durum != 200:
            ctx.log.warning("Telegram HTTP %s döndü (sohbet=%s)", yanit.durum, sohbet)
