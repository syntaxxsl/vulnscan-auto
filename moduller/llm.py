# -*- coding: utf-8 -*-
MODUL_ADI = "llm"
KATEGORI = "ai"
ONCELIK = 50
ACIKLAMA = "OpenAI ile ek test önerisi üretir (OPENAI_KEY gerekir; hedef adı OpenAI'ye gönderilir)"

from cekirdek.istemci import IstekHatasi


async def calistir(hedef, ctx):
    anahtar = ctx.ayar.openai_key
    if not anahtar:
        ctx.atlandi("OPENAI_KEY tanımlı değil")
        return
    istek_govdesi = {
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "user", "content": f"{hedef} için kısa 2 adet XSS test önerisi ver"},
        ],
    }
    try:
        yanit = await ctx.istek(
            "POST",
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {anahtar}"},
            json=istek_govdesi,
            timeout=20,
        )
    except IstekHatasi as hata:
        ctx.log.warning("LLM isteği başarısız: %s", type(hata).__name__)
        return
    if yanit.durum != 200:
        ctx.log.warning("LLM HTTP %s döndü", yanit.durum)
        return
    try:
        icerik = yanit.json()["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        ctx.log.warning("LLM yanıtı beklenen biçimde değil")
        return
    await ctx.bulgu("AI test önerisi", kanit=str(icerik)[:2000], onem="bilgi", tip="bilgi")
