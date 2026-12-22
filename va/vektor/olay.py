# -*- coding: utf-8 -*-
"""Olay kaydı (outbox) ve bildirim gönderimi: webhook, e-posta (SMTP), Telegram.

Olaylar önce veritabanına yazılır; arka plan göndericisi bunları webhook'lara, e-postaya ve
Telegram'a iletir. Böylece süreç çökse bile olay kaybolmaz.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone

import aiohttp

from .db import DeadLetter, Outbox, Webhook, simdi

log = logging.getLogger("vektor.olay")

BILDIRIM_OLAYLARI = ("finding.created", "scan.completed", "scan.error", "retest.completed")


def olay_yaz(oturum, tenant_id: str | None, event_type: str, payload: dict) -> Outbox:
    kayit = Outbox(tenant_id=tenant_id, event_type=event_type, payload=payload or {}, status="pending")
    oturum.add(kayit)
    oturum.flush()
    return kayit


def imza_uret(govde: bytes, gizli: str) -> str:
    return "sha256=" + hmac.new((gizli or "").encode("utf-8"), govde, hashlib.sha256).hexdigest()


def olay_metni(event_type: str, payload: dict) -> str:
    veri = payload or {}
    if event_type == "finding.created":
        return f"Yeni bulgu: {veri.get('title')} [{veri.get('severity')}] — {veri.get('hedef')} ({veri.get('module')})"
    if event_type == "scan.completed":
        return f"Tarama tamamlandı: {veri.get('hedef')} — {veri.get('bulgu_sayisi', 0)} bulgu"
    if event_type == "scan.error":
        return f"Tarama hatası: {veri.get('hedef')} — {veri.get('durum')} {veri.get('hata') or ''}".strip()
    if event_type == "retest.completed":
        return f"Retest tamamlandı: bulgu {veri.get('finding_id')} — sonuç: {veri.get('sonuc')}"
    return f"{event_type}: {json.dumps(veri, ensure_ascii=False, default=str)[:500]}"


class WebhookGonderici:
    def __init__(self, fabrika, ayar=None, aralik: float = 5.0):
        self.fabrika = fabrika
        self.ayar = ayar
        self.aralik = aralik
        self._gorev = None
        self._dur = False

    def baslat(self):
        if self._gorev is None or self._gorev.done():
            self._dur = False
            self._gorev = asyncio.create_task(self._dongu())

    async def durdur(self):
        self._dur = True
        if self._gorev:
            self._gorev.cancel()
            try:
                await self._gorev
            except (asyncio.CancelledError, Exception):
                pass
            self._gorev = None

    async def _dongu(self):
        while not self._dur:
            try:
                await self.tur()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Outbox turunda hata")
            try:
                await asyncio.sleep(self.aralik)
            except asyncio.CancelledError:
                raise

    async def tur(self):
        with self.fabrika() as oturum:
            bekleyen = (
                oturum.query(Outbox).filter(Outbox.status == "pending").order_by(Outbox.created_at.asc()).limit(50).all()
            )
            isler = [(k.id, k.tenant_id, k.event_type, dict(k.payload or {})) for k in bekleyen]
        if not isler:
            return
        for olay_id, tenant_id, event_type, payload in isler:
            with self.fabrika() as oturum:
                hedefler = [
                    (w.id, w.url, w.secret) for w in oturum.query(Webhook).filter(Webhook.tenant_id == tenant_id, Webhook.is_active == True).all()  # noqa: E712
                    if not w.events or event_type in (w.events or [])
                ]
            tumu_tamam = True
            if hedefler:
                govde = json.dumps(
                    {"id": olay_id, "event": event_type, "created_at": simdi().isoformat(), "data": payload},
                    ensure_ascii=False, default=str,
                ).encode("utf-8")
                for webhook_id, url, gizli in hedefler:
                    tamam, hata = await self._gonder(url, gizli, olay_id, event_type, govde)
                    if not tamam:
                        tumu_tamam = False
                        self._hatali(webhook_id, payload, hata)
            if event_type in BILDIRIM_OLAYLARI and self.ayar is not None:
                if getattr(self.ayar, "email_etkin", False):
                    try:
                        tamam, hata = await self._email_gonder(event_type, payload)
                    except Exception as exc:
                        tamam, hata = False, f"{type(exc).__name__}: {exc}"
                    if not tamam:
                        tumu_tamam = False
                        self._hatali(None, payload, f"e-posta: {hata}")
                if getattr(self.ayar, "telegram_etkin", False):
                    try:
                        tamam, hata = await self._telegram_gonder(event_type, payload)
                    except Exception as exc:
                        tamam, hata = False, f"{type(exc).__name__}: {exc}"
                    if not tamam:
                        tumu_tamam = False
                        self._hatali(None, payload, f"telegram: {hata}")
            self._isaretle(olay_id, "published" if tumu_tamam else "failed")

    async def _gonder(self, url: str, gizli: str, olay_id: str, event_type: str, govde: bytes):
        basliklar = {
            "Content-Type": "application/json",
            "User-Agent": "Vektor-Webhook/1.0",
            "X-Vektor-Event": event_type,
            "X-Vektor-Delivery": olay_id,
            "X-Vektor-Signature": imza_uret(govde, gizli),
        }
        son_hata = ""
        for deneme in range(1, 4):
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10), trust_env=False) as s:
                    async with s.post(url, data=govde, headers=basliklar) as yanit:
                        if 200 <= yanit.status < 300:
                            return True, ""
                        son_hata = f"HTTP {yanit.status}"
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as hata:
                son_hata = f"{type(hata).__name__}: {hata}"
            if deneme < 3:
                await asyncio.sleep(0.5 * (2 ** (deneme - 1)))
        return False, son_hata

    # ------------------------------------------------------------ e-posta / Telegram

    def _email_gonder_senkron(self, konu: str, metin: str):
        import smtplib
        from email.message import EmailMessage

        ayar = self.ayar
        alicilar = [a.strip() for a in (ayar.bildirim_eposta or "").split(",") if a.strip()]
        mesaj = EmailMessage()
        mesaj["Subject"] = konu
        mesaj["From"] = ayar.smtp_gonderen or ayar.smtp_user or "vektor@localhost"
        mesaj["To"] = ", ".join(alicilar)
        mesaj.set_content(metin)
        port = int(ayar.smtp_port or 587)
        if port == 465:
            with smtplib.SMTP_SSL(ayar.smtp_host, port, timeout=12) as smtp:
                if ayar.smtp_user:
                    smtp.login(ayar.smtp_user, ayar.smtp_sifre)
                smtp.send_message(mesaj)
        else:
            with smtplib.SMTP(ayar.smtp_host, port, timeout=12) as smtp:
                if ayar.smtp_tls:
                    smtp.starttls()
                if ayar.smtp_user:
                    smtp.login(ayar.smtp_user, ayar.smtp_sifre)
                smtp.send_message(mesaj)

    async def _email_gonder(self, event_type: str, payload: dict):
        konu = f"[Vektör] {event_type}"
        metin = olay_metni(event_type, payload) + "\n\n" + json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        son_hata = ""
        for deneme in range(1, 3):
            try:
                await asyncio.to_thread(self._email_gonder_senkron, konu, metin)
                return True, ""
            except Exception as hata:
                son_hata = f"{type(hata).__name__}: {hata}"
                if deneme < 2:
                    await asyncio.sleep(1.0)
        return False, son_hata

    async def _telegram_gonder(self, event_type: str, payload: dict):
        ayar = self.ayar
        url = f"https://api.telegram.org/bot{ayar.telegram_token}/sendMessage"
        govde = {"chat_id": ayar.telegram_chat, "text": f"Vektör — {olay_metni(event_type, payload)}", "disable_web_page_preview": True}
        son_hata = ""
        for deneme in range(1, 3):
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10), trust_env=False) as s:
                    async with s.post(url, json=govde) as yanit:
                        if 200 <= yanit.status < 300:
                            return True, ""
                        son_hata = f"HTTP {yanit.status}: {(await yanit.text())[:200]}"
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as hata:
                son_hata = f"{type(hata).__name__}: {hata}"
            if deneme < 2:
                await asyncio.sleep(1.0)
        return False, son_hata

    def _isaretle(self, olay_id: str, durum: str):
        with self.fabrika() as oturum:
            kayit = oturum.get(Outbox, olay_id)
            if kayit:
                kayit.status = durum
                if durum == "published":
                    kayit.published_at = simdi()
                oturum.commit()

    def _hatali(self, webhook_id: str | None, payload: dict, hata: str):
        with self.fabrika() as oturum:
            oturum.add(DeadLetter(webhook_id=webhook_id, payload=payload, error=hata or "", retry_count=3))
            oturum.commit()
        log.warning("Bildirim teslim edilemedi (%s): %s", webhook_id or "kanal", hata)
