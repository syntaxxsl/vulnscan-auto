# -*- coding: utf-8 -*-
"""Rapor üretimi: json, csv, html, md + tarama karşılaştırma."""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import os
import textwrap
from datetime import datetime, timezone

from .db import Finding, Scan, ScanTimeline

ONEM_SIRA = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ONEM_AD = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi"}
BICIMLER = {"json": "application/json; charset=utf-8", "csv": "text/csv; charset=utf-8",
            "html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8",
            "pdf": "application/pdf"}


def _simdi_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def tarama_bulgulari(oturum, scan_id: str) -> list[Finding]:
    return (
        oturum.query(Finding)
        .filter(Finding.scan_id == scan_id, Finding.deleted_at.is_(None))
        .order_by(Finding.created_at.asc())
        .all()
    )


def _sayim(bulgular: list[Finding]) -> dict:
    sayim = {k: 0 for k in ONEM_SIRA}
    for b in bulgular:
        sayim[b.severity] = sayim.get(b.severity, 0) + 1
    return sayim


def rapor_icerigi(oturum, scan_id: str, bicim: str) -> str | bytes:
    bicim = (bicim or "html").lower()
    if bicim not in BICIMLER:
        raise ValueError("desteklenmeyen rapor biçimi")
    tarama = oturum.get(Scan, scan_id)
    if not tarama:
        raise ValueError("tarama bulunamadı")
    bulgular = tarama_bulgulari(oturum, scan_id)
    zaman_cizelgesi = (
        oturum.query(ScanTimeline).filter(ScanTimeline.scan_id == scan_id).order_by(ScanTimeline.started_at.asc()).all()
    )
    sayim = _sayim(bulgular)

    if bicim == "pdf":
        return pdf_icerigi(tarama, bulgular, sayim)

    if bicim == "json":
        return json.dumps({
            "rapor": {"olusturma": _simdi_iso(), "surum": "1.0"},
            "tarama": {
                "id": tarama.id, "hedef": tarama.hedef, "mod": tarama.mode, "durum": tarama.status,
                "baslangic": tarama.started_at.isoformat() if tarama.started_at else None,
                "bitis": tarama.completed_at.isoformat() if tarama.completed_at else None,
            },
            "ozet": {"toplam": len(bulgular), "onem": sayim},
            "bulgular": [{
                "id": b.id, "baslik": b.title, "modul": b.module, "onem": b.severity, "durum": b.status,
                "cvss": b.cvss_score, "cwe": b.cwe, "owasp": b.owasp, "mitre": b.mitre,
                "aciklama": b.description, "kanit": b.evidence_text, "cozum": b.remediation,
                "url": b.hedef, "sla": b.sla_deadline.isoformat() if b.sla_deadline else None,
                "parmak_izi": b.fingerprint_hash,
            } for b in bulgular],
            "zaman_cizelgesi": [{
                "modul": z.module, "durum": z.status, "bulgu": z.finding_count,
                "baslangic": z.started_at.isoformat() if z.started_at else None,
                "bitis": z.finished_at.isoformat() if z.finished_at else None,
            } for z in zaman_cizelgesi],
        }, ensure_ascii=False, indent=2, default=str)

    if bicim == "csv":
        tampon = io.StringIO()
        yazici = csv.writer(tampon)
        yazici.writerow(["id", "baslik", "modul", "onem", "cvss", "cwe", "durum", "url", "aciklama", "kanit", "cozum"])
        for b in bulgular:
            yazici.writerow([b.id, b.title, b.module, b.severity, b.cvss_score or "", b.cwe, b.status,
                             b.hedef, b.description, b.evidence_text, b.remediation])
        return tampon.getvalue()

    if bicim == "md":
        satirlar = [
            f"# Vektör Tarama Raporu — {tarama.hedef}",
            "",
            f"- Tarama: `{tarama.id}`",
            f"- Mod: {tarama.mode}",
            f"- Durum: {tarama.status}",
            f"- Tarih: {_simdi_iso()}",
            f"- Özet: toplam {len(bulgular)} bulgu — " + ", ".join(f"{ONEM_AD.get(k, k)}: {v}" for k, v in sayim.items() if v),
            "",
            "## Bulgular",
        ]
        if not bulgular:
            satirlar.append("Bulgu bulunamadı.")
        for sira, b in enumerate(sorted(bulgular, key=lambda x: ONEM_SIRA.get(x.severity, 9)), 1):
            satirlar += [
                "", f"### {sira}. {b.title} ({ONEM_AD.get(b.severity, b.severity)})",
                f"- Modül: {b.module}", f"- URL: {b.hedef}",
            ]
            if b.cvss_score is not None:
                satirlar.append(f"- CVSS: {b.cvss_score}")
            if b.cwe:
                satirlar.append(f"- CWE: {b.cwe}")
            if b.description:
                satirlar += ["", b.description]
            if b.evidence_text:
                satirlar += ["", "**Kanıt:**", "```", b.evidence_text, "```"]
            if b.remediation:
                satirlar += ["", "**Öneri:** " + b.remediation]
        return "\n".join(satirlar) + "\n"

    # HTML
    def e(deger) -> str:
        return html.escape(str(deger if deger is not None else ""))

    satirlar = []
    for b in sorted(bulgular, key=lambda x: ONEM_SIRA.get(x.severity, 9)):
        satirlar.append(
            f"<tr><td><span class='rozet {e(b.severity)}'>{e(ONEM_AD.get(b.severity, b.severity))}</span></td>"
            f"<td><strong>{e(b.title)}</strong><br><small>{e(b.module)} — {e(b.hedef)}</small>"
            + (f"<br><small>CVSS {e(b.cvss_score)} • {e(b.cwe)}</small>" if b.cvss_score is not None or b.cwe else "")
            + (f"<p>{e(b.description)}</p>" if b.description else "")
            + (f"<details><summary>Kanıt</summary><pre>{e(b.evidence_text)}</pre></details>" if b.evidence_text else "")
            + (f"<p><em>Öneri:</em> {e(b.remediation)}</p>" if b.remediation else "")
            + "</td></tr>"
        )
    sayim_html = "".join(
        f"<span class='rozet {k}'>{e(ONEM_AD[k])}: {v}</span> " for k, v in sayim.items() if v
    ) or "<em>Bulgu yok</em>"
    sayfa = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>Vektör Raporu — {e(tarama.hedef)}</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a;background:#f8fafc}}
h1{{margin:0 0 4px}} .kart{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:20px;margin:16px 0}}
table{{width:100%;border-collapse:collapse}} td,th{{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #e2e8f0}}
.rozet{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff;background:#64748b}}
.rozet.critical{{background:#b91c1c}} .rozet.high{{background:#dc2626}} .rozet.medium{{background:#d97706}}
.rozet.low{{background:#2563eb}} .rozet.info{{background:#64748b}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e2e8f0;padding:10px;border-radius:6px;font-size:12px}}
footer{{color:#64748b;font-size:12px;margin-top:24px}}
</style></head><body>
<h1>Vektör Tarama Raporu</h1>
<p><strong>Hedef:</strong> {e(tarama.hedef)} &nbsp;•&nbsp; <strong>Mod:</strong> {e(tarama.mode)} &nbsp;•&nbsp; <strong>Durum:</strong> {e(tarama.status)}</p>
<div class="kart"><strong>Özet:</strong> {sayim_html} &nbsp;•&nbsp; Toplam {len(bulgular)} bulgu<br>
<small>Tarama: {e(tarama.id)} • Rapor: {_simdi_iso()}</small></div>
<div class="kart"><table><thead><tr><th style="width:110px">Önem</th><th>Bulgu</th></tr></thead>
<tbody>{''.join(satirlar) or '<tr><td colspan="2">Bulgu bulunamadı.</td></tr>'}</tbody></table></div>
<footer>Vektör 1.0 — bu rapor yalnızca yetkili güvenlik testleri için üretilmiştir.</footer>
</body></html>"""
    return sayfa


def rapor_yaz(ayar, rapor_id: str, scan_id: str, bicim: str, icerik: str | bytes) -> tuple[str, str]:
    """Dosyayı yazar; (dosya yolu, sha256) döndürür."""
    os.makedirs(ayar.rapor_dizini, exist_ok=True)
    uzanti = "md" if bicim == "md" else bicim
    yol = os.path.join(ayar.rapor_dizini, f"{scan_id}-{rapor_id}.{uzanti}")
    veri = icerik.encode("utf-8") if isinstance(icerik, str) else icerik
    with open(yol, "wb") as dosya:
        dosya.write(veri)
    return yol, hashlib.sha256(veri).hexdigest()


def tarama_karsilastir(oturum, scan_a: str, scan_b: str) -> dict:
    a = tarama_bulgulari(oturum, scan_a)
    b = tarama_bulgulari(oturum, scan_b)
    a_harita = {f.fingerprint_hash: f for f in a}
    b_harita = {f.fingerprint_hash: f for f in b}
    yeni = [b[f] for f in b_harita if f not in a_harita]
    kapanan = [a[f] for f in a_harita if f not in b_harita]
    degisen = []
    for fp in set(a_harita) & set(b_harita):
        eski, simdiki = a_harita[fp], b_harita[fp]
        if eski.severity != simdiki.severity or eski.status != simdiki.status or eski.evidence_text != simdiki.evidence_text:
            degisen.append({"eski": _b_ozet(eski), "simdiki": _b_ozet(simdiki)})
    return {
        "tarama_a": scan_a, "tarama_b": scan_b,
        "sayim": {"a": len(a), "b": len(b), "yeni": len(yeni), "kapanan": len(kapanan), "degisen": len(degisen)},
        "yeni": [_b_ozet(f) for f in yeni],
        "kapanan": [_b_ozet(f) for f in kapanan],
        "degisen": degisen,
        "ayni": len(set(a_harita) & set(b_harita)),
    }


def _b_ozet(b: Finding) -> dict:
    return {"id": b.id, "baslik": b.title, "onem": b.severity, "modul": b.module, "durum": b.status, "parmak_izi": b.fingerprint_hash}


# ------------------------------------------------------------------ PDF raporu (harici bağımlılık yok)

_TR_HARITA = str.maketrans({
    "ç": "c", "Ç": "C", "ğ": "g", "Ğ": "G", "ı": "i", "İ": "I", "ö": "o", "Ö": "O",
    "ş": "s", "Ş": "S", "ü": "u", "Ü": "U", "â": "a", "Â": "A", "î": "i", "Î": "I",
    "û": "u", "Û": "U", "—": "-", "–": "-", "…": "...", "•": "-", "’": "'", "‘": "'",
    "“": '"', "”": '"', "→": "->",
})


def _pdf_ascii(metin) -> str:
    return str(metin if metin is not None else "").translate(_TR_HARITA).encode("ascii", errors="replace").decode("ascii")


def _pdf_kacis(metin: str) -> str:
    return metin.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def pdf_icerigi(tarama, bulgular: list[Finding], sayim: dict) -> bytes:
    """Basit, tek sütunlu PDF raporu üretir (Helvetica, A4)."""
    satirlar: list[tuple[str, int, str]] = [
        ("F2", 16, "Vektor Tarama Raporu"),
        ("F1", 10, f"Hedef: {_pdf_ascii(tarama.hedef)}   Mod: {tarama.mode}   Durum: {tarama.status}"),
        ("F1", 9, f"Tarama: {tarama.id}   Rapor: {_simdi_iso()}"),
        ("F1", 10, f"Ozet: toplam {len(bulgular)} bulgu - " + (
            ", ".join(f"{_pdf_ascii(ONEM_AD[k])}: {v}" for k, v in sayim.items() if v) or "Bulgu yok")),
        ("F1", 10, ""),
    ]
    if not bulgular:
        satirlar.append(("F1", 10, "Bulgu bulunamadi."))
    for sira, b in enumerate(sorted(bulgular, key=lambda x: ONEM_SIRA.get(x.severity, 9)), 1):
        baslik = f"{sira}. {_pdf_ascii(b.title)} ({_pdf_ascii(ONEM_AD.get(b.severity, b.severity))})"
        for parca in (textwrap.wrap(baslik, 88) or [""])[:3]:
            satirlar.append(("F2", 12, parca))
        meta = f"Modul: {_pdf_ascii(b.module)} | URL: {_pdf_ascii(b.hedef)} | Durum: {_pdf_ascii(b.status)}"
        if b.cvss_score is not None:
            meta += f" | CVSS: {b.cvss_score}"
        if b.cwe:
            meta += f" | {b.cwe}"
        for parca in textwrap.wrap(meta, 118)[:2]:
            satirlar.append(("F1", 9, parca))
        for etiket, deger in (("Aciklama", b.description), ("Kanit", b.evidence_text), ("Oneri", b.remediation)):
            if not deger or not str(deger).strip():
                continue
            parcalar = textwrap.wrap(_pdf_ascii(str(deger).strip()), 118) or []
            if not parcalar:
                continue
            satirlar.append(("F1", 9, f"{etiket}:"))
            for parca in parcalar[:10]:
                satirlar.append(("F0", 8, parca))
        satirlar.append(("F1", 9, ""))

    sayfalar: list[list[tuple[str, int, str]]] = []
    mevcut: list[tuple[str, int, str]] = []
    y = 792.0
    for font, boyut, metin in satirlar:
        adim = boyut * 1.45 if metin else boyut * 0.9
        if y - adim < 48 and mevcut:
            sayfalar.append(mevcut)
            mevcut = []
            y = 792.0
        mevcut.append((font, boyut, metin))
        y -= adim
    if mevcut:
        sayfalar.append(mevcut)

    icerikler: list[bytes] = []
    for sayfa in sayfalar:
        parcalar = [b"BT"]
        y = 792.0
        for font, boyut, metin in sayfa:
            adim = boyut * 1.45 if metin else boyut * 0.9
            if metin:
                parcalar.append(f"/{font} {boyut} Tf 1 0 0 1 50 {y:.1f} Tm ({_pdf_kacis(metin)}) Tj".encode("ascii"))
            y -= adim
        parcalar.append(b"ET")
        icerikler.append(b"\n".join(parcalar))

    sayfa_sayisi = len(sayfalar)
    nesneler: dict[int, bytes] = {}
    cocuklar = " ".join(f"{5 + 2 * i} 0 R" for i in range(sayfa_sayisi))
    nesneler[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    nesneler[2] = f"<< /Type /Pages /Kids [{cocuklar}] /Count {sayfa_sayisi} >>".encode("ascii")
    nesneler[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    nesneler[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
    for i, akis in enumerate(icerikler):
        sayfa_no = 5 + 2 * i
        icerik_no = 6 + 2 * i
        nesneler[icerik_no] = f"<< /Length {len(akis)} >>\nstream\n".encode("ascii") + akis + b"\nendstream"
        nesneler[sayfa_no] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F0 3 0 R >> >> /Contents {icerik_no} 0 R >>"
        ).encode("ascii")
    toplam = max(nesneler)
    cikti = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    ofsetler: dict[int, int] = {}
    for no in range(1, toplam + 1):
        ofsetler[no] = len(cikti)
        cikti += f"{no} 0 obj\n".encode("ascii") + nesneler[no] + b"\nendobj\n"
    xref_ofset = len(cikti)
    cikti += f"xref\n0 {toplam + 1}\n".encode("ascii")
    cikti += b"0000000000 65535 f \n"
    for no in range(1, toplam + 1):
        cikti += f"{ofsetler[no]:010d} 00000 n \n".encode("ascii")
    cikti += f"trailer\n<< /Size {toplam + 1} /Root 1 0 R >>\nstartxref\n{xref_ofset}\n%%EOF\n".encode("ascii")
    return bytes(cikti)


# ------------------------------------------------------------------ RSA rapor imzası

def _imza_yolu(ayar) -> str:
    klasor = os.path.join(ayar.data_dir, "anahtarlar")
    os.makedirs(klasor, exist_ok=True)
    return os.path.join(klasor, "rapor_imza.pem")


def imza_anahtari(ayar):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    yol = _imza_yolu(ayar)
    if not os.path.exists(yol):
        anahtar = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        veri = anahtar.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        with open(yol, "wb") as dosya:
            dosya.write(veri)
        try:
            os.chmod(yol, 0o600)
        except OSError:
            pass
    with open(yol, "rb") as dosya:
        return serialization.load_pem_private_key(dosya.read(), password=None)


def rapor_imzala(ayar, ozet_hex: str) -> str:
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    anahtar = imza_anahtari(ayar)
    imza = anahtar.sign(
        bytes.fromhex(ozet_hex),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(imza).decode("ascii")


def rapor_imza_dogrula(ayar, ozet_hex: str, imza_b64: str) -> bool:
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    if not imza_b64:
        return False
    try:
        acik = imza_anahtari(ayar).public_key()
        acik.verify(
            base64.b64decode(imza_b64),
            bytes.fromhex(ozet_hex),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def genel_anahtar_pem(ayar) -> str:
    from cryptography.hazmat.primitives import serialization

    acik = imza_anahtari(ayar).public_key()
    return acik.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
