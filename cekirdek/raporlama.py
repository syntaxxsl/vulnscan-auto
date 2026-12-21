# -*- coding: utf-8 -*-
"""Rapor biçimlendirme: JSON, CSV, HTML."""
from __future__ import annotations

import csv
import html
import io
import json
import time

KOLONLAR = ["id", "tarama_id", "hedef", "url", "modul", "kategori", "tip", "bulgu", "kanit", "onem", "zaman"]

ONEM_RENK = {
    "kritik": "#f85149",
    "yuksek": "#ff9e64",
    "orta": "#e3b341",
    "dusuk": "#58a6ff",
    "bilgi": "#8b949e",
}


def rapor_json(satirlar, tarama=None) -> str:
    veri = {
        "olusturma": time.strftime("%Y-%m-%d %H:%M:%S"),
        "tarama": tarama,
        "bulgular": satirlar,
    }
    return json.dumps(veri, ensure_ascii=False, indent=2)


def rapor_csv(satirlar) -> str:
    cikti = io.StringIO()
    yazici = csv.DictWriter(cikti, fieldnames=KOLONLAR, extrasaction="ignore", restval="")
    yazici.writeheader()
    for satir in satirlar:
        yazici.writerow({k: ("" if satir.get(k) is None else satir.get(k)) for k in KOLONLAR})
    return cikti.getvalue()


def rapor_html(satirlar, baslik="Tarama Raporu") -> str:
    satir_html = []
    for s in satirlar:
        onem = s.get("onem") or "bilgi"
        renk = ONEM_RENK.get(onem, "#8b949e")
        satir_html.append(
            "<tr>"
            f"<td>{html.escape(str(s.get('zaman') or ''))}</td>"
            f"<td>{html.escape(str(s.get('hedef') or ''))}</td>"
            f"<td>{html.escape(str(s.get('modul') or ''))}</td>"
            f"<td><span class='rozet' style='color:{renk};border-color:{renk}'>{html.escape(onem)}</span></td>"
            f"<td>{html.escape(str(s.get('bulgu') or ''))}</td>"
            f"<td class='kanit'>{html.escape(str(s.get('kanit') or ''))}</td>"
            "</tr>"
        )
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>{html.escape(baslik)}</title>
<style>
body{{background:#0d1117;color:#c9d1d9;font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px}}
h1{{font-size:20px}} table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border-bottom:1px solid #30363d;padding:8px;text-align:left;vertical-align:top}}
th{{color:#8b949e}} .rozet{{border:1px solid;border-radius:4px;padding:1px 6px;font-size:11px}}
.kanit{{max-width:420px;white-space:pre-wrap;word-break:break-word;color:#8b949e}}
</style></head><body>
<h1>{html.escape(baslik)}</h1>
<p>Oluşturma: {html.escape(time.strftime('%Y-%m-%d %H:%M:%S'))} &middot; Kayıt: {len(satirlar)}</p>
<table><thead><tr><th>Zaman</th><th>Hedef</th><th>Modül</th><th>Önem</th><th>Bulgu</th><th>Kanıt</th></tr></thead>
<tbody>{''.join(satir_html)}</tbody></table>
</body></html>"""
