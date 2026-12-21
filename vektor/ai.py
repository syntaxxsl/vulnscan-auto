# -*- coding: utf-8 -*-
"""AI analisti: isteğe bağlı OpenAI uyumlu uç nokta + yerel kural tabanlı analiz."""
from __future__ import annotations

import aiohttp

from .rapor import ONEM_AD

ETKI_METNI = {
    "critical": "Kritik: doğrulanırsa sistemin gizliliği, bütünlüğü veya erişilebilirliği doğrudan etkilenebilir; ilk sırada ele alınmalı.",
    "high": "Yüksek: yetkisiz erişim veya veri açığa çıkmasına yol açabilir; kısa sürede düzeltilmeli.",
    "medium": "Orta: tek başına sınırlı etkili olabilir, ancak başka bulgularla birleşince risk büyür.",
    "low": "Düşük: saldırı yüzeyini veya bilgi sızıntısını artıran küçük bir yapılandırma sorunu.",
    "info": "Bilgi: doğrudan risk taşımaz; envanter ve sonraki incelemeler için kayıt altına alınmıştır.",
}

ONEM_ADIM = {
    "critical": "SLA süresi içinde (genellikle 24 saat) düzeltin; düzeltme tamamlanana kadar telafi edici önlem uygulayın.",
    "high": "Öncelikli düzeltme listesine alın; 72 saat içinde kapatmayı hedefleyin.",
    "medium": "Planlı bakım penceresinde düzeltin; riski kabul ediyorsanız gerekçesini yorumlara yazın.",
    "low": "Sonraki bakım sürümünde düzeltin.",
    "info": "Ek işlem gerekmez; rapor ve envanter için kayıtlı tutun.",
}


def _kanit_ozeti(kanitlar, sinir: int = 2500) -> str:
    parcalar = []
    toplam = 0
    for kanit in kanitlar or []:
        metin = ""
        veri = getattr(kanit, "data", kanit if isinstance(kanit, dict) else None)
        if isinstance(veri, dict):
            metin = str(veri.get("kanit") or veri.get("not") or veri.get("baslik") or "")
        elif veri:
            metin = str(veri)
        if not metin and getattr(kanit, "manual_note", ""):
            metin = str(kanit.manual_note)
        if not metin:
            continue
        metin = metin.strip()
        if not metin:
            continue
        parca = metin[: max(0, sinir - toplam)]
        parcalar.append(parca)
        toplam += len(parca)
        if toplam >= sinir:
            break
    return "\n---\n".join(parcalar)[:sinir]


def yerel_analiz(finding, kanitlar=None) -> str:
    onem = finding.severity if finding.severity in ONEM_AD else "info"
    satirlar = [
        f"Bulgu: {finding.title}",
        f"Önem: {ONEM_AD.get(onem, onem)} | Modül: {finding.module} | Hedef: {finding.hedef}",
    ]
    etiketler = []
    if finding.cvss_score is not None:
        etiketler.append(f"CVSS {finding.cvss_score}")
    if finding.cwe:
        etiketler.append(finding.cwe)
    if finding.owasp:
        etiketler.append(finding.owasp)
    if finding.mitre:
        etiketler.append(finding.mitre)
    if etiketler:
        satirlar.append("Sınıflandırma: " + ", ".join(etiketler))
    satirlar += [
        "",
        "Etki: " + ETKI_METNI.get(onem, ETKI_METNI["info"]),
    ]
    if finding.description:
        satirlar += ["", "Açıklama: " + finding.description.strip()]
    ozet = _kanit_ozeti(kanitlar, 800)
    if ozet:
        satirlar += ["", "Kanıt özeti:", ozet]
    satirlar += ["", "Önerilen adımlar:"]
    adim_no = 1
    if finding.remediation:
        satirlar.append(f"{adim_no}. {finding.remediation.strip()}")
        adim_no += 1
    satirlar.append(f"{adim_no}. {ONEM_ADIM.get(onem, ONEM_ADIM['info'])}")
    adim_no += 1
    satirlar.append(f"{adim_no}. Düzeltme sonrası bulgunun durumunu güncelleyin ve retest başlatın.")
    adim_no += 1
    satirlar.append(f"{adim_no}. Aynı modülle zamanlanmış tarama ekleyerek tekrar oluşmadığını doğrulayın.")
    satirlar += ["", "Not: Bu analiz yerel kurallarla üretildi (AI servisi tanımlı değil)."]
    return "\n".join(satirlar)
