# -*- coding: utf-8 -*-
"""Mevcut webshell dosyası tespiti (zararsız): yalnızca GET ile bilinen dosya adlarını arar.

Hedefe dosya yüklemez, komut çalıştırmaz, parametre göndermez. Yalnızca yaygın
webshell dosya adlarına GET isteği atar ve yanıt gövdesinde webshell imzası arar.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

MODUL_ADI = "webshell"
BASLIK = "Mevcut webshell dosyası tespiti (zararsız)"
KATEGORI = "web"
ONCELIK = 45
PASIF = False
KAPSAM_GEREKLI = True
ACIKLAMA = ("Hedefte bırakılmış olabilecek bilinen webshell dosya adlarını yalnızca GET ile dener; "
            "yanıt gövdesinde webshell imzası arar. Dosya yüklemez, komut çalıştırmaz, veri toplamaz.")

# Denenen yollar (yalnızca GET; dosya yükleme veya parametre denemesi yok).
ADAYLAR = (
    "shell.php", "cmd.php", "webshell.php", "web-shell.php", "php-shell.php", "c99.php",
    "r57.php", "wso.php", "b374k.php", "up.php", "upload.php", "filemanager.php",
    "shell.aspx", "cmd.aspx", "shell.jsp", "cmd.jsp",
)

# (etiket, imza) — yalnızca gövde içinde aranır, içerik dışarıya aktarılmaz.
IMZALAR = (
    ("PHP eval tabanlı kabuk", re.compile(r"\beval\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b", re.I)),
    ("PHP komut çalıştırma kabuğu", re.compile(
        r"\b(?:shell_exec|passthru|system|exec|popen|proc_open)\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE)\b", re.I)),
    ("PHP assert kabuğu", re.compile(r"\bassert\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE)\b", re.I)),
    ("PHP base64 kabuğu", re.compile(r"\bbase64_decode\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE)\b", re.I)),
    ("Bilinen webshell imzası", re.compile(
        r"c99shell|r57shell|FilesMan|<title>\s*(?:WSO|b374k)|shell_exec\s*\(\s*\$_|WSO\s+\d\.\d", re.I)),
    ("ASP/JSP komut kabuğu", re.compile(
        r"Request\.Item\[|eval\s*\(\s*Request|Runtime\.getRuntime\(\)\.exec|Process\.Start\s*\(", re.I)),
)

ISTEK_SINIRI = len(ADAYLAR)
ZAMAN_ASIMI = 8


def _taban(hedef: str) -> str:
    parca = urlsplit(hedef)
    koken = f"{parca.scheme}://{parca.netloc}"
    yol = parca.path or "/"
    if not yol.endswith("/"):
        yol = yol.rsplit("/", 1)[0] + "/"
    return koken + yol


async def calistir(hedef, ctx):
    taban = _taban(hedef)
    istek = 0
    for aday in ADAYLAR[:ISTEK_SINIRI]:
        url = taban + aday
        try:
            yanit = await ctx.getir(url, timeout=ZAMAN_ASIMI)
        except Exception:
            istek += 1
            continue
        istek += 1
        if yanit.durum != 200 or not yanit.metin:
            continue
        metin = yanit.metin[:80_000]
        for etiket, imza in IMZALAR:
            if not imza.search(metin):
                continue
            ctx.bulgu(
                f"Olası webshell dosyası: /{aday}",
                aciklama=("Hedefte bilinen bir webshell dosya adı 200 yanıtı verdi ve yanıt gövdesi "
                          "webshell kod kalıbı içeriyor. Bu bulgu, sunucuya bırakılmış bir arka kapıya "
                          "işaret edebilir. Dosya çalıştırılmadı; içerik doğrulanmadı."),
                kanit=(f"url={url}; durum={yanit.durum}; içerik türü={yanit.baslik('content-type', '?')}; "
                       f"eşleşen imza={etiket}; yanıt boyutu={len(yanit.ham)} bayt"),
                onem="high",
                cozum=("Dosyayı sunucudan kaldırın, erişim günlüklerini inceleyin, web uygulaması ve "
                       "sunucu yazılımlarını güncelleyin, dosya bütünlüğünü denetleyin ve şüpheli hesapların "
                       "parolalarını değiştirin."),
                cwe="CWE-506",
                owasp="A08:2021 - Software and Data Integrity Failures",
                mitre="T1505.003 - Web Shell",
                url=url,
            )
            break
