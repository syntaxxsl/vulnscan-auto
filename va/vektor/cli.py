# -*- coding: utf-8 -*-
"""Vektör komut satırı istemcisi (stdlib; sunucu API'sini kullanır).

Örnek:
    python -m vektor.cli --sunucu http://127.0.0.1:8000 --anahtar vk_... moduller
    python -m vektor.cli --sunucu http://127.0.0.1:8000 --eposta admin@vektor.local --sifre '...' tara <hedef_id> --izle
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


class IstekHatasi(RuntimeError):
    pass


class Istemci:
    def __init__(self, sunucu: str, anahtar: str = "", eposta: str = "", sifre: str = ""):
        self.sunucu = sunucu.rstrip("/")
        self.anahtar = anahtar
        self.token = ""
        if eposta and sifre and not anahtar:
            yanit = self.istek("POST", "/api/auth/login", {"email": eposta, "password": sifre})
            self.token = yanit.get("access_token", "")

    def istek(self, yontem: str, yol: str, govde=None, ham: bool = False):
        veri = None
        basliklar = {"User-Agent": "Vektor-CLI/1.0", "Accept": "application/json, */*"}
        if govde is not None:
            veri = json.dumps(govde).encode("utf-8")
            basliklar["Content-Type"] = "application/json"
        if self.anahtar:
            basliklar["X-API-Key"] = self.anahtar
        elif self.token:
            basliklar["Authorization"] = f"Bearer {self.token}"
        istek = urllib.request.Request(self.sunucu + yol, data=veri, headers=basliklar, method=yontem)
        try:
            with urllib.request.urlopen(istek, timeout=90) as yanit:
                icerik = yanit.read()
                if ham:
                    return icerik, dict(yanit.headers)
                return json.loads(icerik.decode("utf-8")) if icerik else {}
        except urllib.error.HTTPError as hata:
            ayrinti = hata.read().decode("utf-8", errors="replace")
            try:
                ayrinti = json.loads(ayrinti).get("detail", ayrinti)
            except Exception:
                pass
            raise IstekHatasi(f"HTTP {hata.code}: {ayrinti}")
        except urllib.error.URLError as hata:
            raise IstekHatasi(f"Sunucuya ulaşılamadı: {hata.reason}")


def _yazdir(veri):
    print(json.dumps(veri, ensure_ascii=False, indent=2, default=str))


def komut_saglik(istemci, _args):
    _yazdir(istemci.istek("GET", "/health"))


def komut_moduller(istemci, _args):
    for modul in istemci.istek("GET", "/api/modules")["moduller"]:
        tur = "pasif" if modul.get("pasif") else "standart"
        print(f"{modul['ad']:<12} {modul['baslik']} [{modul.get('kategori', 'genel')}, {tur}, öncelik {modul['oncelik']}]")


def komut_hedefler(istemci, _args):
    yanit = istemci.istek("GET", "/api/targets")
    for hedef in yanit.get("hedefler", yanit.get("hedefler", [])):
        print(f"{hedef['id']}  {hedef['type']:<7} {hedef['value']}")
    if not yanit.get("hedefler"):
        print("Hedef yok.")


def komut_tara(istemci, args):
    govde = {"target_id": args.hedef_id, "mode": args.mod}
    if args.moduller:
        govde["modules"] = [m.strip() for m in args.moduller.split(",") if m.strip()]
    tarama = istemci.istek("POST", "/api/scans", govde)
    print(f"Tarama başlatıldı: {tarama['id']}")
    if not args.izle:
        return
    while True:
        detay = istemci.istek("GET", f"/api/scans/{tarama['id']}")
        if detay["status"] not in ("pending", "running"):
            break
        time.sleep(1.0)
    print(f"Durum: {detay['status']} — {len(detay.get('bulgular', []))} bulgu")
    for bulgu in detay.get("bulgular", []):
        print(f"  [{bulgu['severity']}] {bulgu['title']} ({bulgu['module']})")


def komut_tarama(istemci, args):
    _yazdir(istemci.istek("GET", f"/api/scans/{args.tarama_id}"))


def komut_bulgular(istemci, args):
    sorgu = []
    if args.onem:
        sorgu.append(f"severity={args.onem}")
    if args.durum:
        sorgu.append(f"status={args.durum}")
    if args.tarama:
        sorgu.append(f"scan_id={args.tarama}")
    sorgu.append(f"limit={args.sinir}")
    yanit = istemci.istek("GET", "/api/findings?" + "&".join(sorgu))
    print(f"{yanit['toplam']} bulgu")
    for bulgu in yanit["bulgular"]:
        print(f"{bulgu['id']}  [{bulgu['severity']:<8}] [{bulgu['status']:<14}] {bulgu['title']} — {bulgu['hedef']}")


def komut_rapor(istemci, args):
    rapor = istemci.istek("POST", "/api/reports", {"scan_id": args.tarama_id, "format": args.bicim})
    icerik, _basliklar = istemci.istek("GET", f"/api/reports/{rapor['id']}/download", ham=True)
    cikti = args.cikti or f"vektor-rapor-{args.tarama_id[:8]}.{args.bicim}"
    with open(cikti, "wb") as dosya:
        dosya.write(icerik)
    print(f"Rapor yazıldı: {cikti} ({len(icerik)} bayt, sha256 {rapor['hash'][:16]}…)")


def komut_denetim(istemci, args):
    yanit = istemci.istek("GET", f"/api/admin/audit-logs?limit={args.sinir}")
    for kayit in yanit["kayitlar"]:
        print(f"{kayit['created_at']}  {kayit['action']:<22} {kayit.get('entity_type', '')} {kayit.get('entity_id', '')}")


def main(argv=None):
    ortak = argparse.ArgumentParser(add_help=False)
    ortak.add_argument("--sunucu", default=os.environ.get("VEKTOR_URL", "http://127.0.0.1:8000"), help="Sunucu adresi")
    ortak.add_argument("--anahtar", default=os.environ.get("VEKTOR_API_KEY", ""), help="API anahtarı (vk_...)")
    ortak.add_argument("--eposta", default=os.environ.get("VEKTOR_EMAIL", ""), help="Giriş e-postası")
    ortak.add_argument("--sifre", default=os.environ.get("VEKTOR_PASSWORD", ""), help="Giriş şifresi")

    parser = argparse.ArgumentParser(prog="vektor", description="Vektör komut satırı istemcisi")
    parser.add_argument("--sunucu", default=os.environ.get("VEKTOR_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--anahtar", default=os.environ.get("VEKTOR_API_KEY", ""))
    parser.add_argument("--eposta", default=os.environ.get("VEKTOR_EMAIL", ""))
    parser.add_argument("--sifre", default=os.environ.get("VEKTOR_PASSWORD", ""))
    alt = parser.add_subparsers(dest="komut", required=True)

    p = alt.add_parser("saglik", help="Sunucu sağlığı")
    p.set_defaults(islev=komut_saglik)
    p = alt.add_parser("moduller", help="Modülleri listele")
    p.set_defaults(islev=komut_moduller)
    p = alt.add_parser("hedefler", help="Hedefleri listele")
    p.set_defaults(islev=komut_hedefler)
    p = alt.add_parser("tara", help="Hedef için tarama başlat")
    p.add_argument("hedef_id")
    p.add_argument("--mod", choices=["passive", "standard"], default="standard")
    p.add_argument("--moduller", default="", help="Virgülle modül listesi (ör. dns,tls,headers)")
    p.add_argument("--izle", action="store_true", help="Tarama bitene kadar bekle")
    p.set_defaults(islev=komut_tara)
    p = alt.add_parser("tarama", help="Tarama detayını göster")
    p.add_argument("tarama_id")
    p.set_defaults(islev=komut_tarama)
    p = alt.add_parser("bulgular", help="Bulguları listele")
    p.add_argument("--onem", choices=["critical", "high", "medium", "low", "info"])
    p.add_argument("--durum")
    p.add_argument("--tarama")
    p.add_argument("--sinir", type=int, default=50)
    p.set_defaults(islev=komut_bulgular)
    p = alt.add_parser("rapor", help="Rapor üret ve indir")
    p.add_argument("tarama_id")
    p.add_argument("--bicim", choices=["html", "json", "csv", "md", "pdf"], default="html")
    p.add_argument("--cikti", default="")
    p.set_defaults(islev=komut_rapor)
    p = alt.add_parser("denetim", help="Denetim kayıtlarını listele")
    p.add_argument("--sinir", type=int, default=20)
    p.set_defaults(islev=komut_denetim)

    args = parser.parse_args(argv)
    istemci = Istemci(args.sunucu, args.anahtar, args.eposta, args.sifre)
    try:
        args.islev(istemci, args)
    except IstekHatasi as hata:
        print(f"Hata: {hata}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
