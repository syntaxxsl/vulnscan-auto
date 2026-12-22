# Vektör eklentileri

Bu klasördeki `.py` dosyaları açılışta modül olarak yüklenir. Varsayılan konum `eklentiler/`; değiştirmek için `VEKTOR_PLUGIN_DIR` kullanın.

## Yeni eklenti

`ornek_robots.py` dosyasını kopyalayın ve şunları tanımlayın:

- `MODUL_ADI` (zorunlu): modülün kısa adı; panelde ve profillerde bu ad görünür.
- `BASLIK`, `KATEGORI`, `ONCELIK` (0-1000), `PASIF` (true ise yalnız pasif modda çalışır), `KAPSAM_GEREKLI` (true ise kapsam/SSRF denetimi ister), `ACIKLAMA`.
- `async def calistir(hedef, ctx)`: bulguları `ctx.bulgu(...)` ile ekleyin; HTTP için `ctx.getir(url)` / `ctx.istek(...)`, TCP için `await ctx.baglan(port)` kullanın.

Kurallar:

- Yükleme sırasında hata olursa eklenti atlanır ve günlüğe yazılır; diğer modüller çalışmaya devam eder.
- Yalnızca yetkili testlerde kullanılabilecek standart denetimler yazın; sömürü, kalıcılık, veri sızdırma veya hizmet dışı bırakma kodu eklemeyin.
- Modül başına zaman aşımı ve eşzamanlılık sınırı motor tarafından uygulanır.
- Eklentiler `built-in` modüller gibi panelden açılıp kapatılabilir ve öncelik atanabilir.
