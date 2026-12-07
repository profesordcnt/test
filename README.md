# Nova IPTV Platform 3.1

Kendi sunucunuzda çalıştırabileceğiniz Node.js tabanlı Web IPTV platformu.

## Özellikler

- Node.js 20+ / Express
- better-sqlite3: otomatik `data/iptv.db`, WAL ve foreign keys
- İlk kayıt olan kullanıcı otomatik admin ve onaylıdır; sonraki kayıtlar admin onayı bekler
- bcrypt parola hashleme, JWT oturumları ve token-version ile oturum iptali
- M3U URL import ve güncelleme; kanal ID/favori eşleşmelerini mümkün olduğunca korur
- M3U tvg-id / tvg-logo / group-title ayrıştırma
- XMLTV EPG içe aktarma, şu anki ve sıradaki programlar
- Kullanıcı bazlı favoriler ve izleme geçmişi
- Admin: kullanıcı onaylama, devre dışı bırakma/silme, kanal düzenleme/silme, istatistikler ve audit log
- HLS.js oynatıcı, kalite seçimi, hata kurtarma
- M3U8 alt manifest, EXT-X-KEY / MAP URI ve segment proxy rewrite
- SSRF kontrolleri, özel IP engeli, yönlendirme kontrolü, boyut ve istek limitleri

## 3.1 — Akıllı oynatıcı ve engel aşma

**Görüntü**
- Tam ekranda siyah kenarlar giderildi: *Otomatik* mod, ekrana yakın oranlı videoyu doldurur, geniş farklarda kenarları **ortam ışığıyla** (videodan türetilen bulanık arka plan) kapatır. Elle: Sığdır / Doldur / Uzat / Ortam ışığı (kısayol: `V`).
- **Cihaza göre otomatik kalite**: çözünürlük oynatıcı/ekran boyutuna ve piksel yoğunluğuna uyar, tam ekrana geçince yükselir. İsteğe bağlı tavan (1080/720/480/360p) ve "veri tasarrufu" tarayıcılarında 480p başlangıç.
- Mini oynatıcı (listeyi kaydırınca köşede devam eder), uyku zamanlayıcı, oynatma hızı (VOD), parlaklık/kontrast/doygunluk, hızlı kanal listesi (`G`, tam ekranda da), son kanala dönüş (`Backspace`), ekranı uyanık tutma, medya tuşları/kilit ekranı kontrolleri (Media Session), mobilde tam ekranda yatay kilit.

**Proxy ve engel aşma** (Yönetim → Proxy & engel aşma)
- Engellenen isteklerde (403/401/429/zaman aşımı…) sistem sırayla farklı **User-Agent** (VLC, ExoPlayer, Kodi, IPTV Smarters, okhttp…), **Referer**, **IPv4** ve tanımlıysa **proxy** profillerini dener; çalışanı host için öğrenir ve sonraki tüm istekler (manifest, segment, liste) o profille gider. Çerezler de taşınır.
- **Proxy**: kapalı / tüm istekler / yalnızca seçili host'lar (`*.alanadi.com` desteklenir), panelden canlı ayarlanır (HTTP/HTTPS proxy, kullanıcı:şifre destekli).
- **Bağlantı tanı**: bir adresi tüm profillerle dener, hangisinin çalıştığını tablo olarak gösterir; çalışanı sabitleyebilirsiniz.
- Engel sayfaları (HTML döndüren) ve HTTP hataları artık açıklayıcı mesajla gösterilir.
- Sınırlar: TLS parmak izi / captcha koruması ve hesap-abonelik kısıtlamaları aşılamaz; IP tabanlı engelde çözüm farklı bir çıkış IP'si (proxy veya uygulamayı o IP'nin olduğu makinede çalıştırmak) olur.

## 3.0 — Büyük güncelleme

**Oynatıcı ve formatlar**
- **MPEG-DASH (.mpd)** desteği (dash.js): BaseURL / SegmentTemplate / mutlak adresler proxy üzerinden yönlendirilir; **ClearKey** ve **Widevine** (lisans sunucusu proxy'lenir) DRM.
- **MPEG-TS / FLV canlı akış** (mpegts.js) ve **doğrudan dosya** (mp4/mkv/webm, Range destekli).
- Yayın türü otomatik algılanır (uzantı + içerik koklama); kanal başına elle seçilebilir. Oynatıcı içinden motor değiştirilebilir.
- Kalite, ses, altyazı seçimi; yayın istatistikleri (I), PiP, sinema modu, ses/klavye kısayolları, rakamla kanal numarasına geçiş, otomatik yeniden bağlanma.
- Oynatıcı kütüphaneleri npm'den yerel sunulur (CDN yok).

**Proxy**
- Segment önbelleği + eşzamanlı isteklerin birleştirilmesi (aynı kanalı çok kişi izlerse upstream'e tek istek).
- Kanal başına **User-Agent / Referer** (`#EXTVLCOPT`, `#EXTHTTP`, `#KODIPROP`, `url|User-Agent=…` biçimleri M3U'dan otomatik okunur).
- Hata ayrıntısı (DNS / zaman aşımı / reddedildi), otomatik yeniden deneme, canlı akışlarda istemci kapanınca upstream'in kapanması.
- `UPSTREAM_PROXY` ile tüm çıkışı bir HTTP proxy'den geçirme; kullanıcı başına eşzamanlı kanal sınırı.

**Yeni arayüz**
- Yeniden tasarlanmış koyu premium tema; açık tema ve 5 vurgu rengi. Ana sayfada raflar (devam et, favoriler, kategoriler), kart/liste görünümü, program ilerleme çubuğu, mobil uyumlu.
- **Ayrı yönetim paneli (`/admin.html`)**: genel bakış, canlı izleyiciler ve proxy istatistikleri, kaynaklar (M3U adres / **dosya yükleme** / yapıştırma, birleştirme, dışa aktarma, EPG), kanal yönetimi (sayfalama, toplu işlem, yeni kanal, DRM/başlık alanları, tek tuşla test), **kanal sağlık taraması**, kullanıcı yönetimi (onay, yetki, şifre sıfırlama, oturum kapatma), ayarlar (üyelik modu, site adı, duyuru) ve günlükler.

## Güncelleme
Eski sürümün üzerine kurabilirsiniz: veritabanı (`data/iptv.db`) otomatik yükseltilir. `npm install` çalıştırmayı unutmayın (yeni bağımlılıklar: hls.js, dashjs, mpegts.js, undici).

> **Not:** Yayın sağlayıcısı sunucunuzun IP'sini engelliyorsa (zaman aşımı hatası) listeyi yönetim panelinden **dosya olarak** yükleyebilir, yayınlar için `UPSTREAM_PROXY` kullanabilirsiniz.

## Kurulum

Node.js 20 veya üzeri gereklidir.

```bash
unzip Nova-IPTV-Platform.zip
cd Nova-IPTV-Platform
npm install
cp .env.example .env
```

`.env` içindeki `JWT_SECRET` değerini güçlü ve rastgele en az 32 karakterlik bir değerle değiştirin.

Linux üzerinde örnek secret üretimi:

```bash
openssl rand -hex 48
```

Başlatın:

```bash
npm start
```

Tarayıcı:

```text
http://SUNUCU_IP:3000/login.html
```

İlk hesap admin olur. Admin giriş yaptıktan sonra M3U URL ile ilk kurulumu tamamlar. Sonraki üyelikler onay bekler.

## EPG

Admin panelindeki XMLTV alanına XMLTV dosyanızın HTTP/HTTPS URL'sini girin. Programların kanallarla eşleşmesi için M3U içindeki `tvg-id` alanlarının XMLTV `channel id` değerleriyle eşleşmesi önerilir. Eşleşme bulunamazsa kanal adıyla da eşleştirme denenir.

## Reverse Proxy güvenliği

- Kanal API yanıtları kaynak yayın URL'sini içermez.
- `/api/stream/:id` ve `/api/proxy/:assetId` kimlik doğrulaması ister.
- Manifest içindeki alt kaynaklar, KEY ve MAP URI'leri geçici proxy kimliklerine dönüştürülür.
- Proxy kimlikleri kullanıcıya ve kanala bağlıdır ve süre sonunda bellekten temizlenir.
- Özel/yerel IP'ler ve localhost engellenir. İhtiyaç halinde `UPSTREAM_HOST_ALLOWLIST` ile yayın sunucularını sınırlandırın.

**Önemli:** Proxy URL'leri tarayıcının Network panelinde görülebilir; ancak kaynak upstream URL'leri frontend'e gönderilmez. Yetkili izleyicinin proxy trafiğini görmesini tamamen engellemek mümkün değildir.

## Üretim ortamı önerileri

1. Nginx/Caddy arkasında HTTPS kullanın.
2. Yayın sağlayıcı hostname'lerini `UPSTREAM_HOST_ALLOWLIST` içine yazın.
3. `.env`, `data/iptv.db` ve yedeklerini web kök dizini dışında koruyun.
4. Sunucuda güvenlik duvarı kullanın; yönetim panelini mümkünse VPN/IP allowlist arkasında tutun.
5. Düzenli veritabanı yedeği alın. WAL kullanıldığı için canlı yedeklemede SQLite online backup API tercih edin.
6. Çoklu sunucu/cluster kullanımında proxy asset deposu bellek yerine ortak Redis gibi bir depoya taşınmalıdır.

## Kontrol

```bash
npm run check
```

Gerçek yayın sağlayıcısıyla oynatma, EPG eşleşmesi, ağ koşulları ve ters proxy/HTTPS testi kurulum ortamında ayrıca yapılmalıdır. Yayın sağlayıcısının erişim ve kullanım koşullarına uyun.
