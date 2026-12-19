# Store listing copy

Text and answers to paste into the Chrome Web Store and addons.mozilla.org (AMO)
dashboards. [PUBLISHING.md](PUBLISHING.md) says where each part goes.

## Name

PhishNet Detector

## Short description

Chrome Web Store summary, at most 132 characters. The store reads it from the manifest's
`description` (`extDescription` in `_locales/*/messages.json`), so it can't be typed
into the dashboard. Change it there if you want different wording.

> Checks the page you're on with your own PhishNet Detector API (phishnet serve) and shows its phishing risk score.

(113 characters. Turkish, from `_locales/tr/messages.json`, is 119 characters.)

## AMO summary

At most 250 characters. AMO fills it in from the manifest too, but you can edit it on
the listing.

> One-click phishing check for the page you're on, scored by your own self-hosted PhishNet Detector server. Shows the risk level, a 0-100 score, and the reasons. No tracking: the page address goes only to the server you configure.

(228 characters.)

## Full description

For both stores. Plain text, so it can be pasted as is (AMO also accepts it).

```text
PhishNet Detector checks the page you're on for signs of phishing, using your own PhishNet Detector server, and shows the result in a toolbar popup.

Click the PhishNet icon on any web page to see:
• the risk level (LOW, MEDIUM, or HIGH) and a 0-100 score
• a short recommendation on what to do
• the domain's age, when your server looked it up
• the signals behind the score, such as look-alike brand names, open-redirect links, raw IP addresses, missing or invalid TLS certificates, and newly registered domains

HOW IT WORKS
The extension is the browser front end for PhishNet Detector, an open-source phishing detection tool you run yourself (https://github.com/Deipedra34/PhishNet-Detector). Start its REST API with "phishnet serve" or the Docker image, paste the API key it prints into the extension's settings, and you're ready. By default the extension talks to http://localhost:8080. You can point it at any other address, such as a server on your network or behind a reverse proxy.

YOUR DATA STAYS WITH YOU
• Pages are checked only when you click the icon. Nothing runs in the background, and the extension doesn't watch your browsing.
• When you click, the address of that one page is sent to the PhishNet server you configured, and nowhere else.
• No analytics, no tracking, no ads, and no data sent to the developer or any third party.
• The extension stores only its settings (server address, API key, language) in your browser. Any scan history is kept by your own PhishNet server, which you control.

Requires a running PhishNet Detector server (version 2.9.0 or newer recommended). English and Turkish.

Privacy policy: https://github.com/Deipedra34/PhishNet-Detector/blob/main/browser-extension/PRIVACY.md
```

## Features

- One-click check of the current page, scored 0-100 with a LOW / MEDIUM / HIGH level
- Explains the score: the matched signals with their evidence, and the domain's age
- Works with your own self-hosted PhishNet Detector API, local or remote
- API key support, with a built-in connection test
- No background activity, no tracking, no third-party services
- English and Turkish, following the browser's language or picked in settings
- One code base for Chrome, Edge, and Firefox (Manifest V3)

## Category

- Chrome Web Store: **Privacy & Security** (the store's category for phishing
  protection). Second choice: Tools.
- AMO: **Privacy & Security**.

## Data flow disclosure

Use this wherever a store asks what the extension does with data.

The extension processes one piece of browsing data: the address (URL) of the tab you
click the PhishNet icon on. It sends that address, with your API key in the
`X-API-Key` header, to the PhishNet Detector API address set in its options. You run
that server yourself, and by default it's `http://localhost:8080` on your own computer.
The extension makes no other network requests. It has no analytics, crash reporting,
or telemetry, and it sends nothing to the developer or any third party. It keeps only
its settings in the browser's local extension storage. The full policy is in
[PRIVACY.md](PRIVACY.md).

## Chrome Web Store: Privacy practices tab

**Single purpose**

> Checks the web page in the current tab for phishing by sending its address to the user's own PhishNet Detector server, and shows the risk score it returns.

**Permission justifications**

| Field | Justification |
| --- | --- |
| `activeTab` | Reads the address of the current tab when the user clicks the toolbar icon, so that page can be checked. Gives no access to other tabs or to page content. |
| `storage` | Saves the extension's settings (the PhishNet server address, its API key, and the interface language) in local extension storage. |
| Host permissions | `http://localhost/*` and `http://127.0.0.1/*` let the extension call a PhishNet server running on the user's own computer, the default setup. The optional `http://*/*` and `https://*/*` are not granted at install: when the user saves a server address on another host, the browser asks for access to that single host. The pattern can't be narrower because the address of each user's server isn't known in advance. |
| Remote code | No, I am not using remote code. All JavaScript is in the package. |

**Data usage**

- Tick **Web history**: the address of the page the user checks is sent to the
  user's own PhishNet server.
- Tick **Authentication information**: the user's API key for their own server is
  stored locally and sent to that server with each check. It's not collected by the
  developer, but ticking it is the transparent choice because it leaves the device.
- Leave the other categories unticked.
- Certify all three statements: data isn't sold to third parties, isn't used or
  transferred for purposes unrelated to the single purpose, and isn't used to
  determine creditworthiness or for lending.

**Privacy policy URL**

https://github.com/Deipedra34/PhishNet-Detector/blob/main/browser-extension/PRIVACY.md

## AMO: data collection

The manifest declares `browsingActivity` under
`browser_specific_settings.gecko.data_collection_permissions` as required: Firefox
shows it at install, and AMO lists it on the add-on page. Nothing needs to be typed in
for it. If AMO asks whether the add-on uses remote code or needs its source code
reviewed: it does neither. The package is the unminified source, with no build step.

## Test instructions for reviewers

Both stores have a field for notes to the reviewer. The extension needs a running
PhishNet server, so give them one way to get it:

```text
This extension needs a PhishNet Detector server, which is open source:
https://github.com/Deipedra34/PhishNet-Detector

1. Start one with Docker:
   docker run --rm -p 8080:8080 ghcr.io/deipedra34/phishnet-detector serve --port 8080
   It prints an API key on first start.
2. Open the extension's options, paste the key into "API key", click "Test connection",
   then "Save". The default address, http://localhost:8080, is already filled in.
3. Open any web page and click the PhishNet toolbar icon. The popup shows the risk
   level, score, and reasons.

Without a server, the popup shows "Can't reach PhishNet API at http://localhost:8080",
which is the expected message.
```

## Screenshots

In `store-assets/screenshots/`, 1280x800, in this order:

1. `1-popup-high-risk-1280x800.png`: "A HIGH risk result, with the reasons behind the score"
2. `2-popup-low-risk-1280x800.png`: "A LOW risk result for a long-established domain"
3. `3-settings-1280x800.png`: "Point the extension at your own PhishNet server and test the connection"

## Promotional images (Chrome Web Store)

In `store-assets/chrome/`:

| File | Size | Dashboard field |
| --- | --- | --- |
| `store-icon-128.png` | 128x128 | Store icon |
| `small-promo-440x280.png` | 440x280 | Small promo tile |
| `marquee-1400x560.png` | 1400x560 | Marquee promo tile |
| `large-promo-920x680.png` | 920x680 | Large promo tile, if your dashboard still offers it |

## Turkish listing (Türkçe)

Both stores let you add a translated listing. The extension's interface is in Turkish
too, so it's worth adding. The Chrome Web Store summary comes from
`_locales/tr/messages.json`; the rest goes into the Turkish listing fields.

**AMO summary** (at most 250 characters)

> Bulunduğunuz sayfayı tek tıkla, kendi kurduğunuz PhishNet Detector sunucusuyla oltalama (phishing) açısından kontrol eder. Risk seviyesini, 0-100 puanı ve nedenlerini gösterir. İzleme yok: sayfa adresi yalnızca ayarladığınız sunucuya gider.

**Full description**

```text
PhishNet Detector, bulunduğunuz sayfayı kendi PhishNet Detector sunucunuzla oltalama (phishing) belirtilerine karşı kontrol eder ve sonucu araç çubuğundaki pencerede gösterir.

Herhangi bir web sayfasında PhishNet simgesine tıklayın ve şunları görün:
• risk seviyesi (DÜŞÜK, ORTA veya YÜKSEK) ve 0-100 arası puan
• ne yapmanız gerektiğine dair kısa bir öneri
• sunucunuz sorguladıysa alan adının yaşı
• puanın nedenleri: marka adlarını taklit eden alan adları, açık yönlendirme bağlantıları, ham IP adresleri, eksik veya geçersiz TLS sertifikaları, yeni kaydedilmiş alan adları gibi

NASIL ÇALIŞIR
Eklenti, kendi çalıştırdığınız açık kaynaklı oltalama tespit aracı PhishNet Detector'ın tarayıcı arayüzüdür (https://github.com/Deipedra34/PhishNet-Detector). REST API'sini "phishnet serve" komutuyla ya da Docker imajıyla başlatın, yazdırdığı API anahtarını eklentinin ayarlarına yapıştırın; hepsi bu. Eklenti varsayılan olarak http://localhost:8080 adresine bağlanır. Ağınızdaki bir sunucu ya da ters vekil (reverse proxy) arkasındaki bir adres gibi başka bir adres de girebilirsiniz.

VERİLERİNİZ SİZDE KALIR
• Sayfalar yalnızca simgeye tıkladığınızda kontrol edilir. Arka planda hiçbir şey çalışmaz, eklenti gezintinizi izlemez.
• Tıkladığınızda yalnızca o sayfanın adresi, ayarladığınız PhishNet sunucusuna gönderilir; başka hiçbir yere gitmez.
• Analitik, izleme ve reklam yoktur; geliştiriciye ya da üçüncü taraflara veri gönderilmez.
• Eklenti tarayıcınızda yalnızca ayarlarını (sunucu adresi, API anahtarı, dil) saklar. Tarama geçmişi varsa, sizin kontrol ettiğiniz PhishNet sunucusunda tutulur.

Çalışan bir PhishNet Detector sunucusu gerektirir (2.9.0 veya daha yeni bir sürüm önerilir). Türkçe ve İngilizce.

Gizlilik politikası: https://github.com/Deipedra34/PhishNet-Detector/blob/main/browser-extension/PRIVACY.md
```

## Links

- Homepage / website: https://github.com/Deipedra34/PhishNet-Detector
- Support: https://github.com/Deipedra34/PhishNet-Detector/issues
- Privacy policy: https://github.com/Deipedra34/PhishNet-Detector/blob/main/browser-extension/PRIVACY.md
