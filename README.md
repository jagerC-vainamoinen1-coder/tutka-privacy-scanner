# Tutka — Yksityisyys- ja Seurantavahti (Chrome Manifest V3)

**Tutka** on kevyt, nopea ja syväluotaava suomenkielinen Chrome-laajennus (Manifest V3), joka tunnistaa ja hallitsee verkkosivustojen seurantaohjelmat, evästeet, selaimen sormenjälkiseurannan (fingerprinting), paikallisen tallennustilan seurantatunnisteet, piilotetut 1×1-seurantapikselit sekä selaimeen asennetut muut laajennukset.
"Please use it wisely"
---

## Ominaisuudet

1. **Verkkoseurainten tunnistus ja reaaliaikainen esto (`Seuraimet`)**
   - Tunnistaa yli 120 yleisintä globaalia ja pohjoismaista seurantaverkostoa (mainosverkot, analytiikka, istuntotallennus / session replay, sosiaalisen median pikselit, telemetria ja sormenjälkiskriptit).
   - Paljastaa **CNAME-naamioinnin** (ensimmäisen osapuolen alitoimialueeksi naamioidut seuraimet) sekä **ETag-seurannan** (evästeetön välimuistiseuranta).
   - Sisältää valmiin `declarativeNetRequest`-estosäännöstön sekä yhden napsautuksen toimialuekohtaisen **Estä / Salli** -hallinnan.

2. **Evästeiden läpivalaisu ja siivous (`Evästeet`)**
   - Erottelee 1. osapuolen, 3. osapuolen ja tunnetut seurantaevästeet (`_ga`, `_fbp`, `_ttp`, `MUID`, `IDE`, `_hjid`, `_clck`, `hubspotutk` jne.).
   - Näyttää evästeen attribuutit (`HttpOnly`, `Secure`, `SameSite`, `Istunto`) ja arvon esikatselun.
   - Mahdollistaa yksittäisen evästeen poiston tai kaikkien seuranta- / 3. osapuolen evästeiden pikasiivouksen.

3. **Sormenjälkiseurannan tunnistus ja kohinasuojaus (`Sormenjälki & DOM`)**
   - Havaitsee reaaliaikaisesti `MAIN`-maailman anturilla (`page-hook.js`), kun verkkosivu yrittää lukea laitteen yksilöllisen sormenjäljen:
     - **Canvas** (`toDataURL`, `toBlob`, `getImageData`)
     - **WebGL** (`UNMASKED_VENDOR_WEBGL`, `UNMASKED_RENDERER_WEBGL`)
     - **AudioContext** (`OfflineAudioContext`, `getChannelData`)
     - **WebRTC** (paikallisen IP-osoitteen urkinta)
     - **Navigator High-Entropy, Battery & SendBeacon**
     - **Fonttilistan sormenjälkiskannaus** (`document.fonts.check`)
   - **Aktiivinen sormenjälkisuojaus**: Lisää huomaamattoman istuntokohtaisen kohinan Canvas-, WebGL- ja AudioContext-kutsuihin rikkomatta sivuston ulkoasua.
   - Tunnistaa lisäksi DOM-puuhun upotetut **1×1-seurantapikselit**, ulkoiset `iframe`-kehykset sekä sivulle injektoidut `chrome-extension://`-skriptit.

4. **Paikallisen tallennustilan tarkastus (`Tallennustila`)**
   - Skannaa `localStorage`- ja `sessionStorage`-avaimet, tunnistaa niistä seurantatunnisteet ja näyttää koon tavuina.
   - Listaa sivuston `IndexedDB`-tietokannat, `CacheStorage`-välimuistit sekä aktiiviset `Service Worker` -rekisteröinnit.
   - Yhden napsautuksen seurantadatan tai koko tallennustilan tyhjennys.

5. **Asennettujen selainlaajennusten turva-auditointi (`Laajennukset`)**
   - Analysoi kaikki selaimeen asennetut laajennukset (`chrome.management`) ja laskee niille riskipisteet (`0–100`) käyttöoikeuksien, isäntäoikeuksien (`<all_urls>`), asennustavan (`Chrome Web Store` vs. `Kehittäjätila / Sideload`) ja sivuinjektioiden perusteella.
   - Mahdollistaa epäilyttävän laajennuksen kytkemisen pois käytöstä välittömästi suoraan Tutkan sivupaneelista.

---

## Käyttöliittymä: Nopea Popup + Syväluotaava Side Panel

- **Popup (`390px`)**: Avautuu työkalupalkin Tutka-kuvakkeesta. Näyttää sivuston yksityisyysarvosanan (`A+`–`F`), 5 avainmittaria, kriittisimmät uhat pikapoistolla, pikatoiminnot ja painikkeen sivupaneelin avaamiseen.
- **Side Panel (Sivupaneeli)**: Pysyy auki selaimen reunassa selaamisen rinnalla, päivittyy automaattisesti välilehteä vaihdettaessa, tarjoaa 5 interaktiivista välilehteä haku- ja luokkasuodattimilla sekä mahdollistaa täydellisen **JSON-turvaraportin viennin**.

---

## Asennusohjeet (Chrome / Brave / Edge)

1. Avaa Chrome-selain ja siirry osoitteeseen:
   ```text
   chrome://extensions
   ```
2. Kytke oikeasta yläkulmasta **Kehittäjätila** (*Developer mode*) päälle.
3. Napsauta vasemmasta yläkulmasta **Lataa pakkaamaton** (*Load unpacked*).
4. Valitse tämä kansio:
   ```text
   /home/imfriend/.gemini/antigravity-cli/scratch/tutka-privacy-scanner
   ```
5. Kiinnitä **Tutka — Yksityisyys- ja Seurantavahti** selaimen työkalupalkkiin palapelikuvakkeesta.

---

## Kansiorakenne

```text
tutka-privacy-scanner/
├── manifest.json               # Chrome Manifest V3 -määrittely
├── icons/                      # Tarkat PNG-kuvakkeet (16x16, 48x48, 128x128)
│   ├── icon-16.png
│   ├── icon-48.png
│   └── icon-128.png
├── rules/
│   └── tracker-rules.json      # declarativeNetRequest staattiset estosäännöt
├── background/
│   ├── tracker-db.js           # Seurantatietokanta, eväste-/tallennusluokittelu ja riskilaskenta
│   └── service-worker.js       # MV3 taustapalvelu, verkkoliikenteen seuranta ja tilanhallinta
├── content/
│   ├── page-hook.js            # MAIN-world sormenjälkianturi ja aktiivinen kohinasuojaus
│   └── content.js              # ISOLATED-world DOM-, pikseli- ja tallennustilaskanneri
├── shared/
│   ├── styles.css              # Pohjoismainen tumma turvakonsoliulkoasu
│   └── ui-helpers.js           # XSS-suojaus, suomenkieliset muotoilijat ja raporttiadapteri
├── popup/
│   ├── popup.html              # Nopea tilannekuva-ikkuna
│   └── popup.js                # Popup-ohjainlogiikka
├── sidepanel/
│   ├── sidepanel.html          # 5-välilehtinen syväluotaava työpöytäpaneeli
│   └── sidepanel.js            # Sivupaneelin reaaliaikainen ohjainlogiikka
├── CHROMEWEBSTORE.md           # Chrome Web Store -julkaisuvalmius ja käyttöoikeusperustelut
└── README.md                   # Projektin dokumentaatio ja asennusohje
```
