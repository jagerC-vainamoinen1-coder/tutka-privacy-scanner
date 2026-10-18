# Chrome Web Store Listing — Tutka — Yksityisyys- ja Seurantavahti

> Last Updated: 2026-10-18

## Store Listing

**Extension Name** [REQUIRED]
Tutka — Yksityisyys- ja Seurantavahti

**Short Description (Finnish)** [REQUIRED]
Tunnistaa ja hallitsee verkkoseuraimet, evästeet, sormenjälkiseurannan, paikallisen tallennustilan ja selaimeen asennetut laajennukset.

**Short Description (English)** [OPTIONAL LOCALIZATION]
Detects and blocks web trackers, tracking cookies, browser fingerprinting, hidden pixels, local storage trackers, and risky extensions.

**Detailed Description (Finnish)** [REQUIRED]
Tutka — Yksityisyys- ja Seurantavahti antaa sinulle täydellisen näkyvyyden ja hallinnan siihen, kuka seuraa sinua verkossa ja mitä tietoja verkkosivustot tai muut selainlaajennukset tallentavat selaimeesi.

Keskeiset ominaisuudet:
• Reaaliaikainen yksityisyysarvosana (A+ – F): Näet yhdellä silmäyksellä jokaisen verkkosivuston kokonaisriskitason ja pisteet asteikolla 0–100.
• Verkkoseurainten tunnistus ja esto: Paljastaa mainosverkot, analytiikkaskriptit, istuntotallentimet, CNAME-naamioidut seuraimet ja ETag-seurannan. Voit estää tai sallia yksittäisiä seuraimia tai estää kaikki sivuston seuraimet yhdellä napsautuksella.
• Evästeiden läpivalaisu ja siivous: Erottelee ensimmäisen ja kolmannen osapuolen evästeet sekä tunnetut seurantaevästeet. Poista yksittäisiä evästeitä tai siivoa kaikki seurantaevästeet välittömästi.
• Aktiivinen sormenjälkisuojaus: Havaitsee yritykset tunnistaa laitteesi ilman evästeitä (piirtoalue-, näytönohjain-, ääni-, verkko- ja fonttiprofilointi) ja suojaa selaintasi huomaamattomalla kohinasuojauksella rikkomatta sivustojen toimintaa.
• Paikallisen tallennustilan ja piilopikseleiden tarkastus: Näyttää sivuston tallentamat seuranta-avaimet, selaintietokannat, taustapalvelut ja sivulle upotetut 1x1-seurantapikselit.
• Asennettujen selainlaajennusten turva-auditointi: Arvioi muiden selaimeesi asennettujen laajennusten käyttöoikeusriskit, näyttää mitkä laajennukset ovat aktiivisina kyseisellä sivulla ja antaa kytkeä epäilyttävät laajennukset pois käytöstä suoraan paneelista.

Käyttöohje:
1. Napsauta Tutka-kuvaketta selaimen työkalupalkissa nähdäksesi välittömän tilannekuvan, yksityisyysarvosanan ja pikatoiminnot.
2. Estä seuraimet tai siivoa seurantaevästeet suoraan ponnahdusikkunasta yhdellä napsautuksella.
3. Avaa syväluotaava Tutka-sivupaneeli tarkastellaksesi kaikkia viittä osa-aluetta (Seuraimet, Evästeet, Sormenjälki, Tallennustila ja Laajennukset) reaaliajassa selaamisen rinnalla tai viedäksesi täydellisen JSON-turvaraportin.

Yksityisyyslupaus:
Tutka toimii 100-prosenttisesti paikallisesti omalla laitteellasi. Laajennus ei kerää, tallenna ulkoisille palvelimille tai lähetä selaushistoriaasi, evästeitäsi tai henkilötietojasi minnekään.

**Detailed Description (English)** [OPTIONAL LOCALIZATION]
Tutka gives you complete real-time visibility and control over web trackers, tracking cookies, browser fingerprinting, local storage identifiers, and installed browser extensions.

Key features:
• Instant Privacy Grade (A+ to F): Understand any website's privacy posture at a glance with a 0–100 security score.
• Tracker Detection & One-Click Blocking: Uncovers ad networks, analytics scripts, session replay tools, CNAME-cloaked trackers, and ETag tracking. Block individual domains or all detected trackers with a single click.
• Cookie Inspector & Cleaner: Separates first-party, third-party, and known tracking cookies with instant one-click removal.
• Active Fingerprinting Protection: Alerts you when websites attempt to fingerprint your canvas, graphics card, audio stack, or fonts, and applies subtle noise protection so you cannot be uniquely tracked across sites.
• Local Storage & Pixel Scanner: Reveals tracking keys stored in your browser, local databases, background workers, and hidden 1x1 tracking pixels.
• Browser Extension Security Audit: Evaluates the risk level of all installed browser extensions, highlights which extensions inject scripts into your current page, and lets you disable risky extensions immediately.

100% Local Privacy Guarantee:
All analysis happens strictly on your device. Zero browsing data, telemetry, or personal information ever leaves your browser.

**Category** [REQUIRED]
Productivity

**Single Purpose** [REQUIRED]
Detects and lets users block or clean web trackers, tracking cookies, browser fingerprinting attempts, local tracking storage, and high-risk browser extensions on the active webpage.

**Primary Language** [REQUIRED]
Finnish (Suomi)

---

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `icons/icon-128.png` |
| Toolbar Icon 48 [REQUIRED] | 48×48 PNG | ✅ Ready | `icons/icon-48.png` |
| Toolbar Icon 16 [REQUIRED] | 16×16 PNG | ✅ Ready | `icons/icon-16.png` |
| Screenshot 1 [REQUIRED] | 1280×800 | ⬜ Capture before upload | Popup & Side Panel overview on news site |
| Screenshot 2 [RECOMMENDED] | 1280×800 | ⬜ Capture before upload | Side Panel: Trackers & Cookies cleaning view |
| Screenshot 3 [RECOMMENDED] | 1280×800 | ⬜ Capture before upload | Side Panel: Fingerprinting & Extension Risk Audit |

---

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `tabs` | permissions | Required to read the active tab's URL and hostname so Tutka can identify first-party vs. third-party domains, display the current website in the popup and side panel, and scope tracker reports per tab. |
| `cookies` | permissions | Required to list cookies set on the active webpage, classify first-party, third-party, and tracking cookies, and allow the user to delete individual or bulk tracking cookies from the UI. |
| `storage` | permissions | Required to persist the user's local privacy preferences (global shield toggle, fingerprint noise protection toggle, allowlisted sites, and custom blocked tracker domains) as well as ephemeral per-tab scan state across service worker restarts. |
| `management` | permissions | Required for the Extension Security Audit tab, which inspects installed browser extensions, calculates permission risk scores, and lets the user toggle suspicious extensions on or off directly from Tutka. |
| `declarativeNetRequest` | permissions | Required to block known advertising, analytics, session-replay, and fingerprinting tracker domains using static rulesets and user-controlled dynamic blocking/allowlisting rules. |
| `declarativeNetRequestWithHostAccess` | permissions | Required to dynamically add or remove site-specific allowlist rules and custom domain blocking rules across visited websites at the user's request. |
| `webRequest` | permissions | Required in read-only observation mode to detect and count outgoing third-party tracker requests, inspect response headers for ETag tracking and Set-Cookie headers, and display real-time tracker telemetry per tab. |
| `webNavigation` | permissions | Required to detect top-level frame navigations (`onCommitted`) so Tutka can reset per-tab tracker and fingerprinting counters cleanly when the user navigates to a new page. |
| `scripting` | permissions | Required to execute on-demand page storage and DOM scans or storage cleanups on the active tab when requested by the user. |
| `sidePanel` | permissions | Required to provide the full-height Tutka deep-inspection workbench alongside the user's active webpage via `chrome.sidePanel.open()`. |
| `alarms` | permissions | Required for periodic cleanup of stale tab telemetry in session storage in compliance with Manifest V3 ephemeral service worker lifecycle rules. |
| `<all_urls>` | host_permissions | Required because web trackers, tracking cookies, hidden pixels, and fingerprinting scripts can appear on any website the user visits; Tutka must inspect network requests, cookies, and DOM telemetry on whichever site the user is browsing. |

---

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No

All tracker detection, cookie analysis, fingerprinting detection, storage scanning, and extension auditing execute 100% locally inside the user's browser. No external network requests, analytics, or telemetry servers are used by this extension.

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

---

## Distribution

**Visibility**: Public
**Regions**: All regions (Primary target: Finland & Nordic countries)

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 1.0.0 | 2026-10-18 | Ensijulkaisu: Verkko-, CNAME- ja ETag-seurainten tunnistus ja esto, evästeiden hallinta, aktiivinen sormenjälkisuojaus, paikallisen tallennustilan siivous ja selainlaajennusten riskiauditointi (Popup + Side Panel). | Ready |
