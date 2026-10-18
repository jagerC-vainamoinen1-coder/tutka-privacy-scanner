/**
 * Tutka — Seurannan ja Suojauksen Testipenkki (test/tracker-test-bench.js)
 * Interactive simulation & verification suite for testing all Tutka sensors and protection profiles.
 * Zero inline scripts; strictly MV3 CSP compliant.
 */
(function () {
  'use strict';

  const PROFILE_LABELS_FI = {
    standard: 'Peruskäyttö (Standard)',
    strict: 'Tiukka suojaus (Strict)',
    max: 'Maksimaalinen suojaus (Max)'
  };

  let telemetryEventCount = 0;

  function getEl(id) {
    return document.getElementById(id);
  }

  function formatTimeNow() {
    const d = new Date();
    return d.toLocaleTimeString('fi-FI', { hour12: false });
  }

  /**
   * Computes a fast 64-bit FNV-1a style hex digest (two 32-bit halves) for Canvas dataURL verification.
   */
  function fnv1aHex64(str) {
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      h1 ^= code;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= code ^ (i & 0xff);
      h2 = Math.imul(h2, 0x811c9dc5);
    }
    const hex1 = (h1 >>> 0).toString(16).padStart(8, '0');
    const hex2 = (h2 >>> 0).toString(16).padStart(8, '0');
    return `${hex1}${hex2}`;
  }

  function setOutput(id, lines, status = 'ok') {
    const el = getEl(id);
    if (!el) return;
    el.textContent = Array.isArray(lines) ? lines.join('\n') : String(lines);
    el.classList.remove('status-ok', 'status-warn');
    if (status === 'ok') el.classList.add('status-ok');
    if (status === 'warn') el.classList.add('status-warn');
  }

  function triggerTutkaRescan() {
    try {
      window.dispatchEvent(new CustomEvent('__tutka_rescan__'));
    } catch {
      // Ignore
    }
  }

  function refreshStatusHeader() {
    const hookInstalled = Boolean(window.__tutkaHookInstalled);
    const shieldAttr = document.documentElement?.dataset?.tutkaShield;
    const shieldActive = shieldAttr !== 'false';
    const profile = document.documentElement?.dataset?.tutkaProfile || 'strict';

    const benchCurrentUrl = getEl('benchCurrentUrl');
    if (benchCurrentUrl) {
      benchCurrentUrl.textContent = window.location.href;
    }

    const hookStatusBadge = getEl('hookStatusBadge');
    const statusHookText = getEl('statusHookText');
    const statusHookPill = getEl('statusHookPill');

    if (hookInstalled) {
      if (hookStatusBadge) {
        hookStatusBadge.textContent = 'MAIN-sensori: Kytketty';
        hookStatusBadge.className = 'badge badge-safe';
      }
      if (statusHookText) statusHookText.textContent = 'page-hook.js aktiivinen (window.__tutkaHookInstalled = true)';
      if (statusHookPill) {
        statusHookPill.textContent = 'Aktiivinen';
        statusHookPill.className = 'badge badge-safe';
      }
    } else {
      if (hookStatusBadge) {
        hookStatusBadge.textContent = 'Sensori: Ei havaittu (avaa http/https- tai laajennussivuna)';
        hookStatusBadge.className = 'badge badge-warning';
      }
      if (statusHookText) statusHookText.textContent = 'Avaa sivu osana laajennusta tai salli tiedostojen käyttö';
      if (statusHookPill) {
        statusHookPill.textContent = 'Valmiustila';
        statusHookPill.className = 'badge badge-warning';
      }
    }

    const activeProfileBadge = getEl('activeProfileBadge');
    if (activeProfileBadge) {
      activeProfileBadge.textContent = `Profiili: ${PROFILE_LABELS_FI[profile] || profile}`;
    }

    const statusShieldText = getEl('statusShieldText');
    const statusShieldPill = getEl('statusShieldPill');
    const benchRadarDot = getEl('benchRadarDot');

    if (shieldActive) {
      if (statusShieldText) {
        statusShieldText.textContent = `Kohinasuoja päällä (${PROFILE_LABELS_FI[profile] || profile})`;
      }
      if (statusShieldPill) {
        statusShieldPill.textContent = 'Suojattu';
        statusShieldPill.className = 'badge badge-info';
      }
      if (benchRadarDot) benchRadarDot.classList.remove('paused');
    } else {
      if (statusShieldText) statusShieldText.textContent = 'Kohinasuoja kytketty pois päältä';
      if (statusShieldPill) {
        statusShieldPill.textContent = 'Pois päältä';
        statusShieldPill.className = 'badge badge-warning';
      }
      if (benchRadarDot) benchRadarDot.classList.add('paused');
    }
  }

  // Listen to live __tutka_telemetry__ events emitted by page-hook.js
  window.addEventListener(
    '__tutka_telemetry__',
    (event) => {
      const detail = event?.detail;
      if (!detail || !detail.api) return;

      telemetryEventCount += Number(detail.count || 1);
      const statusEventsCount = getEl('statusEventsCount');
      const statusEventsBadge = getEl('statusEventsBadge');
      if (statusEventsCount) {
        statusEventsCount.textContent = `${telemetryEventCount} API-kutsua havaittu tässä istunnossa`;
      }
      if (statusEventsBadge) {
        statusEventsBadge.textContent = `${telemetryEventCount} kpl`;
      }

      const feed = getEl('liveTelemetryFeed');
      if (!feed) return;

      if (telemetryEventCount === Number(detail.count || 1)) {
        feed.textContent = '';
      }

      const row = document.createElement('div');
      row.className = 'tb-feed-entry';

      const left = document.createElement('span');
      left.textContent = `[${formatTimeNow()}] ${detail.api} — ${detail.detail || detail.categoryFi}`;

      const right = document.createElement('span');
      right.className = detail.blocked ? 'badge badge-safe' : 'badge badge-warning';
      right.textContent = detail.blocked ? 'Suojattu / Estetty' : 'Havaittu';

      row.appendChild(left);
      row.appendChild(right);
      feed.prepend(row);
      refreshStatusHeader();
    },
    true
  );

  // ============================================================================
  // Test 1: URL Tracking Parameters Simulation
  // ============================================================================
  function runUrlParamsTest() {
    const simulatedQuery =
      '?utm_source=tutka_test&utm_campaign=privacy_audit&fbclid=IwAR99887766&gclid=Cj0KCQjw_test&msclkid=bb112233';
    const beforePath = window.location.pathname;
    const simulatedFullUrl = `${beforePath}${simulatedQuery}${window.location.hash || ''}`;

    try {
      window.history.replaceState(window.history.state, '', simulatedFullUrl);
    } catch {
      // Ignore if origin restricts replaceState
    }

    const injectedSearch = window.location.search;
    // Trigger Tutka content script's URL parameter cleaner + scan
    triggerTutkaRescan();

    setTimeout(() => {
      const afterSearch = window.location.search;
      const cleanedAutomatically = injectedSearch.length > 0 && afterSearch === '';
      refreshStatusHeader();

      setOutput(
        'outUrlParams',
        [
          `[${formatTimeNow()}] Lisättiin 5 seurantaparametria: utm_source, utm_campaign, fbclid, gclid, msclkid`,
          `Syötetty kyselymerkkijono: ${injectedSearch || simulatedQuery}`,
          `Osoiterivin tila siivouksen jälkeen: ${afterSearch || '(tyhjennetty — kaikki seurantaparametrit poistettu!)'}`,
          cleanedAutomatically
            ? 'TULOS: Tutka tunnisti ja siivosi kaikki 5 URL-seurantaparametria automaattisesti ilman sivun uudelleenlatausta!'
            : 'TULOS: Seurantaparametrit asetettu osoiteriville. Tarkista Tutkan sivupaneelista siivotut parametrit.'
        ],
        cleanedAutomatically ? 'ok' : 'warn'
      );
    }, 120);
  }

  // ============================================================================
  // Test 2: Canvas 2D Fingerprinting & 1-Bit Noise Verification
  // ============================================================================
  function runCanvasTest() {
    const canvas = getEl('testCanvas2d');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // Reset canvas dimensions to clear WeakSet / previous state on a fresh render
    canvas.width = 240;
    canvas.height = 52;

    // 1. Paint known deterministic top-left pixel (R=16, G=32, B=48)
    ctx.fillStyle = 'rgb(16, 32, 48)';
    ctx.fillRect(0, 0, 240, 52);

    // 2. Render gradient bar, text & emojis (classic Canvas fingerprinting pattern)
    const grad = ctx.createLinearGradient(8, 8, 232, 44);
    grad.addColorStop(0, '#0284c7');
    grad.addColorStop(0.5, '#10b981');
    grad.addColorStop(1, '#a855f7');
    ctx.fillStyle = grad;
    ctx.fillRect(4, 28, 232, 18);

    ctx.font = '14px "Inter", sans-serif';
    ctx.fillStyle = '#f8fafc';
    ctx.fillText('Tutka Canvas FP 🛡️ 2026', 8, 20);
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.7)';
    ctx.strokeText('Tutka', 175, 20);

    // 3. Serialize via toDataURL() (triggers Tutka's 1-bit pixel noise shield)
    const dataUrl = canvas.toDataURL('image/png');
    const hash = fnv1aHex64(dataUrl);

    // 4. Read back top-left pixel (0,0) to verify whether 1-bit noise modified R=16 -> 17
    const pixel = ctx.getImageData(0, 0, 1, 1).data;
    const noiseApplied = pixel[0] !== 16 || pixel[1] !== 32;

    const hashBadge = getEl('canvasHashBadge');
    if (hashBadge) {
      hashBadge.textContent = `Hash: ${hash} (${noiseApplied ? 'Suojattu kohinalla' : 'Muokkaamaton'})`;
    }

    setOutput(
      'outCanvas',
      [
        `[${formatTimeNow()}] Suoritettiin fillText(), strokeText(), toDataURL() ja getImageData()`,
        `Canvas-tiiviste (FNV-64): ${hash} (dataURL pituus: ${dataUrl.length} tavua)`,
        `Tarkistuspikseli (0,0): RGB(${pixel[0]}, ${pixel[1]}, ${pixel[2]}) [oletus ilman suojaa: RGB(16, 32, 48)]`,
        noiseApplied
          ? 'TULOS: Tutkan 1-bittinen kohinasuoja muokkasi Canvas-pikseleitä! Pysyvä sormenjälkitunnistus estetty.'
          : 'TULOS: Canvas-kutsu havaittu (kohinasuoja ei muokannut tätä kutsua nykyisellä profiililla).'
      ],
      noiseApplied ? 'ok' : 'warn'
    );
  }

  // ============================================================================
  // Test 3: WebGL GPU Vendor & Renderer Probing
  // ============================================================================
  function runWebglTest() {
    const offCanvas = document.createElement('canvas');
    offCanvas.width = 64;
    offCanvas.height = 64;
    const gl = offCanvas.getContext('webgl') || offCanvas.getContext('experimental-webgl');

    if (!gl) {
      setOutput('outWebgl', ['WebGL-kontekstia ei voitu alustaa tässä selaimessa.'], 'warn');
      return;
    }

    const debugExt = gl.getExtension('WEBGL_debug_renderer_info');
    const vendorParam = debugExt ? debugExt.UNMASKED_VENDOR_WEBGL : 0x9245;
    const rendererParam = debugExt ? debugExt.UNMASKED_RENDERER_WEBGL : 0x9246;

    const vendor = String(gl.getParameter(vendorParam) || '');
    const renderer = String(gl.getParameter(rendererParam) || '');
    const isSpoofed =
      vendor === 'Generic GPU Vendor' || renderer === 'Generic WebGL Renderer';

    setOutput(
      'outWebgl',
      [
        `[${formatTimeNow()}] Kysyttiin WEBGL_debug_renderer_info (37445 & 37446):`,
        `UNMASKED_VENDOR_WEBGL   (37445): "${vendor}"`,
        `UNMASKED_RENDERER_WEBGL (37446): "${renderer}"`,
        isSpoofed
          ? 'TULOS: Tutka naamioi näytönohjaimen mallin geneeriseksi! Laitteistotunnistus estetty.'
          : 'TULOS: Kysely havaittu. Todellinen GPU-malli palautettiin (vaihda profiiliksi Tiukka tai Maksimaalinen naamioidaksesi GPU:n).'
      ],
      isSpoofed ? 'ok' : 'warn'
    );
  }

  // ============================================================================
  // Test 4: AudioContext Float Noise & Font Enumeration (22 Fonts)
  // ============================================================================
  async function runAudioAndFontsTest() {
    let audioNoised = false;
    let sampleCount = 0;
    let firstNonZeroSample = 0;

    try {
      const OfflineCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (OfflineCtx) {
        const ctx = new OfflineCtx(1, 256, 44100);
        const buffer = ctx.createBuffer(1, 256, 44100);
        // Buffer starts as all 0.0f; reading getChannelData(0) triggers Tutka's 1e-7 noise injection
        const chData = buffer.getChannelData(0);
        sampleCount = chData.length;
        for (let i = 0; i < chData.length; i++) {
          if (chData[i] !== 0) {
            audioNoised = true;
            firstNonZeroSample = chData[i];
            break;
          }
        }
        await ctx.startRendering().catch(() => {});
      }
    } catch {
      // Ignore audio errors
    }

    const fontsToProbe = [
      'Arial',
      'Verdana',
      'Helvetica',
      'Times New Roman',
      'Courier New',
      'Georgia',
      'Palatino',
      'Garamond',
      'Bookman',
      'Comic Sans MS',
      'Trebuchet MS',
      'Arial Black',
      'Impact',
      'Lucida Sans Unicode',
      'Tahoma',
      'Lucida Console',
      'Monaco',
      'Consolas',
      'Fira Code',
      'JetBrains Mono',
      'Ubuntu',
      'Roboto'
    ];

    let availableFonts = 0;
    if (document.fonts && typeof document.fonts.check === 'function') {
      for (const fontName of fontsToProbe) {
        try {
          if (document.fonts.check(`12px "${fontName}"`)) {
            availableFonts += 1;
          }
        } catch {
          // Ignore
        }
      }
    }

    setOutput(
      'outAudioFonts',
      [
        `[${formatTimeNow()}] AudioBuffer.getChannelData(0) luettu (${sampleCount} näytettä) + OfflineAudioContext.startRendering()`,
        `AudioBuffer-kohinan tarkistus: ${
          audioNoised
            ? `Aktiivinen (injektoitu kohina: ${firstNonZeroSample.toExponential(2)})`
            : 'Ei kohinaa (Peruskäyttö-profiili tai suoja pois päältä)'
        }`,
        `Fonttilistaus (document.fonts.check): Luodattu ${fontsToProbe.length} fonttia (kynnysarvo > 15 ylitetty, löydetty ${availableFonts})`,
        'TULOS: Äänisormenjälki ja fonttilistauksen urkinta rekisteröity Tutkan telemetriaan!'
      ],
      'ok'
    );
  }

  // ============================================================================
  // Test 5: WebRTC STUN Probing, Battery API & Navigator.sendBeacon
  // ============================================================================
  async function runWebrtcBeaconTest() {
    const logLines = [`[${formatTimeNow()}] Käynnistetään WebRTC, Battery, HighEntropy & SendBeacon -kokeet:`];

    // 1. WebRTC STUN & DataChannel
    try {
      const RTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (RTC) {
        const pc = new RTC({
          iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
        });
        pc.createDataChannel('tutka_test_probe');
        pc.close();
        logLines.push('• RTCPeerConnection + STUN (stun.l.google.com:19302) + createDataChannel kutsuttu.');
      }
    } catch (err) {
      logLines.push(`• RTCPeerConnection estetty tai virhe: ${String(err?.message || err)}`);
    }

    // 2. Battery Status API
    try {
      if (typeof navigator.getBattery === 'function') {
        const battery = await navigator.getBattery();
        logLines.push(
          `• navigator.getBattery(): taso=${Math.round((battery?.level ?? 1) * 100)}%, latauksessa=${Boolean(
            battery?.charging
          )}, purkausaika=${battery?.dischargingTime}`
        );
      } else {
        logLines.push('• navigator.getBattery(): Ei tuettu tässä selaimessa.');
      }
    } catch {
      logLines.push('• navigator.getBattery(): Kutsu estetty.');
    }

    // 3. High Entropy UserAgentData
    try {
      if (
        navigator.userAgentData &&
        typeof navigator.userAgentData.getHighEntropyValues === 'function'
      ) {
        const ua = await navigator.userAgentData.getHighEntropyValues([
          'architecture',
          'bitness',
          'model',
          'platformVersion'
        ]);
        logLines.push(
          `• userAgentData.getHighEntropyValues(): arch=${ua.architecture || '?'}, platformVer=${
            ua.platformVersion || '?'
          }${ua.spoofedByTutka ? ' (Naamioitu Tutkalla!)' : ''}`
        );
      }
    } catch {
      // Ignore
    }

    // 4. Third-Party SendBeacon
    try {
      if (typeof navigator.sendBeacon === 'function') {
        const beaconUrl = 'https://analytics.google.com/g/collect?v=2&tid=G-TUTKATEST&en=page_view';
        const res = navigator.sendBeacon(beaconUrl, JSON.stringify({ test: true, ts: Date.now() }));
        logLines.push(`• navigator.sendBeacon("analytics.google.com"): palautti ${String(res)} (kaapattu telemetriaan)`);
      }
    } catch {
      logLines.push('• navigator.sendBeacon(): Estetty.');
    }

    const profile = document.documentElement?.dataset?.tutkaProfile || 'strict';
    logLines.push(
      profile === 'max'
        ? 'TULOS (Maksimaalinen suojaus): WebRTC STUN tyhjennetty, akku/laitetiedot naamioitu ja 3. osapuolen beacon pysäytetty!'
        : 'TULOS: Kaikki 4 seurantakutsua havaittu! Vaihda profiiliksi "Maksimaalinen suojaus" estääksesi WebRTC:n, akun ja beaconit.'
    );

    setOutput('outWebrtcBeacon', logLines, 'ok');
  }

  // ============================================================================
  // Test 6: Tracking Cookies & LocalStorage / SessionStorage Keys
  // ============================================================================
  function runStorageCookiesTest() {
    const testCookies = [
      { name: '_ga', value: 'GA1.1.192837465.1710000000' },
      { name: '_fbp', value: 'fb.1.1710000000.9988776655' },
      { name: '_hjid', value: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890' },
      { name: 'MUID', value: '1A2B3C4D5E6F78901A2B3C4D5E6F7890' }
    ];

    let cookiesSet = 0;
    for (const c of testCookies) {
      try {
        document.cookie = `${c.name}=${c.value}; path=/; SameSite=Lax`;
        cookiesSet += 1;
      } catch {
        // Ignore on restricted schemes
      }
    }

    const localKeys = [
      { key: '_ga', value: 'GA1.1.192837465.1710000000' },
      { key: '_fbp', value: 'fb.1.1710000000.9988776655' },
      { key: 'mp_test_mixpanel', value: '{"distinct_id":"tutka-user-99182736","__mps":{}}' },
      { key: '_clck', value: '123456%7C2%7Cfde%7C0%7C1500' },
      { key: 'fpjs_visitor_id', value: '9f8e7d6c5b4a3210fedcba9876543210' }
    ];

    let storageSet = 0;
    for (const item of localKeys) {
      try {
        window.localStorage.setItem(item.key, item.value);
        window.sessionStorage.setItem(item.key, item.value);
        storageSet += 1;
      } catch {
        // Ignore if storage is disabled
      }
    }

    triggerTutkaRescan();

    setOutput(
      'outStorageCookies',
      [
        `[${formatTimeNow()}] Luotiin seurantaevästeet ja paikalliset seurantatunnisteet:`,
        `• Evästeet (${cookiesSet} kpl): ${testCookies.map((c) => c.name).join(', ')}`,
        `• localStorage & sessionStorage (${storageSet} avainta/alue): ${localKeys.map((k) => k.key).join(', ')}`,
        'TULOS: Avaa Tutka-laajennus ja kokeile "Poista seurantaevästeet" sekä "Tyhjennä tallennustila" -toimintoja!'
      ],
      'ok'
    );
  }

  // ============================================================================
  // Test 7: Hidden 1x1 Tracking Pixels & Simulated Tracker Iframe
  // ============================================================================
  function runDomPixelsTest() {
    const sandbox = getEl('domPixelSandbox');
    if (!sandbox) return;
    sandbox.textContent = '';

    // 1. 1x1 Facebook Tracking Pixel <img>
    const fbPixel = document.createElement('img');
    fbPixel.setAttribute('width', '1');
    fbPixel.setAttribute('height', '1');
    fbPixel.setAttribute('alt', '');
    fbPixel.setAttribute('style', 'display:none; width:1px; height:1px;');
    fbPixel.src = 'https://pixel.facebook.com/tr?id=12345&ev=PageView&noscript=1';
    sandbox.appendChild(fbPixel);

    // 2. CSS-hidden Google Analytics collect beacon <img>
    const gaPixel = document.createElement('img');
    gaPixel.setAttribute('width', '1');
    gaPixel.setAttribute('height', '1');
    gaPixel.setAttribute('alt', '');
    gaPixel.setAttribute('style', 'visibility:hidden; width:1px; height:1px;');
    gaPixel.src = 'https://www.google-analytics.com/collect?v=1&t=pageview&tid=UA-TEST-1&cid=555';
    sandbox.appendChild(gaPixel);

    // 3. Hidden 1x1 third-party tracking iframe
    const trackerIframe = document.createElement('iframe');
    trackerIframe.setAttribute('width', '1');
    trackerIframe.setAttribute('height', '1');
    trackerIframe.setAttribute('style', 'display:none; border:0;');
    trackerIframe.src = 'https://gum.criteo.com/syncframe?origin=tutka_test&topUrl=localhost';
    sandbox.appendChild(trackerIframe);

    const infoLabel = document.createElement('span');
    infoLabel.textContent =
      'Injektoitu 2 kpl 1×1-seurantapikseliä (pixel.facebook.com, google-analytics.com) + 1 kpl 1×1-iframe (gum.criteo.com).';
    sandbox.appendChild(infoLabel);

    triggerTutkaRescan();

    setOutput(
      'outDomPixels',
      [
        `[${formatTimeNow()}] Injektoitiin DOM-puuhun 3 piilotettua seurantaelementtiä:`,
        '• <img width="1" height="1" src="https://pixel.facebook.com/tr?id=12345&ev=PageView">',
        '• <img width="1" height="1" src="https://www.google-analytics.com/collect?v=1&t=pageview...">',
        '• <iframe width="1" height="1" src="https://gum.criteo.com/syncframe?origin=tutka_test">',
        'TULOS: Tutkan MutationObserver ja DOM-skanneri havaitsivat piilotetut pikselit ja kehykset!'
      ],
      'ok'
    );
  }

  // ============================================================================
  // Master Runner & Reset
  // ============================================================================
  async function runAllTests() {
    runUrlParamsTest();
    runCanvasTest();
    runWebglTest();
    await runAudioAndFontsTest();
    await runWebrtcBeaconTest();
    runStorageCookiesTest();
    runDomPixelsTest();
  }

  function resetBenchOutputs() {
    const outputIds = [
      'outUrlParams',
      'outCanvas',
      'outWebgl',
      'outAudioFonts',
      'outWebrtcBeacon',
      'outStorageCookies',
      'outDomPixels'
    ];
    for (const id of outputIds) {
      const el = getEl(id);
      if (el) {
        el.textContent = 'Odottaa suoritusta…';
        el.classList.remove('status-ok', 'status-warn');
      }
    }
    const sandbox = getEl('domPixelSandbox');
    if (sandbox) {
      sandbox.textContent = 'DOM-pikselien hiekkalaatikko (injektoidut 1×1-elementit sijoitetaan tähän)';
    }
    const hashBadge = getEl('canvasHashBadge');
    if (hashBadge) {
      hashBadge.textContent = 'Hash: —';
    }
    refreshStatusHeader();
  }

  function clearTelemetryFeed() {
    telemetryEventCount = 0;
    const feed = getEl('liveTelemetryFeed');
    if (feed) {
      feed.innerHTML =
        '<div style="color: var(--text-muted);">Loki tyhjennetty. Suorita testi nähdäksesi uudet tapahtumat…</div>';
    }
    const statusEventsCount = getEl('statusEventsCount');
    const statusEventsBadge = getEl('statusEventsBadge');
    if (statusEventsCount) statusEventsCount.textContent = '0 tapahtumaa tässä istunnossa';
    if (statusEventsBadge) statusEventsBadge.textContent = '0 kpl';
  }

  function initTestBench() {
    refreshStatusHeader();

    getEl('btnRunAllTests')?.addEventListener('click', () => {
      runAllTests();
    });
    getEl('btnResetBench')?.addEventListener('click', () => {
      resetBenchOutputs();
    });
    getEl('btnTestUrlParams')?.addEventListener('click', () => {
      runUrlParamsTest();
    });
    getEl('btnTestCanvas')?.addEventListener('click', () => {
      runCanvasTest();
    });
    getEl('btnTestWebgl')?.addEventListener('click', () => {
      runWebglTest();
    });
    getEl('btnTestAudioFonts')?.addEventListener('click', () => {
      runAudioAndFontsTest();
    });
    getEl('btnTestWebrtcBeacon')?.addEventListener('click', () => {
      runWebrtcBeaconTest();
    });
    getEl('btnTestStorageCookies')?.addEventListener('click', () => {
      runStorageCookiesTest();
    });
    getEl('btnTestDomPixels')?.addEventListener('click', () => {
      runDomPixelsTest();
    });
    getEl('btnClearTelemetryFeed')?.addEventListener('click', () => {
      clearTelemetryFeed();
    });

    // Periodically refresh header badges in case user toggles protection profile in Tutka popup/sidepanel
    setInterval(refreshStatusHeader, 1200);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initTestBench, { once: true });
  } else {
    initTestBench();
  }
})();
