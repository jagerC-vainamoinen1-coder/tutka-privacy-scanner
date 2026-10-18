/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Isolated Content Script Sensor (content/content.js)
 *
 * Runs at document_start in the ISOLATED world across all frames.
 * - Synchronizes anti-fingerprinting shield state & protection profile ('standard' | 'strict' | 'max')
 *   with MAIN world (page-hook.js)
 * - Strips known URL tracking query parameters (UTM, fbclid, gclid, msclkid, etc.) via history.replaceState
 * - Aggregates & throttles __tutka_telemetry__ events (400ms)
 * - Performs non-blocking DOM scans (requestAnimationFrame + debounced MutationObserver)
 *   for 1x1 tracking pixels, external scripts, external iframes, and chrome-extension:// injections
 * - Audits and clears page storage (localStorage, sessionStorage, IndexedDB, CacheStorage, ServiceWorkers)
 */
(function () {
  'use strict';

  if (window.__tutkaContentInstalled) return;
  window.__tutkaContentInstalled = true;

  // ============================================================================
  // Known URL Tracking Parameters
  // ============================================================================
  const URL_TRACKING_PARAM_MAP = new Map([
    ['utm_source', 'Google / UTM-kampanjaseuranta'],
    ['utm_medium', 'Google / UTM-kampanjaseuranta'],
    ['utm_campaign', 'Google / UTM-kampanjaseuranta'],
    ['utm_term', 'Google / UTM-kampanjaseuranta'],
    ['utm_content', 'Google / UTM-kampanjaseuranta'],
    ['utm_id', 'Google / UTM-kampanjaseuranta'],
    ['fbclid', 'Meta / Facebook Click ID'],
    ['gclid', 'Google Ads Click ID'],
    ['dclid', 'Google Display & Video 360 ID'],
    ['gbraid', 'Google Ads iOS Kampanjatunniste'],
    ['wbraid', 'Google Ads Web-to-App Tunniste'],
    ['msclkid', 'Microsoft Advertising Click ID'],
    ['ttclid', 'TikTok Click ID'],
    ['twclid', 'X / Twitter Click ID'],
    ['li_fat_id', 'LinkedIn Insight Click ID'],
    ['mc_cid', 'Mailchimp-kampanjatunniste'],
    ['mc_eid', 'Mailchimp-vastaanottajatunniste'],
    ['yclid', 'Yandex Direct Click ID'],
    ['_hsenc', 'HubSpot-sähköpostiseuranta'],
    ['_hsmi', 'HubSpot-viestitunniste'],
    ['igshid', 'Instagram Share ID'],
    ['vero_id', 'Vero-markkinointiseuranta'],
    ['oly_enc_id', 'Omeda-tilaajaseuranta'],
    ['rb_clickid', 'Mainosverkoston klikkaustunniste'],
    ['s_kwcid', 'Adobe Analytics Keyword ID'],
    ['mkt_tok', 'Adobe Marketo -seurantatoken']
  ]);

  // ============================================================================
  // Known Storage Tracker Signatures
  // ============================================================================
  const STORAGE_TRACKER_PATTERNS = [
    { pattern: /^(_ga|_gid|_gat|_gcl_|_gac_|AMP_TOKEN)/i, name: 'Google Analytics / Ads', categoryFi: 'Analytiikka & Mainonta' },
    { pattern: /^(_fbp|_fbc|fbm_|fbsr_)/i, name: 'Meta / Facebook Pixel', categoryFi: 'Mainosverkko' },
    { pattern: /^(mp_|__mp|mixpanel)/i, name: 'Mixpanel', categoryFi: 'Tuoteanalytiikka' },
    { pattern: /^(_hj|hjActiveViewportIds|hjSession)/i, name: 'Hotjar', categoryFi: 'Istuntotallennus' },
    { pattern: /^(_clck|_clsk|CLID)/i, name: 'Microsoft Clarity', categoryFi: 'Istuntotallennus' },
    { pattern: /^(ajs_|segment_)/i, name: 'Segment', categoryFi: 'Asiakastietoalusta (CDP)' },
    { pattern: /^(amplitude|AMP_|amp_)/i, name: 'Amplitude', categoryFi: 'Tuoteanalytiikka' },
    { pattern: /^(intercom|intercom-)/i, name: 'Intercom', categoryFi: 'Asiakasseuranta' },
    { pattern: /^(__hs|hubspot|hs-)/i, name: 'HubSpot', categoryFi: 'Markkinointiautomaatio' },
    { pattern: /^(fpjs|fingerprint|visitorId|vid_)/i, name: 'FingerprintJS', categoryFi: 'Sormenjälkitunniste' },
    { pattern: /^(_ttp|tt_|tiktok)/i, name: 'TikTok Pixel', categoryFi: 'Mainosverkko' },
    { pattern: /^(_pin_unauth|_pinterest)/i, name: 'Pinterest Tag', categoryFi: 'Mainosverkko' },
    { pattern: /^(optimizely)/i, name: 'Optimizely', categoryFi: 'A/B-testaus & Profilointi' },
    { pattern: /^(criteo|cto_)/i, name: 'Criteo', categoryFi: 'Uudelleenkohdistus' },
    { pattern: /^(_pk_|matomo|piwik)/i, name: 'Matomo Analytics', categoryFi: 'Analytiikka' },
    { pattern: /^(_dd_|dd_s|datadog)/i, name: 'Datadog RUM', categoryFi: 'Telemetria' },
    { pattern: /^(ab\.storage\.|braze)/i, name: 'Braze', categoryFi: 'Markkinointiautomaatio' },
    { pattern: /^(_uetvid|_uetsid)/i, name: 'Microsoft Advertising (UET)', categoryFi: 'Mainosverkko' },
    { pattern: /^(pardot|pi_)/i, name: 'Salesforce Pardot', categoryFi: 'Markkinointiautomaatio' },
    { pattern: /^(li_fat_id|bcookie|lidc)/i, name: 'LinkedIn Insight', categoryFi: 'Mainosverkko' },
    { pattern: /^(sc_at|_scid|snapchat)/i, name: 'Snap Pixel', categoryFi: 'Mainosverkko' }
  ];

  // ============================================================================
  // State
  // ============================================================================
  let shieldEnabled = true;
  let protectionProfile = 'strict';
  let urlCleaningEnabled = true;

  const fingerprintCallsMap = new Map(); // api -> { api, category, categoryFi, risk, detail, blocked, count }
  const strippedParamsMap = new Map(); // name -> { name, value, trackerName, categoryFi: 'URL-seurantaparametri' }
  let strippedParamsList = [];

  let latestStorageReport = {
    localStorage: [],
    sessionStorage: [],
    indexedDB: [],
    caches: [],
    serviceWorkers: []
  };

  let latestDomReport = {
    pixels: [],
    iframes: [],
    externalScripts: [],
    injectedExtensions: []
  };

  let telemetrySendTimer = null;
  let domScanScheduled = false;
  let mutationDebounceTimer = null;

  // ============================================================================
  // 1. Fingerprint Shield, Profile & URL Cleaning Synchronization with MAIN World
  // ============================================================================
  function normalizeProfile(profile) {
    if (profile === 'standard' || profile === 'strict' || profile === 'max') {
      return profile;
    }
    return 'strict';
  }

  function applyShieldStateToPage(enabled, profile = protectionProfile, urlClean = urlCleaningEnabled) {
    shieldEnabled = Boolean(enabled);
    protectionProfile = normalizeProfile(profile);
    if (typeof urlClean === 'boolean') {
      urlCleaningEnabled = urlClean;
    }

    try {
      if (document.documentElement) {
        document.documentElement.dataset.tutkaShield = shieldEnabled ? 'true' : 'false';
        document.documentElement.dataset.tutkaProfile = protectionProfile;
      }
      window.dispatchEvent(
        new CustomEvent('__tutka_set_shield__', {
          detail: {
            enabled: shieldEnabled,
            profile: protectionProfile
          }
        })
      );
    } catch {
      // Ignore if documentElement is not ready yet
    }
  }

  /**
   * Inspects window.location.href for tracking query parameters, records them in strippedParamsList,
   * and silently removes them from the address bar via window.history.replaceState when urlCleaningEnabled is true.
   */
  function cleanLocationUrlParams() {
    try {
      const currentHref = window.location?.href;
      if (!currentHref || !currentHref.includes('?')) {
        strippedParamsList = Array.from(strippedParamsMap.values());
        return strippedParamsList;
      }

      const parsedUrl = new URL(currentHref);
      const keysToDelete = [];

      parsedUrl.searchParams.forEach((value, rawKey) => {
        const lowerKey = String(rawKey).toLowerCase();
        if (URL_TRACKING_PARAM_MAP.has(lowerKey)) {
          keysToDelete.push(rawKey);
          strippedParamsMap.set(lowerKey, {
            name: rawKey,
            value: String(value || '').slice(0, 120),
            trackerName: URL_TRACKING_PARAM_MAP.get(lowerKey) || 'URL-seurantaparametri',
            categoryFi: 'URL-seurantaparametri'
          });
        }
      });

      if (keysToDelete.length > 0) {
        for (const k of keysToDelete) {
          parsedUrl.searchParams.delete(k);
        }

        if (urlCleaningEnabled && window.top === window) {
          const remainingSearch = parsedUrl.searchParams.toString();
          const cleanUrl =
            parsedUrl.pathname +
            (remainingSearch ? `?${remainingSearch}` : '') +
            (parsedUrl.hash || '');
          try {
            window.history.replaceState(window.history.state, '', cleanUrl);
          } catch {
            // Ignore SecurityError in restricted origins
          }
        }
      }

      strippedParamsList = Array.from(strippedParamsMap.values());
    } catch {
      // Ignore URL parsing errors
    }
    return strippedParamsList;
  }

  function initShieldState() {
    try {
      chrome.runtime.sendMessage({ type: 'GET_FINGERPRINT_SHIELD_STATE' }, (response) => {
        if (chrome.runtime.lastError) return;
        const enabled =
          response?.enabled ??
          response?.fingerprintShieldEnabled ??
          response?.shieldEnabled ??
          true;
        const profile = normalizeProfile(
          response?.profile || response?.protectionProfile || 'strict'
        );
        const urlClean =
          typeof response?.urlCleaningEnabled === 'boolean'
            ? response.urlCleaningEnabled
            : true;

        applyShieldStateToPage(enabled, profile, urlClean);
        if (urlCleaningEnabled) {
          const beforeCount = strippedParamsList.length;
          cleanLocationUrlParams();
          if (strippedParamsList.length > beforeCount) {
            scheduleTelemetryUpdate();
          }
        }
      });
    } catch {
      // Extension context may have been invalidated
    }
  }

  // Run initial URL cleaning and state sync immediately at document_start
  cleanLocationUrlParams();
  initShieldState();

  // ============================================================================
  // 2. Listen for MAIN World Telemetry (__tutka_telemetry__) & Custom Rescan
  // ============================================================================
  window.addEventListener(
    '__tutka_telemetry__',
    (event) => {
      try {
        const d = event?.detail;
        if (!d || typeof d !== 'object' || !d.api) return;

        const api = String(d.api);
        const existing = fingerprintCallsMap.get(api);
        const increment = Math.max(1, Number(d.count) || 1);
        const wasBlocked = typeof d.blocked === 'boolean' ? d.blocked : shieldEnabled;

        if (existing) {
          existing.count += increment;
          existing.detail = d.detail || existing.detail;
          existing.blocked = Boolean(wasBlocked);
        } else {
          fingerprintCallsMap.set(api, {
            api,
            category: d.category || 'fingerprinting',
            categoryFi: d.categoryFi || 'Sormenjälkiseuranta',
            risk: d.risk || 'high',
            detail: String(d.detail || ''),
            blocked: Boolean(wasBlocked),
            count: increment
          });
        }

        scheduleTelemetryUpdate();
      } catch {
        // Ignore malformed events
      }
    },
    true
  );

  // Allow test bench or page scripts to request an immediate URL parameter check & full scan
  window.addEventListener(
    '__tutka_rescan__',
    () => {
      cleanLocationUrlParams();
      runFullScanAndSend();
    },
    true
  );

  window.addEventListener('popstate', () => {
    cleanLocationUrlParams();
    scheduleTelemetryUpdate();
  });

  // ============================================================================
  // 3. Storage Scanner & Cleaner
  // ============================================================================
  function classifyStorageKey(key, valueStr) {
    for (const rule of STORAGE_TRACKER_PATTERNS) {
      if (rule.pattern.test(key)) {
        return {
          isTracker: true,
          trackerName: rule.name,
          categoryFi: `Seurantatunniste (${rule.name})`,
          risk: 'high'
        };
      }
    }

    // Heuristic check for UUID / device-id tracking keys
    if (
      /(device_?id|visitor_?id|client_?id|anon_?id|tracking_?id|session_?id|distinct_?id|user_?uuid)/i.test(key) &&
      typeof valueStr === 'string' &&
      valueStr.length >= 16
    ) {
      return {
        isTracker: true,
        trackerName: 'Yksilöllinen laitetunniste',
        categoryFi: 'Seurantatunniste',
        risk: 'medium'
      };
    }

    return {
      isTracker: false,
      trackerName: '',
      categoryFi: 'Sivuston tallennus',
      risk: 'low'
    };
  }

  function scanWebStorageArea(storageObj, areaName) {
    const items = [];
    try {
      if (!storageObj) return items;
      const len = storageObj.length;
      for (let i = 0; i < len; i++) {
        const key = storageObj.key(i);
        if (key === null) continue;
        const rawVal = storageObj.getItem(key) ?? '';
        const sizeBytes = (key.length + rawVal.length) * 2;
        const valuePreview = rawVal.length > 80 ? `${rawVal.slice(0, 80)}…` : rawVal;
        const classification = classifyStorageKey(key, rawVal);

        items.push({
          key,
          storageArea: areaName,
          sizeBytes,
          valuePreview,
          isTracker: classification.isTracker,
          trackerName: classification.trackerName,
          categoryFi: classification.categoryFi,
          risk: classification.risk
        });
      }
    } catch {
      // Safely ignore SecurityError in sandboxed iframes or when third-party cookies/storage are blocked
    }
    return items;
  }

  async function scanPageStorage() {
    const localItems = scanWebStorageArea(
      (() => {
        try {
          return window.localStorage;
        } catch {
          return null;
        }
      })(),
      'localStorage'
    );

    const sessionItems = scanWebStorageArea(
      (() => {
        try {
          return window.sessionStorage;
        } catch {
          return null;
        }
      })(),
      'sessionStorage'
    );

    let idbList = [];
    try {
      if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
        const dbs = await indexedDB.databases();
        if (Array.isArray(dbs)) {
          idbList = dbs
            .filter((db) => db && db.name)
            .map((db) => ({
              name: db.name,
              version: db.version || 1
            }));
        }
      }
    } catch {
      // SecurityError or unsupported
    }

    let cacheNames = [];
    try {
      if (typeof caches !== 'undefined' && typeof caches.keys === 'function') {
        const keys = await caches.keys();
        if (Array.isArray(keys)) {
          cacheNames = keys.slice(0, 50);
        }
      }
    } catch {
      // SecurityError on insecure/sandboxed origins
    }

    let swRegistrations = [];
    try {
      if (navigator.serviceWorker && typeof navigator.serviceWorker.getRegistrations === 'function') {
        const regs = await navigator.serviceWorker.getRegistrations();
        if (Array.isArray(regs)) {
          swRegistrations = regs.map((reg) => ({
            scope: reg.scope || '',
            scriptURL:
              reg.active?.scriptURL ||
              reg.waiting?.scriptURL ||
              reg.installing?.scriptURL ||
              ''
          }));
        }
      }
    } catch {
      // SecurityError or restricted context
    }

    latestStorageReport = {
      localStorage: localItems,
      sessionStorage: sessionItems,
      indexedDB: idbList,
      caches: cacheNames,
      serviceWorkers: swRegistrations
    };

    return latestStorageReport;
  }

  async function clearPageStorage(options = {}) {
    const target = String(options.target || options.area || options.mode || 'all');
    const specificKeys = Array.isArray(options.keys) ? options.keys : null;
    let clearedCount = 0;

    // 1. Specific keys deletion
    if (specificKeys && specificKeys.length > 0) {
      for (const k of specificKeys) {
        try {
          if (target === 'localStorage' || target === 'all') {
            if (window.localStorage && window.localStorage.getItem(k) !== null) {
              window.localStorage.removeItem(k);
              clearedCount += 1;
            }
          }
          if (target === 'sessionStorage' || target === 'all') {
            if (window.sessionStorage && window.sessionStorage.getItem(k) !== null) {
              window.sessionStorage.removeItem(k);
              clearedCount += 1;
            }
          }
        } catch {
          // Ignore SecurityError
        }
      }
      await scanPageStorage();
      return clearedCount;
    }

    // 2. Clear only tracking keys
    if (target === 'tracking' || target === 'trackers') {
      try {
        if (window.localStorage) {
          const toDelete = [];
          for (let i = 0; i < window.localStorage.length; i++) {
            const key = window.localStorage.key(i);
            if (!key) continue;
            const val = window.localStorage.getItem(key) || '';
            if (classifyStorageKey(key, val).isTracker) {
              toDelete.push(key);
            }
          }
          for (const key of toDelete) {
            window.localStorage.removeItem(key);
            clearedCount += 1;
          }
        }
      } catch {
        // Ignore
      }

      try {
        if (window.sessionStorage) {
          const toDelete = [];
          for (let i = 0; i < window.sessionStorage.length; i++) {
            const key = window.sessionStorage.key(i);
            if (!key) continue;
            const val = window.sessionStorage.getItem(key) || '';
            if (classifyStorageKey(key, val).isTracker) {
              toDelete.push(key);
            }
          }
          for (const key of toDelete) {
            window.sessionStorage.removeItem(key);
            clearedCount += 1;
          }
        }
      } catch {
        // Ignore
      }

      await scanPageStorage();
      return clearedCount;
    }

    // 3. Clear localStorage
    if (target === 'all' || target === 'localStorage') {
      try {
        if (window.localStorage) {
          clearedCount += window.localStorage.length;
          window.localStorage.clear();
        }
      } catch {
        // Ignore
      }
    }

    // 4. Clear sessionStorage
    if (target === 'all' || target === 'sessionStorage') {
      try {
        if (window.sessionStorage) {
          clearedCount += window.sessionStorage.length;
          window.sessionStorage.clear();
        }
      } catch {
        // Ignore
      }
    }

    // 5. Clear IndexedDB
    if (target === 'all' || target === 'indexedDB') {
      try {
        if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
          const dbs = await indexedDB.databases();
          if (Array.isArray(dbs)) {
            for (const db of dbs) {
              if (db && db.name) {
                indexedDB.deleteDatabase(db.name);
                clearedCount += 1;
              }
            }
          }
        }
      } catch {
        // Ignore
      }
    }

    // 6. Clear CacheStorage
    if (target === 'all' || target === 'caches') {
      try {
        if (typeof caches !== 'undefined' && typeof caches.keys === 'function') {
          const keys = await caches.keys();
          if (Array.isArray(keys)) {
            for (const k of keys) {
              await caches.delete(k);
              clearedCount += 1;
            }
          }
        }
      } catch {
        // Ignore
      }
    }

    await scanPageStorage();
    return clearedCount;
  }

  // ============================================================================
  // 4. Non-Blocking DOM Scanner (Pixels, External Scripts/Iframes, Injected Extensions)
  // ============================================================================
  function getBaseDomain(hostname) {
    if (!hostname) return '';
    const parts = hostname.toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    return parts.slice(-2).join('.');
  }

  function isExternalDomain(candidateHostname, pageHostname) {
    if (!candidateHostname) return false;
    if (!pageHostname) return true;
    if (candidateHostname === pageHostname) return false;
    return getBaseDomain(candidateHostname) !== getBaseDomain(pageHostname);
  }

  function scanDomNow() {
    if (!document.documentElement) return latestDomReport;

    const pageHostname = location.hostname || '';
    const pixelsMap = new Map();
    const iframesMap = new Map();
    const externalScriptsMap = new Map();
    const injectedExtMap = new Map();

    // A. Inspect chrome-extension:// injected elements (<script>, <link>, <img>, <iframe>)
    const extCandidates = document.querySelectorAll(
      'script[src^="chrome-extension://"], link[href^="chrome-extension://"], img[src^="chrome-extension://"], iframe[src^="chrome-extension://"]'
    );
    for (let i = 0; i < extCandidates.length; i++) {
      const el = extCandidates[i];
      const rawUrl = el.getAttribute('src') || el.getAttribute('href') || '';
      const match = rawUrl.match(/^chrome-extension:\/\/([a-p]{32})\b/i);
      if (match && match[1]) {
        const extensionId = match[1].toLowerCase();
        if (!injectedExtMap.has(extensionId)) {
          injectedExtMap.set(extensionId, {
            extensionId,
            id: extensionId,
            tagName: el.tagName.toLowerCase(),
            src: rawUrl.slice(0, 180)
          });
        }
      }
    }

    // B. Inspect <script src="..."> for external scripts
    const scripts = document.querySelectorAll('script[src]');
    for (let i = 0; i < scripts.length; i++) {
      const src = scripts[i].src;
      if (!src || src.startsWith('chrome-extension://') || src.startsWith('blob:') || src.startsWith('data:')) {
        continue;
      }
      try {
        const parsed = new URL(src, location.href);
        if (isExternalDomain(parsed.hostname, pageHostname)) {
          if (!externalScriptsMap.has(parsed.href)) {
            externalScriptsMap.set(parsed.href, {
              url: parsed.href.slice(0, 200),
              domain: parsed.hostname
            });
          }
        }
      } catch {
        // Ignore invalid URLs
      }
    }

    // C. Inspect <img> for 1x1 / 0x0 / hidden tracking pixels
    const images = document.querySelectorAll('img[src]');
    for (let i = 0; i < images.length && pixelsMap.size < 40; i++) {
      const img = images[i];
      const src = img.src;
      if (!src || src.startsWith('data:') || src.startsWith('blob:') || src.startsWith('chrome-extension://')) {
        continue;
      }

      try {
        const parsed = new URL(src, location.href);
        const external = isExternalDomain(parsed.hostname, pageHostname);
        const hasQuery = parsed.search.length > 1;

        const attrW = img.hasAttribute('width') ? Number(img.getAttribute('width')) : null;
        const attrH = img.hasAttribute('height') ? Number(img.getAttribute('height')) : null;
        const natW = img.complete && img.naturalWidth > 0 ? img.naturalWidth : null;
        const natH = img.complete && img.naturalHeight > 0 ? img.naturalHeight : null;

        const isTinyAttr = attrW !== null && attrH !== null && attrW <= 1 && attrH <= 1;
        const isTinyNatural = natW !== null && natH !== null && natW === 1 && natH === 1;

        const inlineStyle = (img.getAttribute('style') || '').toLowerCase();
        const isHiddenInline =
          inlineStyle.includes('display:none') ||
          inlineStyle.includes('display: none') ||
          inlineStyle.includes('visibility:hidden') ||
          inlineStyle.includes('visibility: hidden') ||
          (inlineStyle.includes('width:1px') && inlineStyle.includes('height:1px')) ||
          (inlineStyle.includes('width: 1px') && inlineStyle.includes('height: 1px')) ||
          (inlineStyle.includes('width:0') && inlineStyle.includes('height:0'));

        const isTrackingPath = /\/(pixel|beacon|collect|track|tr|imp|sync|ping|event)(\.|\/|\?|$)/i.test(
          parsed.pathname
        );

        if (
          isTinyAttr ||
          isTinyNatural ||
          (external && isHiddenInline && (hasQuery || isTrackingPath)) ||
          (external && isTrackingPath && hasQuery)
        ) {
          let reason = '1×1 seurantapikseli';
          if (isHiddenInline) reason = 'Piilotettu seurantakuva (CSS hidden)';
          else if (isTrackingPath) reason = 'Seurantapikselipäätepiste';

          if (!pixelsMap.has(parsed.href)) {
            pixelsMap.set(parsed.href, {
              url: parsed.href.slice(0, 220),
              domain: parsed.hostname,
              reason
            });
          }
        }
      } catch {
        // Ignore malformed URLs
      }
    }

    // D. Inspect <iframe> for hidden tracking frames and external iframes
    const iframes = document.querySelectorAll('iframe[src]');
    for (let i = 0; i < iframes.length && iframesMap.size < 40; i++) {
      const frame = iframes[i];
      const src = frame.src;
      if (!src || src === 'about:blank' || src.startsWith('javascript:') || src.startsWith('chrome-extension://')) {
        continue;
      }

      try {
        const parsed = new URL(src, location.href);
        if (!isExternalDomain(parsed.hostname, pageHostname)) continue;

        const attrW = frame.hasAttribute('width') ? Number(frame.getAttribute('width')) : null;
        const attrH = frame.hasAttribute('height') ? Number(frame.getAttribute('height')) : null;
        const inlineStyle = (frame.getAttribute('style') || '').toLowerCase();
        const isTinyOrHidden =
          (attrW !== null && attrH !== null && attrW <= 1 && attrH <= 1) ||
          inlineStyle.includes('display:none') ||
          inlineStyle.includes('display: none') ||
          inlineStyle.includes('visibility:hidden') ||
          inlineStyle.includes('visibility: hidden') ||
          frame.hidden;

        if (isTinyOrHidden && parsed.search.length > 1) {
          if (!pixelsMap.has(parsed.href)) {
            pixelsMap.set(parsed.href, {
              url: parsed.href.slice(0, 220),
              domain: parsed.hostname,
              reason: 'Piilotettu 1×1 tai näkymätön seurantakehys (iframe)'
            });
          }
        } else if (!iframesMap.has(parsed.href)) {
          iframesMap.set(parsed.href, {
            url: parsed.href.slice(0, 220),
            domain: parsed.hostname,
            reason: 'Kolmannen osapuolen upotettu kehys'
          });
        }
      } catch {
        // Ignore malformed URLs
      }
    }

    latestDomReport = {
      pixels: Array.from(pixelsMap.values()),
      iframes: Array.from(iframesMap.values()),
      externalScripts: Array.from(externalScriptsMap.values()),
      injectedExtensions: Array.from(injectedExtMap.values())
    };

    return latestDomReport;
  }

  function scheduleNonBlockingDomScan() {
    if (domScanScheduled) return;
    domScanScheduled = true;

    const run = () => {
      domScanScheduled = false;
      cleanLocationUrlParams();
      scanDomNow();
      scheduleTelemetryUpdate();
    };

    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(run);
    } else {
      setTimeout(run, 50);
    }
  }

  // ============================================================================
  // 5. Throttled Telemetry Dispatch to Background Service Worker (400ms)
  // ============================================================================
  function buildTelemetryPayload() {
    const fingerprints = Array.from(fingerprintCallsMap.values());
    return {
      url: location.href,
      hostname: location.hostname || '',
      isTopFrame: window === window.top,
      profile: protectionProfile,
      fingerprints,
      strippedParams: strippedParamsList,
      domTrackers: latestDomReport,
      dom: latestDomReport,
      storage: latestStorageReport,
      injectedExtensions: latestDomReport.injectedExtensions
    };
  }

  function sendTelemetryNow() {
    if (telemetrySendTimer) {
      clearTimeout(telemetrySendTimer);
      telemetrySendTimer = null;
    }

    const payload = buildTelemetryPayload();
    try {
      chrome.runtime.sendMessage(
        {
          type: 'PAGE_TELEMETRY_UPDATE',
          ...payload,
          payload
        },
        () => {
          // Consume chrome.runtime.lastError silently if service worker is waking up
          void chrome.runtime.lastError;
        }
      );
    } catch {
      // Extension context invalidated
    }
    return payload;
  }

  function scheduleTelemetryUpdate() {
    if (telemetrySendTimer) return;
    telemetrySendTimer = setTimeout(() => {
      telemetrySendTimer = null;
      sendTelemetryNow();
    }, 400);
  }

  // ============================================================================
  // 6. Lifecycle & MutationObserver Setup
  // ============================================================================
  function startMutationObserver() {
    if (!document.documentElement) return;

    const observer = new MutationObserver((mutations) => {
      let relevant = false;
      for (let i = 0; i < mutations.length; i++) {
        const added = mutations[i].addedNodes;
        if (added && added.length > 0) {
          relevant = true;
          break;
        }
      }
      if (!relevant) return;

      if (mutationDebounceTimer) clearTimeout(mutationDebounceTimer);
      mutationDebounceTimer = setTimeout(() => {
        mutationDebounceTimer = null;
        scheduleNonBlockingDomScan();
      }, 600);
    });

    try {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true
      });
    } catch {
      // Ignore if documentElement is unavailable
    }
  }

  async function runFullScanAndSend() {
    cleanLocationUrlParams();
    scanDomNow();
    await scanPageStorage();
    return sendTelemetryNow();
  }

  if (document.readyState === 'loading') {
    document.addEventListener(
      'DOMContentLoaded',
      () => {
        applyShieldStateToPage(shieldEnabled, protectionProfile, urlCleaningEnabled);
        cleanLocationUrlParams();
        startMutationObserver();
        runFullScanAndSend();
      },
      { once: true }
    );
  } else {
    applyShieldStateToPage(shieldEnabled, protectionProfile, urlCleaningEnabled);
    cleanLocationUrlParams();
    startMutationObserver();
    runFullScanAndSend();
  }

  window.addEventListener(
    'load',
    () => {
      runFullScanAndSend();
    },
    { once: true }
  );

  // ============================================================================
  // 7. Message Listener (SCAN_PAGE_NOW, CLEAR_PAGE_STORAGE, SET_FINGERPRINT_SHIELD, SET_URL_CLEANING)
  // ============================================================================
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message.type !== 'string') return false;

    if (message.type === 'SCAN_PAGE_NOW' || message.type === 'REFRESH_TAB_SCAN') {
      (async () => {
        try {
          const payload = await runFullScanAndSend();
          sendResponse({ ok: true, payload });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
      })();
      return true;
    }

    if (message.type === 'CLEAR_PAGE_STORAGE' || message.type === 'CLEAR_STORAGE') {
      (async () => {
        try {
          const clearedCount = await clearPageStorage(message);
          const payload = sendTelemetryNow();
          sendResponse({ ok: true, clearedCount, payload });
        } catch (err) {
          sendResponse({ ok: false, clearedCount: 0, error: String(err?.message || err) });
        }
      })();
      return true;
    }

    if (
      message.type === 'SET_FINGERPRINT_SHIELD' ||
      message.type === 'TOGGLE_FINGERPRINT_SHIELD' ||
      message.type === 'SET_PROTECTION_PROFILE' ||
      message.type === 'SET_URL_CLEANING' ||
      message.type === 'TOGGLE_URL_CLEANING'
    ) {
      const enabled =
        typeof message.enabled === 'boolean'
          ? message.enabled
          : typeof message.fingerprintShieldEnabled === 'boolean'
            ? message.fingerprintShieldEnabled
            : typeof message.shieldEnabled === 'boolean'
              ? message.shieldEnabled
              : shieldEnabled;

      const profile = normalizeProfile(
        message.profile || message.protectionProfile || protectionProfile
      );

      const urlClean =
        typeof message.urlCleaningEnabled === 'boolean'
          ? message.urlCleaningEnabled
          : message.type === 'SET_URL_CLEANING' && typeof message.enabled === 'boolean'
            ? message.enabled
            : urlCleaningEnabled;

      applyShieldStateToPage(enabled, profile, urlClean);
      if (urlCleaningEnabled) {
        cleanLocationUrlParams();
        scheduleTelemetryUpdate();
      }

      sendResponse({
        ok: true,
        enabled: shieldEnabled,
        profile: protectionProfile,
        urlCleaningEnabled,
        strippedParams: strippedParamsList
      });
      return true;
    }

    return false;
  });
})();
