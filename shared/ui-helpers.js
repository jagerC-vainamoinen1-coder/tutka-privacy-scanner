/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Shared UI Helpers, Safe HTML Sanitization, Finnish Formatters & Report Adapter
 */

/**
 * Escapes untrusted strings before inserting into HTML templates.
 * Prevents XSS from page URLs, cookie names/values, storage keys, or extension names.
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Formats byte counts into readable Finnish strings (t, kt, Mt).
 */
export function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} t`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} kt`;
  return `${(num / (1024 * 1024)).toFixed(2)} Mt`;
}

/**
 * Returns CSS class for privacy grade ('A+', 'A', 'B', 'C', 'D', 'F').
 */
export function getGradeClass(grade) {
  switch (String(grade || 'A').toUpperCase()) {
    case 'A+':
    case 'A':
      return 'grade-safe';
    case 'B':
      return 'grade-moderate';
    case 'C':
    case 'D':
      return 'grade-warning';
    default:
      return 'grade-danger';
  }
}

/**
 * Returns CSS class and Finnish label for risk level.
 */
export function getRiskMeta(riskLevelOrRisk) {
  const val = String(riskLevelOrRisk || '').toLowerCase();
  if (val.includes('kriittinen') || val === 'critical') {
    return { pillClass: 'risk-critical', badgeClass: 'badge-danger', label: 'Kriittinen riski' };
  }
  if (val.includes('korkea') || val === 'high') {
    return { pillClass: 'risk-high', badgeClass: 'badge-danger', label: 'Korkea riski' };
  }
  if (val.includes('kohtalainen') || val === 'medium' || val === 'moderate') {
    return { pillClass: 'risk-medium', badgeClass: 'badge-warning', label: 'Kohtalainen riski' };
  }
  return { pillClass: 'risk-low', badgeClass: 'badge-safe', label: 'Matala riski' };
}

/**
 * Maps tracker categories to Finnish labels.
 */
export function getCategoryLabelFi(category, categoryFi) {
  if (categoryFi) return categoryFi;
  const map = {
    advertising: 'Mainosverkko',
    analytics: 'Analytiikka',
    social: 'Sosiaalinen media',
    session_replay: 'Istuntotallennus',
    fingerprinting: 'Sormenjälkiseuranta',
    tag_manager: 'Tagien hallinta',
    telemetry: 'Telemetria',
    marketing: 'Markkinointi',
    canvas: 'Canvas-sormenjälki',
    webgl: 'WebGL-näytönohjaintunnistus',
    audio: 'Äänisormenjälki (AudioContext)',
    webrtc: 'WebRTC IP-urkinta',
    beacon: 'Taustaseurantaviesti (Beacon)',
    battery: 'Akun tilan seuranta',
    font: 'Fonttisormenjälki',
    hardware: 'Laitteiston profilointi'
  };
  return map[String(category || '').toLowerCase()] || 'Verkkoseurain';
}

/**
 * Displays a non-blocking toast notification in the bottom of the popup or side panel.
 */
export function showToast(message, type = 'success') {
  let container = document.getElementById('tutka-toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'tutka-toast-container';
    container.className = 'toast-container';
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast-msg toast-${type}`;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 0.2s ease';
    setTimeout(() => toast.remove(), 220);
  }, 2600);
}

/**
 * Extracts hostname safely from a URL string.
 */
export function extractHostname(url) {
  if (!url) return '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'chrome:' || parsed.protocol === 'chrome-extension:' || parsed.protocol === 'about:') {
      return `${parsed.protocol}//${parsed.hostname || parsed.pathname}`;
    }
    return parsed.hostname || url;
  } catch {
    return String(url);
  }
}

/**
 * Returns Finnish metadata for protection profile ('standard' | 'strict' | 'max').
 */
export function getProfileMeta(profileId) {
  const id = String(profileId || 'strict').toLowerCase();
  if (id === 'standard') {
    return {
      id: 'standard',
      labelFi: 'Peruskäyttö',
      badgeClass: 'badge-info',
      descFi: 'Estää tunnetut kolmannen osapuolen mainos- ja seurantaverkot.'
    };
  }
  if (id === 'max') {
    return {
      id: 'max',
      labelFi: 'Maksimaalinen suojaus',
      badgeClass: 'badge-danger',
      descFi: 'Tiukin esto, aggressiivinen sormenjälkikohina, URL-siivous ja 3. osapuolen evästesuoja.'
    };
  }
  return {
    id: 'strict',
    labelFi: 'Tiukka suojaus',
    badgeClass: 'badge-safe',
    descFi: 'Estää seuraimet, siivoaa URL-seurantaparametrit ja suojaa sormenjäljen.'
  };
}

/**
 * Normalizes the response from `{ type: 'GET_TAB_REPORT', tabId }` into a consistent UI structure
 * regardless of minor structural variations between background & content sensors.
 */
export function normalizeTabReport(rawResponse, activeTab = null) {
  const root = rawResponse?.report || rawResponse?.data || rawResponse || {};
  const url = root.url || activeTab?.url || '';
  const hostname = root.hostname || root.domain || extractHostname(url) || 'Tuntematon sivusto';
  const isRestrictedPage =
    !url ||
    url.startsWith('chrome://') ||
    url.startsWith('chrome-extension://') ||
    url.startsWith('edge://') ||
    url.startsWith('about:');

  // Settings
  const settings = root.settings || {};
  const globalBlockingEnabled =
    settings.globalBlockingEnabled ??
    settings.blockingEnabled ??
    root.globalBlockingEnabled ??
    true;
  const fingerprintShieldEnabled =
    settings.fingerprintShieldEnabled ??
    settings.shieldEnabled ??
    root.fingerprintShieldEnabled ??
    true;
  const urlCleaningEnabled =
    settings.urlCleaningEnabled ??
    root.urlCleaningEnabled ??
    true;
  const validProfiles = new Set(['standard', 'strict', 'max']);
  const rawSiteProfile =
    settings.siteProfile ??
    root.siteProfile ??
    (settings.siteProfiles && hostname ? settings.siteProfiles[hostname] : null) ??
    null;
  const siteProfile = validProfiles.has(rawSiteProfile) ? rawSiteProfile : null;
  const rawProtectionProfile =
    siteProfile ||
    settings.protectionProfile ||
    settings.defaultProfile ||
    root.protectionProfile ||
    'strict';
  const protectionProfile = validProfiles.has(rawProtectionProfile) ? rawProtectionProfile : 'strict';

  const siteAllowlisted =
    Boolean(
      settings.siteAllowlisted ??
      root.siteAllowlisted ??
      (Array.isArray(settings.allowlistedSites) && settings.allowlistedSites.includes(hostname))
    );
  const blockedDomainsSet = new Set(
    Array.isArray(settings.blockedDomains)
      ? settings.blockedDomains
      : Array.isArray(root.blockedDomains)
        ? root.blockedDomains
        : []
  );

  // Trackers list
  const rawTrackers =
    root.trackers ||
    root.network?.trackers ||
    root.detectedTrackers ||
    [];
  const trackerList = (Array.isArray(rawTrackers) ? rawTrackers : Object.values(rawTrackers)).map((t) => {
    const domain = t.domain || t.hostname || t.matchedRuleDomain || 'tuntematon';
    const blocked = Boolean(t.blocked || t.isBlocked || (t.blockedCount > 0 && !t.allowedCount) || blockedDomainsSet.has(domain));
    return {
      domain,
      matchedRuleDomain: t.matchedRuleDomain || domain,
      company: t.company || t.trackerName || t.owner || 'Tuntematon verkosto',
      category: t.category || 'analytics',
      categoryFi: getCategoryLabelFi(t.category, t.categoryFi),
      risk: t.risk || 'medium',
      count: Number(t.count ?? t.requestCount ?? ((t.blockedCount || 0) + (t.allowedCount || 0)) || 1),
      blockedCount: Number(t.blockedCount ?? (blocked ? (t.count || 1) : 0)),
      blocked,
      cnameCloakingSuspected: Boolean(t.cnameCloakingSuspected || t.cnameCloaking),
      etagTracking: Boolean(t.etagTracking || t.etagSuspected || t.hasEtagTracking),
      etagValue: t.etagValue || t.etag || '',
      sampleUrls: Array.isArray(t.sampleUrls)
        ? t.sampleUrls
        : Array.isArray(t.urls)
          ? t.urls
          : t.url
            ? [t.url]
            : [],
      resourceTypes: Array.isArray(t.resourceTypes) ? t.resourceTypes : (t.type ? [t.type] : [])
    };
  });

  // Cookies list
  const rawCookies =
    Array.isArray(root.cookies)
      ? root.cookies
      : Array.isArray(root.cookies?.items)
        ? root.cookies.items
        : Array.isArray(root.cookies?.list)
          ? root.cookies.list
          : [];
  const cookieList = rawCookies.map((c) => ({
    name: c.name || '',
    domain: c.domain || hostname,
    path: c.path || '/',
    valuePreview: c.valuePreview ?? (typeof c.value === 'string' ? c.value.slice(0, 60) : ''),
    isTracker: Boolean(c.isTracker || c.isTracking),
    isThirdParty: Boolean(c.isThirdParty || c.thirdParty),
    trackerName: c.trackerName || c.company || '',
    categoryFi: c.categoryFi || (c.isTracker ? 'Seurantaeväste' : c.isThirdParty ? '3. osapuolen eväste' : '1. osapuolen eväste'),
    risk: c.risk || (c.isTracker ? 'high' : c.isThirdParty ? 'medium' : 'low'),
    httpOnly: Boolean(c.httpOnly),
    secure: Boolean(c.secure),
    session: Boolean(c.session),
    sameSite: c.sameSite || 'unspecified',
    storeId: c.storeId,
    url: c.url || ''
  }));

  // Fingerprinting list
  const rawFp =
    root.fingerprints ||
    root.fingerprinting?.attempts ||
    root.fingerprinting?.items ||
    root.fingerprinting ||
    [];
  const fpList = (Array.isArray(rawFp) ? rawFp : Object.values(rawFp))
    .filter((item) => item && typeof item === 'object' && (item.api || item.category || item.name))
    .map((fp) => ({
      api: fp.api || fp.name || fp.category || 'Tuntematon API',
      category: fp.category || 'fingerprinting',
      categoryFi: getCategoryLabelFi(fp.category, fp.categoryFi),
      risk: fp.risk || 'high',
      count: Number(fp.count || fp.calls || 1),
      detail: fp.detail || fp.info || '',
      blocked: Boolean(fp.blocked || fp.spoofed || fp.mitigated || fingerprintShieldEnabled)
    }));

  // DOM Trackers (Pixels, Iframes, Injected Extension Scripts)
  const domObj = root.domTrackers || root.dom || {};
  const pixels = Array.isArray(domObj.pixels)
    ? domObj.pixels
    : Array.isArray(domObj.trackingPixels)
      ? domObj.trackingPixels
      : Array.isArray(root.pixels)
        ? root.pixels
        : [];
  const iframes = Array.isArray(domObj.iframes)
    ? domObj.iframes
    : Array.isArray(domObj.externalIframes)
      ? domObj.externalIframes
      : Array.isArray(root.iframes)
        ? root.iframes
        : [];
  const externalScripts = Array.isArray(domObj.externalScripts)
    ? domObj.externalScripts
    : Array.isArray(domObj.scripts)
      ? domObj.scripts
      : [];
  const injectedExtensions = Array.isArray(domObj.injectedExtensions)
    ? domObj.injectedExtensions
    : Array.isArray(root.injectedExtensions)
      ? root.injectedExtensions
      : [];

  // Storage
  const rawStorage = root.storage || {};
  const normalizeStorageItems = (items, storageArea) => {
    if (!items) return [];
    const arr = Array.isArray(items)
      ? items
      : Array.isArray(items.items)
        ? items.items
        : Array.isArray(items.keys)
          ? items.keys
          : [];
    return arr.map((entry) => {
      if (typeof entry === 'string') {
        return {
          key: entry,
          storageArea,
          sizeBytes: entry.length,
          valuePreview: '',
          isTracker: false,
          trackerName: '',
          categoryFi: storageArea,
          risk: 'low'
        };
      }
      return {
        key: entry.key || entry.name || '',
        storageArea,
        sizeBytes: Number(entry.sizeBytes ?? entry.size ?? 0),
        valuePreview: entry.valuePreview ?? entry.value ?? '',
        isTracker: Boolean(entry.isTracker || entry.isTracking),
        trackerName: entry.trackerName || '',
        categoryFi: entry.categoryFi || (entry.isTracker ? 'Seurantatunniste' : 'Sivuston tallennus'),
        risk: entry.risk || (entry.isTracker ? 'high' : 'low')
      };
    });
  };

  const localStorageItems = normalizeStorageItems(rawStorage.localStorage, 'localStorage');
  const sessionStorageItems = normalizeStorageItems(rawStorage.sessionStorage, 'sessionStorage');
  const indexedDBList = Array.isArray(rawStorage.indexedDB)
    ? rawStorage.indexedDB
    : Array.isArray(rawStorage.indexedDBDatabases)
      ? rawStorage.indexedDBDatabases
      : [];
  const cacheKeys = Array.isArray(rawStorage.caches)
    ? rawStorage.caches
    : Array.isArray(rawStorage.cacheStorage)
      ? rawStorage.cacheStorage
      : [];
  const serviceWorkers = Array.isArray(rawStorage.serviceWorkers)
    ? rawStorage.serviceWorkers
    : Array.isArray(rawStorage.registrations)
      ? rawStorage.registrations
      : [];

  // Extensions
  const rawExtensions =
    Array.isArray(root.extensions)
      ? root.extensions
      : Array.isArray(root.extensions?.items)
        ? root.extensions.items
        : [];
  const injectedExtIds = new Set(
    injectedExtensions.map((item) => (typeof item === 'string' ? item : item.extensionId || item.id))
  );
  const extensionList = rawExtensions
    .map((ext) => {
      const id = ext.id || ext.extensionId || '';
      const activeOnPage = Boolean(ext.injectedInCurrentTab || ext.activeOnTab || injectedExtIds.has(id));
      const riskScore = Number(ext.riskScore ?? ext.score ?? 0);
      return {
        id,
        name: ext.name || 'Tuntematon laajennus',
        version: ext.version || '1.0',
        enabled: Boolean(ext.enabled ?? true),
        installType: ext.installType || 'normal',
        isSelf: Boolean(ext.isSelf || id === chrome.runtime?.id),
        injectedInCurrentTab: activeOnPage,
        riskScore,
        riskLevel: ext.riskLevel || (riskScore >= 60 ? 'Korkea' : riskScore >= 30 ? 'Kohtalainen' : 'Matala'),
        riskReasonsFi: Array.isArray(ext.riskReasonsFi)
          ? ext.riskReasonsFi
          : Array.isArray(ext.reasons)
            ? ext.reasons
            : [],
        permissions: Array.isArray(ext.permissions) ? ext.permissions : [],
        hostPermissions: Array.isArray(ext.hostPermissions) ? ext.hostPermissions : []
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore);

  // Stripped / Detected URL Tracking Parameters
  const rawStrippedParams =
    Array.isArray(root.strippedParams)
      ? root.strippedParams
      : Array.isArray(root.urlParams)
        ? root.urlParams
        : Array.isArray(root.domTrackers?.urlParams)
          ? root.domTrackers.urlParams
          : [];
  const strippedParams = rawStrippedParams.map((p) => {
    if (typeof p === 'string') {
      return {
        name: p,
        value: '',
        trackerName: 'URL-seurantaparametri',
        categoryFi: 'Kampanja- / klikkausseuranta'
      };
    }
    return {
      name: p.name || p.param || p.key || '',
      value: p.value ?? p.val ?? '',
      trackerName: p.trackerName || p.company || 'URL-seurantaparametri',
      categoryFi: p.categoryFi || 'Kampanja- / klikkausseuranta'
    };
  });

  // Real-time Extension Watchdog Alerts
  const rawExtensionAlerts = Array.isArray(root.extensionAlerts) ? root.extensionAlerts : [];
  const extensionAlerts = rawExtensionAlerts.map((a) => {
    const riskScore = Number(a.riskScore ?? a.score ?? 0);
    return {
      id: a.id || a.alertId || `${a.extId || a.extensionId || 'ext'}-${a.timestamp || Date.now()}`,
      extId: a.extId || a.extensionId || a.id || '',
      name: a.name || 'Tuntematon laajennus',
      version: a.version || '1.0',
      eventType: a.eventType || 'installed',
      eventLabelFi:
        a.eventLabelFi ||
        (a.eventType === 'enabled' ? 'Kytketty käyttöön' : 'Uusi laajennus asennettu'),
      riskScore,
      riskLevel: a.riskLevel || (riskScore >= 60 ? 'Korkea' : riskScore >= 30 ? 'Kohtalainen' : 'Matala'),
      riskReasonsFi: Array.isArray(a.riskReasonsFi)
        ? a.riskReasonsFi
        : Array.isArray(a.reasons)
          ? a.reasons
          : [],
      timestamp: a.timestamp || new Date().toISOString()
    };
  });

  // Score & Grade
  const scoreObj = root.privacyGrade || root.gradeInfo || root.scoreInfo || {};
  const score = Number(root.score ?? scoreObj.score ?? 100);
  const grade = root.grade || scoreObj.grade || (score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F');
  const riskLevel = root.riskLevel || scoreObj.riskLevel || (score >= 85 ? 'Matala' : score >= 65 ? 'Kohtalainen' : score >= 40 ? 'Korkea' : 'Kriittinen');

  return {
    tabId: root.tabId ?? activeTab?.id ?? null,
    windowId: activeTab?.windowId ?? null,
    url,
    hostname,
    isRestrictedPage,
    score: Math.max(0, Math.min(100, Math.round(score))),
    grade,
    riskLevel,
    settings: {
      globalBlockingEnabled,
      fingerprintShieldEnabled,
      urlCleaningEnabled,
      protectionProfile,
      siteProfile,
      siteAllowlisted,
      blockedDomains: Array.from(blockedDomainsSet)
    },
    strippedParams,
    extensionAlerts,
    trackers: trackerList,
    cookies: cookieList,
    fingerprints: fpList,
    dom: {
      pixels,
      iframes,
      externalScripts,
      injectedExtensions
    },
    storage: {
      localStorage: localStorageItems,
      sessionStorage: sessionStorageItems,
      indexedDB: indexedDBList,
      caches: cacheKeys,
      serviceWorkers
    },
    extensions: extensionList,
    raw: root
  };
}
