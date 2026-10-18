/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Manifest V3 Background Service Worker
 * Handles network request interception, DNR rule management, cookie management,
 * extension risk inspection, per-tab session state, and telemetry aggregation.
 */

import {
  matchTrackerDomain,
  classifyCookie,
  classifyStorageKey,
  evaluateExtensionRisk,
  calculatePrivacyGrade,
  getBaseDomain,
  isSameParty,
  extractTrackingParamsFromUrl,
  PROTECTION_PROFILES
} from './tracker-db.js';

const STATIC_RULESET_ID = 'static_tracker_rules';
const SETTINGS_STORAGE_KEY = 'tutka_settings_v1';
const TAB_STATE_PREFIX = 'tutka_tab_';

// Static ruleset domains (mirrors rules/tracker-rules.json rules 1-54)
const STATIC_BLOCKED_DOMAINS = new Set([
  'doubleclick.net',
  'google-analytics.com',
  'googletagmanager.com',
  'googlesyndication.com',
  'googleadservices.com',
  'connect.facebook.net',
  'analytics.tiktok.com',
  'bat.bing.com',
  'clarity.ms',
  'static.hotjar.com',
  'script.hotjar.com',
  'fullstory.com',
  'cdn.mxpnl.com',
  'api.amplitude.com',
  'cdn.segment.com',
  'ads-twitter.com',
  'snap.licdn.com',
  'px.ads.linkedin.com',
  'ct.pinterest.com',
  'sc-static.net',
  'criteo.com',
  'criteo.net',
  'taboola.com',
  'outbrain.com',
  'adroll.com',
  'scorecardresearch.com',
  'quantserve.com',
  'adform.net',
  'adnxs.com',
  'rubiconproject.com',
  'pubmatic.com',
  'openx.net',
  'casalemedia.com',
  'krxd.net',
  'demdex.net',
  'omtrdc.net',
  'mc.yandex.ru',
  'fpjs.io',
  'mouseflow.com',
  'readpeak.com',
  'rlcdn.com',
  'crwdcntrl.net',
  'bluekai.com',
  'adsrvr.org',
  'teads.tv',
  'triplelift.com',
  'bidswitch.net',
  'id5-sync.com',
  'mathtag.com',
  'tapad.com',
  'zeotap.com',
  'strossle.com',
  'enreach.fi',
  'kiosked.com'
]);

const DEFAULT_SETTINGS = {
  globalBlockingEnabled: true,
  fingerprintShieldEnabled: true,
  protectionProfile: 'strict',
  siteProfiles: {},
  urlCleaningEnabled: true,
  extensionAlerts: [],
  allowlistedSites: [],
  blockedDomains: [],
  domainRuleIds: {},
  allowlistRuleIds: {}
};

// In-memory write-through caches
let cachedSettings = null;
const tabStateCache = new Map();
const pendingTabFlushes = new Set();
const broadcastTimers = new Map();
let flushTimer = null;

/**
 * Safely extracts hostname from a URL string.
 */
function parseHostname(url) {
  if (!url || typeof url !== 'string') return '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.hostname.toLowerCase();
    }
    return '';
  } catch {
    return '';
  }
}

/**
 * Helper to record stripped/detected URL tracking parameters into a tab state (up to 50 unique entries).
 */
function appendStrippedParamsToState(state, strippedList = [], sourceUrl = '') {
  if (!state || !Array.isArray(strippedList) || strippedList.length === 0) return false;
  if (!Array.isArray(state.strippedParams)) {
    state.strippedParams = [];
  }
  const existingKeys = new Set(state.strippedParams.map((p) => `${p.name}=${p.value}`));
  let added = false;
  for (const item of strippedList) {
    if (!item || !item.name) continue;
    const dedupKey = `${item.name}=${item.value ?? ''}`;
    if (existingKeys.has(dedupKey)) continue;
    if (state.strippedParams.length >= 50) break;
    existingKeys.add(dedupKey);
    state.strippedParams.push({
      name: item.name,
      value: String(item.value ?? '').slice(0, 120),
      trackerName: item.trackerName || 'URL-seurantaparametri',
      categoryFi: item.categoryFi || 'URL-seurantaparametri',
      url: item.url || sourceUrl || state.url || '',
      timestamp: item.timestamp || Date.now()
    });
    added = true;
  }
  return added;
}

/**
 * Creates a fresh per-tab telemetry state object.
 */
function createEmptyTabState(tabId, url = '') {
  const state = {
    tabId,
    url: url || '',
    hostname: parseHostname(url),
    createdAt: Date.now(),
    updatedAt: Date.now(),
    trackers: {}, // keyed by tracker domain
    observedDomains: [], // all 1st & 3rd party domains contacted by this tab
    fingerprints: {}, // keyed by API name
    strippedParams: [], // detected/cleaned URL tracking parameters
    domTrackers: {
      pixels: [],
      iframes: [],
      externalScripts: [],
      injectedExtensions: []
    },
    storage: {
      localStorage: [],
      sessionStorage: [],
      indexedDB: [],
      caches: [],
      serviceWorkers: []
    }
  };
  if (url) {
    const extracted = extractTrackingParamsFromUrl(url);
    if (extracted.hasTrackingParams) {
      appendStrippedParamsToState(state, extracted.strippedParams, url);
    }
  }
  return state;
}

/**
 * Loads settings from chrome.storage.local with in-memory caching.
 */
async function getSettings() {
  if (cachedSettings) return cachedSettings;
  try {
    const stored = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
    cachedSettings = {
      ...DEFAULT_SETTINGS,
      ...(stored?.[SETTINGS_STORAGE_KEY] || {})
    };
  } catch {
    cachedSettings = { ...DEFAULT_SETTINGS };
  }
  return cachedSettings;
}

/**
 * Saves updated settings to chrome.storage.local.
 */
async function saveSettings(nextSettings) {
  cachedSettings = {
    ...DEFAULT_SETTINGS,
    ...nextSettings
  };
  try {
    await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: cachedSettings });
  } catch {
    // Ignore storage quota errors
  }
  return cachedSettings;
}

/**
 * Retrieves tab state from memory cache or hydrates from chrome.storage.session.
 */
async function getTabState(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) {
    return createEmptyTabState(-1);
  }
  if (tabStateCache.has(tabId)) {
    return tabStateCache.get(tabId);
  }
  const storageKey = `${TAB_STATE_PREFIX}${tabId}`;
  try {
    const stored = await chrome.storage.session.get(storageKey);
    if (stored && stored[storageKey]) {
      const hydrated = stored[storageKey];
      if (!Array.isArray(hydrated.strippedParams)) {
        hydrated.strippedParams = [];
      }
      tabStateCache.set(tabId, hydrated);
      return hydrated;
    }
  } catch {
    // Session storage might not be ready
  }

  // Fallback: query tab URL from chrome.tabs
  let tabUrl = '';
  try {
    const tab = await chrome.tabs.get(tabId);
    tabUrl = tab?.url || '';
  } catch {
    // Tab may have closed
  }
  const fresh = createEmptyTabState(tabId, tabUrl);
  tabStateCache.set(tabId, fresh);
  return fresh;
}

/**
 * Synchronously gets or creates a tab state in the memory cache for fast webRequest handlers.
 */
function getTabStateSync(tabId, fallbackUrl = '') {
  if (tabStateCache.has(tabId)) {
    const existing = tabStateCache.get(tabId);
    if (!existing.url && fallbackUrl) {
      existing.url = fallbackUrl;
      existing.hostname = parseHostname(fallbackUrl);
    }
    if (!Array.isArray(existing.strippedParams)) {
      existing.strippedParams = [];
    }
    return existing;
  }
  const fresh = createEmptyTabState(tabId, fallbackUrl);
  tabStateCache.set(tabId, fresh);
  // Trigger async hydration merge if session storage had prior data
  const storageKey = `${TAB_STATE_PREFIX}${tabId}`;
  chrome.storage.session.get(storageKey).then((stored) => {
    const saved = stored?.[storageKey];
    if (saved && tabStateCache.get(tabId) === fresh && saved.url === fresh.url) {
      fresh.trackers = { ...saved.trackers, ...fresh.trackers };
      fresh.fingerprints = { ...saved.fingerprints, ...fresh.fingerprints };
      const domainSet = new Set([...(saved.observedDomains || []), ...(fresh.observedDomains || [])]);
      fresh.observedDomains = Array.from(domainSet);
      if (Array.isArray(saved.strippedParams)) {
        appendStrippedParamsToState(fresh, saved.strippedParams, fresh.url);
      }
    }
  }).catch(() => {});
  return fresh;
}

/**
 * Schedules a debounced flush of dirty tab states to chrome.storage.session every 300ms.
 */
function markTabStateDirty(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const state = tabStateCache.get(tabId);
  if (state) {
    state.updatedAt = Date.now();
  }
  pendingTabFlushes.add(tabId);
  updateTabBadge(tabId);
  scheduleTabBroadcast(tabId);

  if (flushTimer) return;
  flushTimer = setTimeout(async () => {
    flushTimer = null;
    const payload = {};
    for (const id of pendingTabFlushes) {
      const tabState = tabStateCache.get(id);
      if (tabState) {
        payload[`${TAB_STATE_PREFIX}${id}`] = tabState;
      }
    }
    pendingTabFlushes.clear();
    if (Object.keys(payload).length > 0) {
      try {
        await chrome.storage.session.set(payload);
      } catch {
        // Ignore session storage errors
      }
    }
  }, 300);
}

/**
 * Broadcasts TAB_REPORT_UPDATED to open popup / sidepanel views (debounced per tab).
 */
function scheduleTabBroadcast(tabId) {
  if (broadcastTimers.has(tabId)) return;
  const timer = setTimeout(() => {
    broadcastTimers.delete(tabId);
    chrome.runtime.sendMessage({ type: 'TAB_REPORT_UPDATED', tabId }).catch(() => {
      // Popup / Sidepanel is not open; ignore error
    });
  }, 220);
  broadcastTimers.set(tabId, timer);
}

/**
 * Updates the extension action badge with total trackers + fingerprinting attempts on the tab.
 */
function updateTabBadge(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const state = tabStateCache.get(tabId);
  if (!state) return;

  const trackerCount = Object.keys(state.trackers || {}).length;
  const fpCount = Object.keys(state.fingerprints || {}).length;
  const total = trackerCount + fpCount;

  const text = total > 0 ? String(total > 99 ? '99+' : total) : '';
  const color = total >= 10 ? '#ef4444' : total >= 4 ? '#f59e0b' : '#10b981';

  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

/**
 * Checks if a tracker domain is blocked by static rules or user dynamic rules.
 */
function isTrackerBlockedByPolicy(domain, matchedRuleDomain, pageHostname, settings) {
  if (!settings) return false;
  const allowlistedSites = Array.isArray(settings.allowlistedSites) ? settings.allowlistedSites : [];
  if (pageHostname && allowlistedSites.includes(pageHostname)) {
    return false;
  }
  const blockedDomains = Array.isArray(settings.blockedDomains) ? settings.blockedDomains : [];
  if (blockedDomains.includes(domain) || (matchedRuleDomain && blockedDomains.includes(matchedRuleDomain))) {
    return true;
  }
  if (settings.globalBlockingEnabled) {
    if (STATIC_BLOCKED_DOMAINS.has(domain) || (matchedRuleDomain && STATIC_BLOCKED_DOMAINS.has(matchedRuleDomain))) {
      return true;
    }
  }
  return false;
}

/**
 * Records a network request if it matches a known tracker or CNAME cloaking heuristic.
 */
function recordNetworkRequest(details, isBlockedEvent = false) {
  const { tabId, url, type, initiator, documentUrl } = details;
  if (typeof tabId !== 'number' || tabId < 0) return;
  const reqHost = parseHostname(url);
  if (!reqHost) return;

  const fallbackPageUrl = type === 'main_frame' ? url : (documentUrl || initiator || '');
  const state = getTabStateSync(tabId, fallbackPageUrl);
  const pageHost = state.hostname || parseHostname(fallbackPageUrl);

  // Track observed domains for cookie correlation
  if (!state.observedDomains.includes(reqHost) && state.observedDomains.length < 150) {
    state.observedDomains.push(reqHost);
  }

  const match = matchTrackerDomain(reqHost, pageHost);
  if (!match.isTracker) return;

  const key = match.domain;
  const settings = cachedSettings || DEFAULT_SETTINGS;
  const policyBlocked = isTrackerBlockedByPolicy(match.domain, match.matchedRuleDomain, pageHost, settings);
  const blocked = isBlockedEvent || policyBlocked;

  let entry = state.trackers[key];
  if (!entry) {
    entry = {
      domain: match.domain,
      matchedRuleDomain: match.matchedRuleDomain || match.domain,
      company: match.company,
      category: match.category,
      categoryFi: match.categoryFi,
      risk: match.risk,
      count: 0,
      blockedCount: 0,
      allowedCount: 0,
      blocked,
      cnameCloakingSuspected: Boolean(match.cnameCloakingSuspected),
      etagTracking: false,
      etagValue: '',
      sampleUrls: [],
      resourceTypes: []
    };
    state.trackers[key] = entry;
  }

  // Avoid double counting when onBeforeRequest is immediately followed by onErrorOccurred (ERR_BLOCKED_BY_CLIENT)
  if (isBlockedEvent && entry._lastRequestId === details.requestId) {
    entry.blocked = true;
    if (entry.blockedCount === 0) {
      entry.blockedCount = 1;
      entry.allowedCount = Math.max(0, entry.allowedCount - 1);
    }
  } else {
    entry._lastRequestId = details.requestId;
    entry.count += 1;
    if (blocked) {
      entry.blockedCount += 1;
      entry.blocked = true;
    } else {
      entry.allowedCount += 1;
    }
  }

  if (url && entry.sampleUrls.length < 5 && !entry.sampleUrls.includes(url)) {
    entry.sampleUrls.push(url);
  }
  if (type && !entry.resourceTypes.includes(type)) {
    entry.resourceTypes.push(type);
  }

  markTabStateDirty(tabId);
}

/**
 * Deterministic rule ID generator for dynamic domain rules (10000 - 49999)
 * and site allowlist rules (50000 - 89999).
 */
function hashStringToRuleId(str, baseOffset = 10000, range = 40000) {
  let hash = 5381;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) + hash) ^ str.charCodeAt(i);
  }
  return baseOffset + (Math.abs(hash) % range);
}

/**
 * Synchronizes a single dynamic domain block rule in declarativeNetRequest.
 */
async function setDynamicDomainBlock(domain, shouldBlock) {
  const cleanDomain = String(domain || '').toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!cleanDomain) return getSettings();

  const settings = await getSettings();
  const blockedSet = new Set(settings.blockedDomains || []);
  const domainRuleIds = { ...(settings.domainRuleIds || {}) };
  const ruleId = domainRuleIds[cleanDomain] || hashStringToRuleId(cleanDomain, 10000, 40000);

  if (shouldBlock) {
    blockedSet.add(cleanDomain);
    domainRuleIds[cleanDomain] = ruleId;
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId],
        addRules: [
          {
            id: ruleId,
            priority: 10,
            action: { type: 'block' },
            condition: {
              urlFilter: `||${cleanDomain}^`,
              resourceTypes: [
                'script',
                'xmlhttprequest',
                'image',
                'sub_frame',
                'ping',
                'other'
              ]
            }
          }
        ]
      });
    } catch {
      // Ignore DNR rule conflict
    }
  } else {
    blockedSet.delete(cleanDomain);
    delete domainRuleIds[cleanDomain];
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId]
      });
    } catch {
      // Ignore DNR error
    }
  }

  return saveSettings({
    ...settings,
    blockedDomains: Array.from(blockedSet),
    domainRuleIds
  });
}

/**
 * Adds or removes a high-priority site allowlist rule in declarativeNetRequest.
 */
async function setSiteAllowlist(hostname, shouldAllow) {
  const cleanHost = String(hostname || '').toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!cleanHost) return getSettings();

  const settings = await getSettings();
  const allowSet = new Set(settings.allowlistedSites || []);
  const allowlistRuleIds = { ...(settings.allowlistRuleIds || {}) };
  const ruleId = allowlistRuleIds[cleanHost] || hashStringToRuleId(cleanHost, 50000, 35000);

  if (shouldAllow) {
    allowSet.add(cleanHost);
    allowlistRuleIds[cleanHost] = ruleId;
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId, ruleId + 1],
        addRules: [
          {
            id: ruleId,
            priority: 100,
            action: { type: 'allowAllRequests' },
            condition: {
              requestDomains: [cleanHost],
              resourceTypes: ['main_frame', 'sub_frame']
            }
          },
          {
            id: ruleId + 1,
            priority: 100,
            action: { type: 'allow' },
            condition: {
              initiatorDomains: [cleanHost],
              resourceTypes: [
                'script',
                'xmlhttprequest',
                'image',
                'sub_frame',
                'ping',
                'stylesheet',
                'font',
                'media',
                'other'
              ]
            }
          }
        ]
      });
    } catch {
      // Ignore DNR error
    }
  } else {
    allowSet.delete(cleanHost);
    delete allowlistRuleIds[cleanHost];
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId, ruleId + 1]
      });
    } catch {
      // Ignore DNR error
    }
  }

  return saveSettings({
    ...settings,
    allowlistedSites: Array.from(allowSet),
    allowlistRuleIds
  });
}

/**
 * Fetches live cookies relevant to the current tab (1st-party domain + observed 3rd-party domains).
 */
async function getCookiesForTab(pageHostname, observedDomains = [], trackerDomains = []) {
  if (!pageHostname) return [];
  try {
    const allCookies = await chrome.cookies.getAll({});
    const relevantBaseDomains = new Set([
      getBaseDomain(pageHostname),
      ...observedDomains.map((d) => getBaseDomain(d)),
      ...trackerDomains.map((d) => getBaseDomain(d))
    ]);
    relevantBaseDomains.delete('');

    const matchedCookies = [];
    for (const c of allCookies) {
      const cookieDomain = String(c.domain || '').toLowerCase().replace(/^\.+/, '');
      const cookieBase = getBaseDomain(cookieDomain);
      if (!relevantBaseDomains.has(cookieBase)) continue;

      const classification = classifyCookie(c, pageHostname);
      const protocol = c.secure ? 'https://' : 'http://';
      const cookieUrl = `${protocol}${cookieDomain}${c.path || '/'}`;

      matchedCookies.push({
        name: c.name,
        domain: cookieDomain,
        path: c.path || '/',
        valuePreview: typeof c.value === 'string' ? c.value.slice(0, 60) : '',
        isTracker: classification.isTracker,
        isThirdParty: classification.isThirdParty,
        trackerName: classification.trackerName,
        categoryFi: classification.categoryFi,
        risk: classification.risk,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        session: Boolean(c.session),
        sameSite: c.sameSite || 'unspecified',
        storeId: c.storeId,
        url: cookieUrl
      });
    }

    // Sort tracking cookies first, then 3rd-party cookies, then 1st-party
    matchedCookies.sort((a, b) => {
      if (a.isTracker !== b.isTracker) return a.isTracker ? -1 : 1;
      if (a.isThirdParty !== b.isThirdParty) return a.isThirdParty ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

    return matchedCookies;
  } catch {
    return [];
  }
}

/**
 * Fetches installed Chrome extensions and scores their privacy risk.
 */
async function getExtensionsReport(injectedExtensions = []) {
  try {
    const allExts = await chrome.management.getAll();
    const injectedIds = new Set(
      (Array.isArray(injectedExtensions) ? injectedExtensions : []).map((item) =>
        typeof item === 'string' ? item : item?.extensionId || item?.id || ''
      )
    );

    const results = [];
    for (const ext of allExts) {
      if (ext.type && ext.type !== 'extension') continue;
      const isSelf = ext.id === chrome.runtime.id;
      const injected = injectedIds.has(ext.id);
      const riskEval = evaluateExtensionRisk(ext, injected);

      results.push({
        id: ext.id,
        name: ext.name,
        version: ext.version,
        enabled: Boolean(ext.enabled),
        installType: ext.installType || 'normal',
        isSelf,
        injectedInCurrentTab: injected,
        riskScore: isSelf ? 0 : riskEval.riskScore,
        riskLevel: isSelf ? 'Matala' : riskEval.riskLevel,
        riskReasonsFi: isSelf
          ? ['Tutka — Yksityisyys- ja Seurantavahti (tämä suojauslaajennus)']
          : riskEval.riskReasonsFi,
        permissions: riskEval.permissions,
        hostPermissions: riskEval.hostPermissions
      });
    }

    results.sort((a, b) => b.riskScore - a.riskScore);
    return results;
  } catch {
    return [];
  }
}

/**
 * Builds the comprehensive tab privacy report for Popup and Sidepanel UI.
 */
async function buildTabReport(tabId) {
  let targetTabId = tabId;
  let activeTab = null;

  if (typeof targetTabId !== 'number' || targetTabId < 0) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab) {
        activeTab = tab;
        targetTabId = tab.id;
      }
    } catch {
      // Ignore query error
    }
  } else {
    try {
      activeTab = await chrome.tabs.get(targetTabId);
    } catch {
      // Tab might not be accessible
    }
  }

  const settings = await getSettings();
  const state = await getTabState(targetTabId);

  if (activeTab?.url && (!state.url || state.url !== activeTab.url)) {
    state.url = activeTab.url;
    state.hostname = parseHostname(activeTab.url);
  }

  const url = state.url || activeTab?.url || '';
  const hostname = state.hostname || parseHostname(url);
  const siteAllowlisted = Boolean(hostname && settings.allowlistedSites?.includes(hostname));
  const activeProfile =
    (hostname && settings.siteProfiles?.[hostname]) ||
    settings.protectionProfile ||
    'strict';

  // Ensure URL parameters from current tab URL are also inspected if not yet in state.strippedParams
  if (url) {
    const extracted = extractTrackingParamsFromUrl(url);
    if (extracted.hasTrackingParams) {
      appendStrippedParamsToState(state, extracted.strippedParams, url);
    }
  }

  // Refresh blocked status on each tracker according to current settings
  const trackers = Object.values(state.trackers || {}).map((t) => {
    const blockedByPolicy = isTrackerBlockedByPolicy(t.domain, t.matchedRuleDomain, hostname, settings);
    const blocked = Boolean(t.blocked || blockedByPolicy);
    return {
      ...t,
      blocked,
      blockedCount: blocked ? Math.max(1, t.blockedCount || t.count || 1) : t.blockedCount || 0
    };
  });

  const fingerprints = Object.values(state.fingerprints || {}).map((fp) => ({
    ...fp,
    blocked: Boolean(fp.blocked || (settings.fingerprintShieldEnabled && !siteAllowlisted))
  }));

  const trackerDomains = trackers.map((t) => t.domain);
  const cookies = await getCookiesForTab(hostname, state.observedDomains || [], trackerDomains);
  const extensions = await getExtensionsReport(state.domTrackers?.injectedExtensions || []);

  const gradeInfo = calculatePrivacyGrade({
    trackers,
    cookies,
    fingerprints,
    domTrackers: state.domTrackers,
    storage: state.storage
  });

  return {
    ok: true,
    tabId: targetTabId,
    url,
    hostname: hostname || 'Tuntematon sivusto',
    score: gradeInfo.score,
    grade: gradeInfo.grade,
    riskLevel: gradeInfo.riskLevel,
    privacyGrade: gradeInfo,
    protectionProfile: activeProfile,
    protectionProfiles: PROTECTION_PROFILES,
    strippedParams: state.strippedParams || [],
    extensionAlerts: settings.extensionAlerts || [],
    settings: {
      globalBlockingEnabled: Boolean(settings.globalBlockingEnabled),
      fingerprintShieldEnabled: Boolean(settings.fingerprintShieldEnabled),
      protectionProfile: activeProfile,
      globalProfile: settings.protectionProfile || 'strict',
      siteProfile: (hostname && settings.siteProfiles?.[hostname]) || null,
      urlCleaningEnabled: Boolean(settings.urlCleaningEnabled ?? true),
      siteAllowlisted,
      allowlistedSites: settings.allowlistedSites || [],
      blockedDomains: settings.blockedDomains || []
    },
    trackers,
    cookies,
    fingerprints,
    domTrackers: state.domTrackers || {
      pixels: [],
      iframes: [],
      externalScripts: [],
      injectedExtensions: []
    },
    storage: state.storage || {
      localStorage: [],
      sessionStorage: [],
      indexedDB: [],
      caches: [],
      serviceWorkers: []
    },
    extensions
  };
}

/**
 * Merges telemetry sent by content/content.js (PAGE_TELEMETRY_UPDATE).
 */
async function mergeContentTelemetry(tabId, payload = {}, senderUrl = '') {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const state = await getTabState(tabId);
  if (!state.url && (payload.url || senderUrl)) {
    state.url = payload.url || senderUrl;
    state.hostname = parseHostname(state.url);
  }

  const settings = await getSettings();
  const pageHost = state.hostname;

  // 0. Merge stripped / detected URL tracking parameters from content script
  if (Array.isArray(payload.strippedParams) && payload.strippedParams.length > 0) {
    appendStrippedParamsToState(state, payload.strippedParams, payload.url || state.url);
  }

  // 1. Merge fingerprinting attempts
  const incomingFp = payload.fingerprints || payload.fingerprinting || [];
  const fpList = Array.isArray(incomingFp) ? incomingFp : Object.values(incomingFp);
  for (const item of fpList) {
    if (!item || typeof item !== 'object') continue;
    const apiKey = item.api || item.name || item.category || 'Tuntematon API';
    const existing = state.fingerprints[apiKey];
    if (existing) {
      existing.count = Math.max(existing.count, Number(item.count || 1));
      if (item.detail) existing.detail = item.detail;
      existing.blocked = Boolean(item.blocked || settings.fingerprintShieldEnabled);
    } else {
      state.fingerprints[apiKey] = {
        api: apiKey,
        category: item.category || 'fingerprinting',
        categoryFi: item.categoryFi || '',
        risk: item.risk || 'high',
        count: Number(item.count || 1),
        detail: item.detail || '',
        blocked: Boolean(item.blocked || settings.fingerprintShieldEnabled)
      };
    }
  }

  // 2. Merge storage telemetry & classify keys with classifyStorageKey
  if (payload.storage && typeof payload.storage === 'object') {
    const enrichStorageArea = (rawItems) => {
      if (!Array.isArray(rawItems)) return [];
      return rawItems.map((entry) => {
        const keyName = typeof entry === 'string' ? entry : (entry?.key || entry?.name || '');
        const classification = classifyStorageKey(keyName);
        const valueStr = typeof entry === 'object' ? String(entry.valuePreview ?? entry.value ?? '') : '';
        const sizeBytes = typeof entry === 'object' && entry.sizeBytes !== undefined
          ? Number(entry.sizeBytes)
          : keyName.length + valueStr.length;

        return {
          key: keyName,
          sizeBytes,
          valuePreview: valueStr.slice(0, 80),
          isTracker: Boolean(entry?.isTracker || classification.isTracker),
          trackerName: entry?.trackerName || classification.trackerName,
          categoryFi: entry?.categoryFi || classification.categoryFi,
          risk: entry?.risk || classification.risk
        };
      });
    };

    if (payload.storage.localStorage !== undefined) {
      state.storage.localStorage = enrichStorageArea(payload.storage.localStorage);
    }
    if (payload.storage.sessionStorage !== undefined) {
      state.storage.sessionStorage = enrichStorageArea(payload.storage.sessionStorage);
    }
    if (Array.isArray(payload.storage.indexedDB)) {
      state.storage.indexedDB = payload.storage.indexedDB;
    }
    if (Array.isArray(payload.storage.caches)) {
      state.storage.caches = payload.storage.caches;
    }
    if (Array.isArray(payload.storage.serviceWorkers)) {
      state.storage.serviceWorkers = payload.storage.serviceWorkers;
    }
  }

  // 3. Merge DOM trackers (pixels, iframes, externalScripts, injectedExtensions)
  const dom = payload.domTrackers || payload.dom;
  if (dom && typeof dom === 'object') {
    if (Array.isArray(dom.pixels)) state.domTrackers.pixels = dom.pixels;
    if (Array.isArray(dom.iframes)) state.domTrackers.iframes = dom.iframes;
    if (Array.isArray(dom.externalScripts)) state.domTrackers.externalScripts = dom.externalScripts;
    if (Array.isArray(dom.injectedExtensions)) state.domTrackers.injectedExtensions = dom.injectedExtensions;

    // Also correlate any DOM tracker URLs with network tracker map so pre-existing tabs show all trackers
    const domUrls = [
      ...(state.domTrackers.pixels || []),
      ...(state.domTrackers.iframes || []),
      ...(state.domTrackers.externalScripts || [])
    ];
    for (const item of domUrls) {
      const itemUrl = typeof item === 'string' ? item : (item?.url || item?.src || '');
      const itemHost = parseHostname(itemUrl);
      if (!itemHost) continue;
      if (!state.observedDomains.includes(itemHost) && state.observedDomains.length < 150) {
        state.observedDomains.push(itemHost);
      }
      const match = matchTrackerDomain(itemHost, pageHost);
      if (match.isTracker && !state.trackers[match.domain]) {
        const blocked = isTrackerBlockedByPolicy(match.domain, match.matchedRuleDomain, pageHost, settings);
        state.trackers[match.domain] = {
          domain: match.domain,
          matchedRuleDomain: match.matchedRuleDomain || match.domain,
          company: match.company,
          category: match.category,
          categoryFi: match.categoryFi,
          risk: match.risk,
          count: 1,
          blockedCount: blocked ? 1 : 0,
          allowedCount: blocked ? 0 : 1,
          blocked,
          cnameCloakingSuspected: Boolean(match.cnameCloakingSuspected),
          etagTracking: false,
          etagValue: '',
          sampleUrls: itemUrl ? [itemUrl] : [],
          resourceTypes: ['dom_element']
        };
      }
    }
  }

  markTabStateDirty(tabId);
}

/**
 * Records a real-time extension install or enable event into settings.extensionAlerts.
 */
async function recordExtensionWatchdogEvent(ext, eventType) {
  if (!ext || !ext.id || ext.id === chrome.runtime.id) return;
  if (ext.type && ext.type !== 'extension') return;

  const risk = evaluateExtensionRisk(ext, false);
  const alert = {
    id: `${ext.id}_${Date.now()}`,
    extId: ext.id,
    name: ext.name || 'Tuntematon laajennus',
    version: ext.version || '1.0',
    eventType,
    eventLabelFi:
      eventType === 'installed'
        ? 'Uusi tai päivitetty laajennus asennettiin'
        : 'Laajennus otettiin käyttöön',
    riskScore: risk.riskScore,
    riskLevel: risk.riskLevel,
    riskReasonsFi: risk.riskReasonsFi,
    timestamp: Date.now()
  };

  const settings = await getSettings();
  const prevAlerts = Array.isArray(settings.extensionAlerts) ? settings.extensionAlerts : [];
  const nextAlerts = [alert, ...prevAlerts.filter((a) => a.extId !== ext.id || a.eventType !== eventType)].slice(0, 15);

  await saveSettings({
    ...settings,
    extensionAlerts: nextAlerts
  });

  chrome.runtime.sendMessage({ type: 'EXTENSION_ALERT_CREATED', alert }).catch(() => {});
  chrome.runtime.sendMessage({ type: 'TAB_REPORT_UPDATED' }).catch(() => {});
}

/* ============================================================================
 * TOP-LEVEL SYNCHRONOUS MV3 EVENT LISTENERS
 * ============================================================================ */

chrome.runtime.onInstalled.addListener(() => {
  (async () => {
    const settings = await getSettings();
    await saveSettings(settings);
    try {
      await chrome.declarativeNetRequest.updateEnabledRulesets({
        enableRulesetIds: settings.globalBlockingEnabled ? [STATIC_RULESET_ID] : [],
        disableRulesetIds: settings.globalBlockingEnabled ? [] : [STATIC_RULESET_ID]
      });
    } catch {
      // Ignore ruleset update error
    }
  })();
});

// Real-time Extension Watchdog Listeners (chrome.management)
chrome.management.onInstalled.addListener((ext) => {
  recordExtensionWatchdogEvent(ext, 'installed').catch(() => {});
});

chrome.management.onEnabled.addListener((ext) => {
  recordExtensionWatchdogEvent(ext, 'enabled').catch(() => {});
});

chrome.management.onDisabled.addListener(() => {
  chrome.runtime.sendMessage({ type: 'TAB_REPORT_UPDATED' }).catch(() => {});
});

chrome.management.onUninstalled.addListener((extId) => {
  (async () => {
    const settings = await getSettings();
    if (Array.isArray(settings.extensionAlerts) && settings.extensionAlerts.some((a) => a.extId === extId)) {
      await saveSettings({
        ...settings,
        extensionAlerts: settings.extensionAlerts.filter((a) => a.extId !== extId)
      });
    }
    chrome.runtime.sendMessage({ type: 'TAB_REPORT_UPDATED' }).catch(() => {});
  })();
});

// Reset tab state on top-level navigation commit (preserving any URL params stripped during main_frame redirect)
chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const { tabId, url } = details;
  if (typeof tabId !== 'number' || tabId < 0) return;

  const priorState = tabStateCache.get(tabId);
  const recentStripped =
    priorState && Array.isArray(priorState.strippedParams)
      ? priorState.strippedParams.filter((p) => Date.now() - (p.timestamp || 0) < 5000)
      : [];

  const freshState = createEmptyTabState(tabId, url);
  if (recentStripped.length > 0) {
    appendStrippedParamsToState(freshState, recentStripped, url);
  }
  tabStateCache.set(tabId, freshState);
  markTabStateDirty(tabId);
});

// Clean up tab state when tab closes
chrome.tabs.onRemoved.addListener((tabId) => {
  tabStateCache.delete(tabId);
  pendingTabFlushes.delete(tabId);
  if (broadcastTimers.has(tabId)) {
    clearTimeout(broadcastTimers.get(tabId));
    broadcastTimers.delete(tabId);
  }
  chrome.storage.session.remove(`${TAB_STATE_PREFIX}${tabId}`).catch(() => {});
});

// Keep tab URL updated
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || tab?.url) {
    const state = tabStateCache.get(tabId);
    const nextUrl = changeInfo.url || tab?.url;
    if (state && nextUrl) {
      if (!state.url) {
        state.url = nextUrl;
        state.hostname = parseHostname(nextUrl);
      }
      const extracted = extractTrackingParamsFromUrl(nextUrl);
      if (extracted.hasTrackingParams) {
        appendStrippedParamsToState(state, extracted.strippedParams, nextUrl);
      }
      markTabStateDirty(tabId);
    }
  }
});

// 1. Track outgoing network requests & detect URL tracking parameters
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (
      typeof details.tabId === 'number' &&
      details.tabId >= 0 &&
      details.url &&
      (details.type === 'main_frame' ||
        details.type === 'sub_frame' ||
        details.type === 'xmlhttprequest' ||
        details.type === 'script')
    ) {
      const extracted = extractTrackingParamsFromUrl(details.url);
      if (extracted.hasTrackingParams) {
        const fallbackPageUrl =
          details.type === 'main_frame' ? details.url : (details.documentUrl || details.initiator || '');
        const state = getTabStateSync(details.tabId, fallbackPageUrl);
        if (appendStrippedParamsToState(state, extracted.strippedParams, details.url)) {
          markTabStateDirty(details.tabId);
        }
      }
    }
    recordNetworkRequest(details, false);
  },
  { urls: ['<all_urls>'] }
);

// 2. Track request headers (additional signal for 3rd-party requests)
chrome.webRequest.onSendHeaders.addListener(
  (details) => {
    if (typeof details.tabId !== 'number' || details.tabId < 0) return;
    const reqHost = parseHostname(details.url);
    if (!reqHost) return;
    const state = getTabStateSync(details.tabId, details.documentUrl || details.initiator || '');
    if (state && !state.observedDomains.includes(reqHost) && state.observedDomains.length < 150) {
      state.observedDomains.push(reqHost);
    }
  },
  { urls: ['<all_urls>'] }
);

// 3. Detect suspect ETag tracking headers on 3rd-party responses
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    const { tabId, url, responseHeaders, documentUrl, initiator } = details;
    if (typeof tabId !== 'number' || tabId < 0 || !Array.isArray(responseHeaders)) return;

    const reqHost = parseHostname(url);
    if (!reqHost) return;

    const state = getTabStateSync(tabId, documentUrl || initiator || '');
    const pageHost = state.hostname || parseHostname(documentUrl || initiator || '');
    if (!pageHost || isSameParty(reqHost, pageHost)) return;

    let etagHeader = '';
    let cacheControl = '';
    for (const h of responseHeaders) {
      const name = String(h.name || '').toLowerCase();
      if (name === 'etag' && h.value) etagHeader = h.value;
      if (name === 'cache-control' && h.value) cacheControl = h.value.toLowerCase();
    }

    if (!etagHeader || etagHeader.length < 10) return;

    const match = matchTrackerDomain(reqHost, pageHost);
    // Flag ETag tracking on known 3rd-party trackers or 1x1 pixel / script endpoints with unique high-entropy ETags
    const isSuspectPixelOrTracker =
      match.isTracker ||
      details.type === 'image' ||
      details.type === 'ping' ||
      cacheControl.includes('max-age=31536000') ||
      cacheControl.includes('must-revalidate');

    if (isSuspectPixelOrTracker && state.trackers[match.domain]) {
      state.trackers[match.domain].etagTracking = true;
      state.trackers[match.domain].etagValue = etagHeader.slice(0, 48);
      markTabStateDirty(tabId);
    }
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

// 4. Detect requests blocked by declarativeNetRequest (net::ERR_BLOCKED_BY_CLIENT)
chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    if (details.error === 'net::ERR_BLOCKED_BY_CLIENT') {
      recordNetworkRequest(details, true);
    }
  },
  { urls: ['<all_urls>'] }
);

// 5. Central Message Router for Content Scripts, Popup, and Sidepanel
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      const type = message?.type;
      const tabId =
        typeof message?.tabId === 'number'
          ? message.tabId
          : typeof sender?.tab?.id === 'number'
            ? sender.tab.id
            : -1;

      switch (type) {
        case 'PAGE_TELEMETRY_UPDATE': {
          await mergeContentTelemetry(tabId, message.payload || message.data || message, sender?.tab?.url || '');
          sendResponse({ ok: true });
          break;
        }

        case 'GET_FINGERPRINT_SHIELD_STATE': {
          const settings = await getSettings();
          const host = parseHostname(message.url || sender?.tab?.url || '');
          const siteAllowlisted = Boolean(host && settings.allowlistedSites?.includes(host));
          const activeProfile =
            (host && settings.siteProfiles?.[host]) ||
            settings.protectionProfile ||
            'strict';
          const enabled = Boolean(settings.fingerprintShieldEnabled && !siteAllowlisted);
          sendResponse({
            ok: true,
            enabled,
            profile: activeProfile,
            urlCleaningEnabled: Boolean((settings.urlCleaningEnabled ?? true) && !siteAllowlisted),
            fingerprintShieldEnabled: Boolean(settings.fingerprintShieldEnabled),
            siteAllowlisted
          });
          break;
        }

        case 'GET_TAB_REPORT': {
          const report = await buildTabReport(tabId);
          sendResponse(report);
          break;
        }

        case 'SET_PROTECTION_PROFILE': {
          const current = await getSettings();
          const rawProfile = String(message.profile || 'strict').toLowerCase();
          const profile = ['standard', 'strict', 'max'].includes(rawProfile) ? rawProfile : 'strict';
          const state = await getTabState(tabId);
          const hostname =
            message.hostname ||
            message.domain ||
            state.hostname ||
            parseHostname(message.url || '');

          const nextSiteProfiles = { ...(current.siteProfiles || {}) };
          let nextGlobalProfile = current.protectionProfile || 'strict';

          if (message.scope === 'site' && hostname && hostname !== 'Tuntematon sivusto') {
            nextSiteProfiles[hostname] = profile;
          } else {
            nextGlobalProfile = profile;
            if (hostname && nextSiteProfiles[hostname]) {
              nextSiteProfiles[hostname] = profile;
            }
          }

          const nextFingerprintShield = profile === 'standard' ? Boolean(current.fingerprintShieldEnabled) : true;

          await saveSettings({
            ...current,
            protectionProfile: nextGlobalProfile,
            siteProfiles: nextSiteProfiles,
            fingerprintShieldEnabled: nextFingerprintShield
          });

          const report = await buildTabReport(tabId);
          if (typeof report.tabId === 'number' && report.tabId >= 0) {
            chrome.tabs.sendMessage(report.tabId, {
              type: 'SET_FINGERPRINT_SHIELD',
              enabled: nextFingerprintShield && !report.settings.siteAllowlisted,
              profile
            }).catch(() => {});
          }
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_URL_CLEANING': {
          const current = await getSettings();
          const nextEnabled =
            typeof message.enabled === 'boolean'
              ? message.enabled
              : !(current.urlCleaningEnabled ?? true);

          await saveSettings({
            ...current,
            urlCleaningEnabled: nextEnabled
          });

          const report = await buildTabReport(tabId);
          if (typeof report.tabId === 'number' && report.tabId >= 0) {
            chrome.tabs.sendMessage(report.tabId, {
              type: 'SET_URL_CLEANING',
              enabled: nextEnabled && !report.settings.siteAllowlisted
            }).catch(() => {});
          }
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'DISMISS_EXTENSION_ALERT': {
          const current = await getSettings();
          const prevAlerts = Array.isArray(current.extensionAlerts) ? current.extensionAlerts : [];
          const nextAlerts = message.clearAll
            ? []
            : prevAlerts.filter((a) => a.id !== message.alertId && a.extId !== message.alertId);

          await saveSettings({
            ...current,
            extensionAlerts: nextAlerts
          });

          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_GLOBAL_BLOCKING': {
          const current = await getSettings();
          const nextEnabled =
            typeof message.enabled === 'boolean' ? message.enabled : !current.globalBlockingEnabled;
          await chrome.declarativeNetRequest.updateEnabledRulesets({
            enableRulesetIds: nextEnabled ? [STATIC_RULESET_ID] : [],
            disableRulesetIds: nextEnabled ? [] : [STATIC_RULESET_ID]
          });
          await saveSettings({
            ...current,
            globalBlockingEnabled: nextEnabled
          });
          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_SITE_ALLOWLIST': {
          const current = await getSettings();
          const state = await getTabState(tabId);
          const hostname =
            message.hostname ||
            message.domain ||
            state.hostname ||
            parseHostname(message.url || '');
          const currentlyAllowed = Boolean(hostname && current.allowlistedSites?.includes(hostname));
          const shouldAllow =
            typeof message.allowlisted === 'boolean'
              ? message.allowlisted
              : typeof message.enabled === 'boolean'
                ? message.enabled
                : !currentlyAllowed;

          await setSiteAllowlist(hostname, shouldAllow);
          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_DOMAIN_BLOCK': {
          const current = await getSettings();
          const domain = String(message.domain || message.hostname || '').toLowerCase();
          const currentlyBlocked = Boolean(domain && current.blockedDomains?.includes(domain));
          const shouldBlock =
            typeof message.blocked === 'boolean'
              ? message.blocked
              : typeof message.block === 'boolean'
                ? message.block
                : typeof message.enabled === 'boolean'
                  ? message.enabled
                  : !currentlyBlocked;

          await setDynamicDomainBlock(domain, shouldBlock);

          // Update cached tab tracker state immediately
          const state = await getTabState(tabId);
          if (state?.trackers?.[domain]) {
            state.trackers[domain].blocked = shouldBlock;
            markTabStateDirty(tabId);
          }

          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'BLOCK_ALL_TAB_TRACKERS': {
          const state = await getTabState(tabId);
          const domains = Object.keys(state.trackers || {});
          for (const domain of domains) {
            await setDynamicDomainBlock(domain, true);
            if (state.trackers[domain]) {
              state.trackers[domain].blocked = true;
            }
          }
          markTabStateDirty(tabId);
          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_FINGERPRINT_SHIELD': {
          const current = await getSettings();
          const nextEnabled =
            typeof message.enabled === 'boolean'
              ? message.enabled
              : !current.fingerprintShieldEnabled;

          await saveSettings({
            ...current,
            fingerprintShieldEnabled: nextEnabled
          });

          const report = await buildTabReport(tabId);
          if (typeof report.tabId === 'number' && report.tabId >= 0) {
            chrome.tabs.sendMessage(report.tabId, {
              type: 'SET_FINGERPRINT_SHIELD',
              enabled: nextEnabled && !report.settings.siteAllowlisted,
              profile: report.protectionProfile
            }).catch(() => {});
          }
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'DELETE_COOKIE': {
          const cookie = message.cookie || message;
          const domain = String(cookie.domain || '').replace(/^\.+/, '');
          const path = cookie.path || '/';
          const url = cookie.url || `https://${domain}${path}`;
          const removeDetails = {
            url,
            name: cookie.name
          };
          if (cookie.storeId) {
            removeDetails.storeId = cookie.storeId;
          }
          try {
            await chrome.cookies.remove(removeDetails);
          } catch {
            // Try http fallback if https failed
            try {
              await chrome.cookies.remove({ ...removeDetails, url: `http://${domain}${path}` });
            } catch {
              // Ignore
            }
          }
          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'DELETE_COOKIES_BULK': {
          const mode = message.mode || message.filter || message.target || 'tracking';
          const currentReport = await buildTabReport(tabId);
          const cookiesToDelete = (currentReport.cookies || []).filter((c) => {
            if (mode === 'tracking') return c.isTracker;
            if (mode === 'thirdParty' || mode === 'third_party') return c.isThirdParty;
            return true; // 'all'
          });

          let removedCount = 0;
          for (const c of cookiesToDelete) {
            const domain = String(c.domain || '').replace(/^\.+/, '');
            const path = c.path || '/';
            const url = c.url || `https://${domain}${path}`;
            const details = { url, name: c.name };
            if (c.storeId) details.storeId = c.storeId;
            try {
              await chrome.cookies.remove(details);
              removedCount += 1;
            } catch {
              // Ignore individual removal failure
            }
          }

          const updatedReport = await buildTabReport(tabId);
          updatedReport.removedCookiesCount = removedCount;
          scheduleTabBroadcast(updatedReport.tabId);
          sendResponse(updatedReport);
          break;
        }

        case 'CLEAR_STORAGE': {
          const target = message.target || message.mode || message.area || 'all';
          const keysToRemove = Array.isArray(message.keys) ? new Set(message.keys) : null;
          const state = await getTabState(tabId);
          const resolvedTabId = state.tabId >= 0 ? state.tabId : tabId;

          if (typeof resolvedTabId === 'number' && resolvedTabId >= 0) {
            try {
              const clearReply = await chrome.tabs.sendMessage(resolvedTabId, {
                type: 'CLEAR_PAGE_STORAGE',
                target,
                area: message.area || target,
                keys: message.keys || []
              });
              if (clearReply?.payload) {
                await mergeContentTelemetry(resolvedTabId, clearReply.payload, state.url);
              }
            } catch {
              // Content script may not be reachable on restricted pages
            }
          }

          // Update cached storage state immediately
          if (target === 'all') {
            state.storage = {
              localStorage: [],
              sessionStorage: [],
              indexedDB: [],
              caches: [],
              serviceWorkers: []
            };
          } else if (target === 'trackers' || target === 'tracking') {
            state.storage.localStorage = (state.storage.localStorage || []).filter((i) => !i.isTracker);
            state.storage.sessionStorage = (state.storage.sessionStorage || []).filter((i) => !i.isTracker);
          } else if (target === 'localStorage') {
            state.storage.localStorage =
              keysToRemove && keysToRemove.size > 0
                ? (state.storage.localStorage || []).filter((i) => !keysToRemove.has(i.key || i))
                : [];
          } else if (target === 'sessionStorage') {
            state.storage.sessionStorage =
              keysToRemove && keysToRemove.size > 0
                ? (state.storage.sessionStorage || []).filter((i) => !keysToRemove.has(i.key || i))
                : [];
          }

          markTabStateDirty(resolvedTabId);
          const report = await buildTabReport(resolvedTabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'TOGGLE_EXTENSION': {
          const extId = message.extensionId || message.id;
          const enabled = Boolean(message.enabled);
          if (extId && extId !== chrome.runtime.id) {
            try {
              await chrome.management.setEnabled(extId, enabled);
            } catch {
              // User may have cancelled or extension is enterprise-managed
            }
          }
          const report = await buildTabReport(tabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        case 'REFRESH_TAB_SCAN': {
          const state = await getTabState(tabId);
          const resolvedTabId = state.tabId >= 0 ? state.tabId : tabId;
          if (typeof resolvedTabId === 'number' && resolvedTabId >= 0) {
            try {
              const scanReply = await chrome.tabs.sendMessage(resolvedTabId, {
                type: 'SCAN_PAGE_NOW'
              });
              if (scanReply && typeof scanReply === 'object') {
                await mergeContentTelemetry(
                  resolvedTabId,
                  scanReply.payload || scanReply.data || scanReply,
                  state.url
                );
              }
            } catch {
              // Content script might not respond on chrome:// pages
            }
          }
          const report = await buildTabReport(resolvedTabId);
          scheduleTabBroadcast(report.tabId);
          sendResponse(report);
          break;
        }

        default: {
          sendResponse({ ok: false, error: `Tuntematon viestityyppi: ${String(type)}` });
          break;
        }
      }
    } catch (err) {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : String(err)
      });
    }
  })();

  // Keep message channel open for async response
  return true;
});
