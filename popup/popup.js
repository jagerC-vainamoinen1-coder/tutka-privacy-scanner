/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Popup Controller (popup/popup.js)
 */

import {
  escapeHtml,
  getGradeClass,
  getProfileMeta,
  getRiskMeta,
  normalizeTabReport,
  showToast
} from '../shared/ui-helpers.js';

let currentTab = null;
let currentReport = null;

/**
 * Queries the active tab in the current window and fetches the full tab privacy report.
 */
async function loadPopupReport() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) return;
    currentTab = tab;

    const rawResponse = await chrome.runtime.sendMessage({
      type: 'GET_TAB_REPORT',
      tabId: tab.id,
      url: tab.url || ''
    });

    currentReport = normalizeTabReport(rawResponse, tab);
    renderPopup(currentReport);
  } catch (err) {
    console.error('Virhe ladattaessa Tutka-raporttia:', err);
    if (currentTab) {
      currentReport = normalizeTabReport({}, currentTab);
      renderPopup(currentReport);
    }
  }
}

/**
 * Renders the normalized report into the Popup UI.
 */
function renderPopup(report) {
  // Real-time Extension Watchdog Alert Banner
  renderExtensionAlertBanner(report);

  // Header & Toggles
  const domainEl = document.getElementById('active-domain');
  domainEl.textContent = report.hostname || 'Sivusto ei käytettävissä';
  domainEl.title = report.url || report.hostname;

  const pulseDot = document.getElementById('live-pulse-dot');
  const isProtected = report.settings.globalBlockingEnabled && !report.settings.siteAllowlisted;
  pulseDot.classList.toggle('paused', !isProtected);

  const globalToggle = document.getElementById('toggle-global-blocking');
  globalToggle.checked = Boolean(report.settings.globalBlockingEnabled);

  const fpToggle = document.getElementById('toggle-fp-shield');
  fpToggle.checked = Boolean(report.settings.fingerprintShieldEnabled);

  const urlCleanToggle = document.getElementById('toggle-url-cleaning');
  urlCleanToggle.checked = Boolean(report.settings.urlCleaningEnabled);

  const strippedCount = report.strippedParams.length;
  const urlCleanBadge = document.getElementById('url-clean-badge');
  urlCleanBadge.textContent =
    strippedCount > 0
      ? `${strippedCount} URL-parametria siivottu`
      : report.settings.urlCleaningEnabled
        ? 'URL-siivous aktiivinen'
        : 'URL-siivous pois';
  urlCleanBadge.className = `badge ${
    strippedCount > 0
      ? 'badge-safe'
      : report.settings.urlCleaningEnabled
        ? 'badge-info'
        : 'badge-neutral'
  }`;

  const allowlistToggle = document.getElementById('toggle-site-allowlist');
  allowlistToggle.checked = Boolean(report.settings.siteAllowlisted);
  allowlistToggle.disabled = report.isRestrictedPage;

  // Protection Profile Selector
  const activeProfile = report.settings.siteProfile || report.settings.protectionProfile || 'strict';
  const profileMeta = getProfileMeta(activeProfile);
  const profileSelect = document.getElementById('select-protection-profile');
  profileSelect.value = profileMeta.id;
  profileSelect.disabled = report.isRestrictedPage;

  document.querySelectorAll('#popup-profile-pills .profile-pill-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-profile') === profileMeta.id);
    btn.disabled = report.isRestrictedPage;
  });
  document.getElementById('profile-desc-text').textContent = profileMeta.descFi;

  // Grade & Score Ring
  const gradeRing = document.getElementById('grade-ring');
  gradeRing.className = `grade-ring ${getGradeClass(report.grade)}`;
  document.getElementById('grade-letter').textContent = report.grade;
  document.getElementById('grade-score').textContent = `${report.score}/100`;

  const riskMeta = getRiskMeta(report.riskLevel);
  const riskPill = document.getElementById('risk-pill');
  riskPill.className = `risk-pill ${riskMeta.pillClass}`;
  riskPill.textContent = riskMeta.label;

  // Summary text
  const totalTrackers = report.trackers.length;
  const blockedTrackers = report.trackers.filter((t) => t.blocked).length;
  const trackingCookies = report.cookies.filter((c) => c.isTracker || c.isThirdParty).length;
  const fpCount = report.fingerprints.reduce((acc, f) => acc + (f.count || 1), 0);

  const summaryEl = document.getElementById('score-summary');
  const subtextEl = document.getElementById('score-subtext');
  if (report.isRestrictedPage) {
    summaryEl.textContent = 'Selaimen sisäinen sivu — verkkoseuraimia ei ajeta tällä välilehdellä.';
    subtextEl.textContent = 'Laajennusten turvatarkastus on silti käytettävissä.';
  } else if (totalTrackers === 0 && trackingCookies === 0 && fpCount === 0) {
    summaryEl.textContent = 'Sivustolla ei havaittu verkkoseuraimia tai sormenjälkiseurantaa.';
    subtextEl.textContent = report.settings.siteAllowlisted
      ? 'Sivusto on sallittujen listalla'
      : `Profiili: ${profileMeta.labelFi}${strippedCount > 0 ? ` • ${strippedCount} URL-seurainta siivottu` : ''}`;
  } else {
    summaryEl.textContent = `Havaittu ${totalTrackers} seurainta (${blockedTrackers} estetty), ${trackingCookies} seuranta-/3. osapuolen evästettä ja ${fpCount} sormenjälkiyritystä.`;
    subtextEl.textContent = report.settings.siteAllowlisted
      ? 'Huom: Suojaus on ohitettu tällä sivustolla'
      : `Profiili: ${profileMeta.labelFi} • Sormenjälkisuojaus: ${report.settings.fingerprintShieldEnabled ? 'Aktiivinen' : 'Pois'}`;
  }

  // 1. Seuraimet Metric Card
  document.getElementById('metric-trackers-val').textContent = String(totalTrackers);
  document.getElementById('metric-trackers-badge').textContent = `${blockedTrackers} estetty`;
  const totalReqs = report.trackers.reduce((sum, t) => sum + (t.count || 1), 0);
  document.getElementById('metric-trackers-sub').textContent = `${totalReqs} seurantapyyntöä`;

  // 2. Evästeet Metric Card
  const totalCookies = report.cookies.length;
  const strictTrackerCookies = report.cookies.filter((c) => c.isTracker).length;
  document.getElementById('metric-cookies-val').textContent = String(totalCookies);
  document.getElementById('metric-cookies-badge').textContent = `${strictTrackerCookies} seuranta`;
  const thirdPartyCookies = report.cookies.filter((c) => c.isThirdParty).length;
  document.getElementById('metric-cookies-sub').textContent = `${thirdPartyCookies} kolmannen osapuolen`;

  // 3. Sormenjälki Metric Card
  document.getElementById('metric-fp-val').textContent = String(fpCount);
  const fpBadge = document.getElementById('metric-fp-badge');
  fpBadge.textContent = report.settings.fingerprintShieldEnabled ? 'Suojattu' : 'Suoja pois';
  fpBadge.className = `badge ${report.settings.fingerprintShieldEnabled ? 'badge-safe' : 'badge-warning'}`;
  document.getElementById('metric-fp-sub').textContent = `${report.fingerprints.length} API-tyyppiä`;

  // 4. Tallennustila Metric Card
  const storageCount =
    report.storage.localStorage.length +
    report.storage.sessionStorage.length +
    report.storage.indexedDB.length +
    report.storage.caches.length;
  const pixelCount = report.dom.pixels.length;
  document.getElementById('metric-storage-val').textContent = String(storageCount);
  document.getElementById('metric-storage-badge').textContent = `${pixelCount} pikseliä`;
  const trackerStorageCount =
    report.storage.localStorage.filter((i) => i.isTracker).length +
    report.storage.sessionStorage.filter((i) => i.isTracker).length;
  document.getElementById('metric-storage-sub').textContent = `${trackerStorageCount} seurantatunnistetta`;

  // 5. Laajennukset Metric Card
  const totalExt = report.extensions.length;
  const highRiskExt = report.extensions.filter((e) => e.riskScore >= 50 || e.riskLevel === 'Korkea' || e.riskLevel === 'Kriittinen').length;
  const activeOnPageExt = report.extensions.filter((e) => e.injectedInCurrentTab).length;
  document.getElementById('metric-ext-val').textContent = String(totalExt);
  const extBadge = document.getElementById('metric-ext-badge');
  extBadge.textContent = `${highRiskExt} korkea riski`;
  extBadge.className = `badge ${highRiskExt > 0 ? 'badge-danger' : 'badge-purple'}`;
  document.getElementById('metric-ext-sub').textContent =
    activeOnPageExt > 0
      ? `${activeOnPageExt} aktiivisena tällä sivulla`
      : 'Ei skripti-injektioita sivulla';

  // Render Top 5 Detected Threats
  renderTopThreats(report);
}

/**
 * Renders the Real-Time Extension Watchdog Alert Banner (#popup-ext-alert-banner)
 * when a newly installed or enabled extension has triggered an alert.
 */
function renderExtensionAlertBanner(report) {
  const banner = document.getElementById('popup-ext-alert-banner');
  const alerts = Array.isArray(report.extensionAlerts) ? report.extensionAlerts : [];

  if (alerts.length === 0) {
    banner.classList.add('hidden');
    banner.innerHTML = '';
    return;
  }

  const alert = alerts[0];
  const isModerate = alert.riskScore < 50;
  banner.className = `ext-alert-banner ${isModerate ? 'alert-moderate' : ''}`;
  const reasonsLine =
    alert.riskReasonsFi && alert.riskReasonsFi.length > 0
      ? `<div class="ext-alert-reasons">${escapeHtml(alert.riskReasonsFi.slice(0, 2).join(' • '))}</div>`
      : '';

  banner.innerHTML = `
    <div class="ext-alert-header">
      <div class="ext-alert-title">
        <span>Laajennusvahti: ${escapeHtml(alert.eventLabelFi)}</span>
      </div>
      <span class="badge ${isModerate ? 'badge-warning' : 'badge-danger'}">
        Riski ${escapeHtml(alert.riskScore)}/100
      </span>
    </div>
    <div class="ext-alert-body">
      <strong>${escapeHtml(alert.name)}</strong> <span class="badge badge-neutral">v${escapeHtml(alert.version)}</span>
      ${reasonsLine}
    </div>
    <div class="ext-alert-actions">
      <button
        type="button"
        class="btn btn-xs btn-danger"
        data-alert-disable-ext="${escapeHtml(alert.extId)}"
        data-alert-id="${escapeHtml(alert.id)}"
      >
        Poista käytöstä
      </button>
      <button
        type="button"
        class="btn btn-xs"
        data-alert-dismiss="${escapeHtml(alert.id)}"
        data-alert-ext="${escapeHtml(alert.extId)}"
      >
        Kuittaa
      </button>
    </div>
  `;

  banner.querySelectorAll('button[data-alert-disable-ext]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const extId = btn.getAttribute('data-alert-disable-ext');
      const alertId = btn.getAttribute('data-alert-id');
      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'TOGGLE_EXTENSION',
          tabId: currentTab?.id,
          extensionId: extId,
          id: extId,
          enabled: false
        });
        await chrome.runtime.sendMessage({
          type: 'DISMISS_EXTENSION_ALERT',
          tabId: currentTab?.id,
          alertId,
          id: alertId,
          extId
        });
        showToast(`Laajennus ${alert.name} poistettiin käytöstä`, 'success');
        await loadPopupReport();
      } catch (err) {
        console.error(err);
        showToast('Laajennuksen poistaminen käytöstä epäonnistui', 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });

  banner.querySelectorAll('button[data-alert-dismiss]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const alertId = btn.getAttribute('data-alert-dismiss');
      const extId = btn.getAttribute('data-alert-ext');
      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'DISMISS_EXTENSION_ALERT',
          tabId: currentTab?.id,
          alertId,
          id: alertId,
          extId
        });
        showToast('Laajennushälytys kuitattu', 'success');
        await loadPopupReport();
      } catch (err) {
        console.error(err);
      } finally {
        btn.disabled = false;
      }
    });
  });
}

/**
 * Builds and renders up to 5 highest-risk threats (trackers, tracking cookies, fingerprinting APIs)
 * with direct one-click Estä / Salli / Poista buttons.
 */
function renderTopThreats(report) {
  const container = document.getElementById('top-threats-list');
  const candidates = [];

  const riskWeight = { high: 3, medium: 2, low: 1 };

  // Unblocked & blocked trackers
  for (const t of report.trackers) {
    candidates.push({
      kind: 'tracker',
      priority: (t.blocked ? 0 : 10) + (riskWeight[t.risk] || 2) * 3 + Math.min(5, t.count || 1),
      title: t.domain,
      subtitle: `${t.company} • ${t.categoryFi} (${t.count} pyyntöä)`,
      badgeText: t.blocked ? 'Estetty' : t.cnameCloakingSuspected ? 'CNAME-naamioitu' : t.categoryFi,
      badgeClass: t.blocked ? 'badge-safe' : t.risk === 'high' ? 'badge-danger' : 'badge-warning',
      actionLabel: t.blocked ? 'Salli' : 'Estä',
      actionClass: t.blocked ? 'btn-xs' : 'btn-xs btn-danger',
      payload: t
    });
  }

  // Fingerprinting attempts
  for (const fp of report.fingerprints) {
    candidates.push({
      kind: 'fingerprint',
      priority: 12 + (riskWeight[fp.risk] || 3) * 2,
      title: fp.api,
      subtitle: `${fp.categoryFi} (${fp.count} kutsua)`,
      badgeText: fp.blocked ? 'Kohinasuojattu' : 'Sormenjälki',
      badgeClass: fp.blocked ? 'badge-info' : 'badge-danger',
      actionLabel: report.settings.fingerprintShieldEnabled ? 'Suojattu' : 'Suojaa',
      actionClass: report.settings.fingerprintShieldEnabled ? 'btn-xs btn-safe' : 'btn-xs btn-danger',
      payload: fp
    });
  }

  // Tracking cookies
  for (const c of report.cookies.filter((ck) => ck.isTracker || ck.isThirdParty)) {
    candidates.push({
      kind: 'cookie',
      priority: (c.isTracker ? 11 : 6) + (riskWeight[c.risk] || 2),
      title: c.name,
      subtitle: `Eväste • ${c.domain}${c.trackerName ? ` (${c.trackerName})` : ''}`,
      badgeText: c.isTracker ? 'Seurantaeväste' : '3. osapuoli',
      badgeClass: c.isTracker ? 'badge-danger' : 'badge-warning',
      actionLabel: 'Poista',
      actionClass: 'btn-xs btn-danger',
      payload: c
    });
  }

  candidates.sort((a, b) => b.priority - a.priority);
  const topItems = candidates.slice(0, 5);

  if (topItems.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei havaittuja seurantauhkia</div>
        <div class="empty-state-desc">Tällä sivustolla ei havaittu aktiivisia seuraimia tai seurantaevästeitä.</div>
      </div>
    `;
    return;
  }

  container.innerHTML = topItems
    .map(
      (item, idx) => `
      <div class="threat-item">
        <div class="threat-info">
          <div class="threat-name-row">
            <span class="threat-name" title="${escapeHtml(item.title)}">${escapeHtml(item.title)}</span>
            <span class="badge ${escapeHtml(item.badgeClass)}">${escapeHtml(item.badgeText)}</span>
          </div>
          <div class="threat-meta">${escapeHtml(item.subtitle)}</div>
        </div>
        <button
          type="button"
          class="btn ${escapeHtml(item.actionClass)}"
          data-threat-idx="${idx}"
        >${escapeHtml(item.actionLabel)}</button>
      </div>
    `
    )
    .join('');

  container.querySelectorAll('button[data-threat-idx]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const idx = Number(btn.getAttribute('data-threat-idx'));
      const item = topItems[idx];
      if (!item || !currentTab) return;

      btn.disabled = true;
      try {
        if (item.kind === 'tracker') {
          const nextBlockState = !item.payload.blocked;
          await chrome.runtime.sendMessage({
            type: 'TOGGLE_DOMAIN_BLOCK',
            tabId: currentTab.id,
            domain: item.payload.domain,
            hostname: item.payload.domain,
            block: nextBlockState,
            enabled: nextBlockState
          });
          showToast(
            nextBlockState
              ? `Estettiin seurain: ${item.payload.domain}`
              : `Sallittiin toimialue: ${item.payload.domain}`,
            nextBlockState ? 'success' : 'warning'
          );
        } else if (item.kind === 'cookie') {
          await chrome.runtime.sendMessage({
            type: 'DELETE_COOKIE',
            tabId: currentTab.id,
            cookie: item.payload,
            name: item.payload.name,
            domain: item.payload.domain,
            path: item.payload.path,
            secure: item.payload.secure,
            storeId: item.payload.storeId,
            url: item.payload.url || currentTab.url
          });
          showToast(`Poistettiin eväste: ${item.payload.name}`, 'success');
        } else if (item.kind === 'fingerprint') {
          const nextShield = !currentReport.settings.fingerprintShieldEnabled;
          await chrome.runtime.sendMessage({
            type: 'TOGGLE_FINGERPRINT_SHIELD',
            tabId: currentTab.id,
            enabled: nextShield
          });
          showToast(
            nextShield ? 'Sormenjälkisuojaus kytketty päälle' : 'Sormenjälkisuojaus kytketty pois',
            nextShield ? 'success' : 'warning'
          );
        }
        await loadPopupReport();
      } catch (err) {
        console.error('Toiminto epäonnistui:', err);
        showToast('Toiminto epäonnistui', 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });
}

/**
 * Registers UI event listeners for Popup controls.
 */
function setupEventListeners() {
  // Global blocking switch
  document.getElementById('toggle-global-blocking').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_GLOBAL_BLOCKING',
        tabId: currentTab?.id,
        enabled
      });
      showToast(
        enabled ? 'Globaali seurainten esto kytketty päälle' : 'Globaali seurainten esto keskeytetty',
        enabled ? 'success' : 'warning'
      );
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Asetuksen tallennus epäonnistui', 'error');
    }
  });

  // Fingerprint shield switch
  document.getElementById('toggle-fp-shield').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_FINGERPRINT_SHIELD',
        tabId: currentTab?.id,
        enabled
      });
      showToast(
        enabled ? 'Aktiivinen sormenjälkisuojaus päällä' : 'Sormenjälkisuojaus pois päältä',
        enabled ? 'success' : 'warning'
      );
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Asetuksen tallennus epäonnistui', 'error');
    }
  });

  // URL tracking parameter cleaning switch
  document.getElementById('toggle-url-cleaning').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_URL_CLEANING',
        tabId: currentTab?.id,
        enabled
      });
      showToast(
        enabled ? 'URL-seurantaparametrien siivous päällä' : 'URL-seurantaparametrien siivous pois päältä',
        enabled ? 'success' : 'warning'
      );
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('URL-siivousasetuksen tallennus epäonnistui', 'error');
    }
  });

  // Site protection profile switcher (both select dropdown and 3-pill buttons)
  const applyProtectionProfile = async (profileId) => {
    if (!currentTab || !currentReport) return;
    const meta = getProfileMeta(profileId);
    try {
      await chrome.runtime.sendMessage({
        type: 'SET_PROTECTION_PROFILE',
        tabId: currentTab.id,
        profile: meta.id,
        scope: 'site',
        hostname: currentReport.hostname,
        domain: currentReport.hostname
      });
      showToast(`Suojausprofiili vaihdettu: ${meta.labelFi}`, 'success');
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Suojausprofiilin vaihto epäonnistui', 'error');
    }
  };

  document.getElementById('select-protection-profile').addEventListener('change', (e) => {
    applyProtectionProfile(e.target.value);
  });

  document.querySelectorAll('#popup-profile-pills .profile-pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const profileId = btn.getAttribute('data-profile');
      if (profileId) applyProtectionProfile(profileId);
    });
  });

  // Site allowlist switch
  document.getElementById('toggle-site-allowlist').addEventListener('change', async (e) => {
    if (!currentReport || !currentTab) return;
    const allowlisted = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_SITE_ALLOWLIST',
        tabId: currentTab.id,
        domain: currentReport.hostname,
        hostname: currentReport.hostname,
        site: currentReport.hostname,
        allowlisted,
        enabled: allowlisted
      });
      showToast(
        allowlisted
          ? `Sivusto ${currentReport.hostname} lisättiin sallittujen listalle`
          : `Suojaus palautettu sivustolle ${currentReport.hostname}`,
        allowlisted ? 'warning' : 'success'
      );
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Sivustokohtaisen asetuksen muutos epäonnistui', 'error');
    }
  });

  // Block all detected trackers on tab
  document.getElementById('btn-block-all-trackers').addEventListener('click', async () => {
    if (!currentTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'BLOCK_ALL_TAB_TRACKERS',
        tabId: currentTab.id
      });
      showToast('Kaikki havaitut seuraimet lisättiin estolistalle', 'success');
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Seurainten esto epäonnistui', 'error');
    }
  });

  // Clean tracking cookies + tracking storage keys
  document.getElementById('btn-clean-tracking-cookies').addEventListener('click', async () => {
    if (!currentTab || !currentReport) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'DELETE_COOKIES_BULK',
        tabId: currentTab.id,
        mode: 'tracking',
        filter: 'tracking',
        target: 'tracking',
        domain: currentReport.hostname,
        hostname: currentReport.hostname,
        url: currentTab.url
      });
      await chrome.runtime.sendMessage({
        type: 'CLEAR_STORAGE',
        tabId: currentTab.id,
        target: 'tracking',
        mode: 'tracking',
        area: 'tracking'
      });
      showToast('Seurantaevästeet ja seurantatunnisteet siivottu', 'success');
      await loadPopupReport();
    } catch (err) {
      console.error(err);
      showToast('Evästeiden siivous epäonnistui', 'error');
    }
  });

  // Manual refresh scan button
  document.getElementById('btn-refresh-popup').addEventListener('click', async () => {
    if (!currentTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'REFRESH_TAB_SCAN',
        tabId: currentTab.id
      });
      await loadPopupReport();
      showToast('Sivuston skannaus päivitetty', 'success');
    } catch {
      await loadPopupReport();
    }
  });

  // Open Side Panel button (Mandatory explicit trigger per MV3 rules)
  document.getElementById('btn-open-sidepanel').addEventListener('click', async () => {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab && tab.windowId !== undefined) {
        await chrome.sidePanel.open({ windowId: tab.windowId });
        window.close();
      }
    } catch (err) {
      console.error('Sivupaneelin avaaminen epäonnistui:', err);
      showToast('Sivupaneelin avaaminen epäonnistui', 'error');
    }
  });

  // Open Interactive Test Bench button
  document.getElementById('btn-open-testbench').addEventListener('click', async () => {
    try {
      const testBenchUrl = chrome.runtime.getURL('test/tracker-test-bench.html');
      await chrome.tabs.create({ url: testBenchUrl });
      window.close();
    } catch (err) {
      console.error('Testipenkin avaaminen epäonnistui:', err);
      showToast('Testipenkin avaaminen epäonnistui', 'error');
    }
  });

  // Listen for live TAB_REPORT_UPDATED and EXTENSION_ALERT_CREATED broadcasts from background
  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === 'TAB_REPORT_UPDATED') {
      if (!currentTab || !message.tabId || message.tabId === currentTab.id) {
        loadPopupReport();
      }
    } else if (message?.type === 'EXTENSION_ALERT_CREATED') {
      loadPopupReport();
    }
  });
}

document.addEventListener('DOMContentLoaded', async () => {
  setupEventListeners();
  await loadPopupReport();
});
