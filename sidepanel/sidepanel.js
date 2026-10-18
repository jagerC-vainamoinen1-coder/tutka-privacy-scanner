/**
 * Tutka — Yksityisyys- ja Seurantavahti
 * Side Panel Deep Inspection Workbench (sidepanel/sidepanel.js)
 */

import {
  escapeHtml,
  formatBytes,
  getGradeClass,
  getProfileMeta,
  getRiskMeta,
  normalizeTabReport,
  showToast
} from '../shared/ui-helpers.js';

let activeTab = null;
let currentReport = null;

// UI filter state
let trackerCategoryFilter = 'all';
let trackerSearchQuery = '';
let cookieFilterMode = 'all';
let cookieSearchQuery = '';
let extensionSearchQuery = '';

/**
 * Queries the active tab in the current window and fetches its complete privacy report.
 */
async function loadSidePanelReport() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) return;
    activeTab = tab;

    const rawResponse = await chrome.runtime.sendMessage({
      type: 'GET_TAB_REPORT',
      tabId: tab.id,
      url: tab.url || ''
    });

    currentReport = normalizeTabReport(rawResponse, tab);
    renderWorkbench(currentReport);
  } catch (err) {
    console.error('Virhe ladattaessa sivupaneelin raporttia:', err);
    if (activeTab) {
      currentReport = normalizeTabReport({}, activeTab);
      renderWorkbench(currentReport);
    }
  }
}

/**
 * Renders the top summary bar, toggles, tab badges, and all 5 inspection panes.
 */
function renderWorkbench(report) {
  // Real-time Extension Watchdog Alert Banner
  renderSidePanelExtensionAlert(report);

  // Header & Summary Strip
  document.getElementById('sp-active-domain').textContent = report.hostname || 'Tuntematon sivusto';
  document.getElementById('sp-active-domain').title = report.url || report.hostname;

  const isProtected = report.settings.globalBlockingEnabled && !report.settings.siteAllowlisted;
  document.getElementById('sp-pulse-dot').classList.toggle('paused', !isProtected);

  const gradeBadge = document.getElementById('sp-grade-badge');
  gradeBadge.className = `sp-grade-badge ${getGradeClass(report.grade)}`;
  gradeBadge.textContent = report.grade;

  document.getElementById('sp-score-num').textContent = `${report.score} / 100 pistettä`;

  const riskMeta = getRiskMeta(report.riskLevel);
  const riskPill = document.getElementById('sp-risk-pill');
  riskPill.className = `risk-pill ${riskMeta.pillClass}`;
  riskPill.textContent = riskMeta.label;

  const blockedCount = report.trackers.filter((t) => t.blocked).length;
  const trackingCookiesCount = report.cookies.filter((c) => c.isTracker || c.isThirdParty).length;
  const fpTotalCalls = report.fingerprints.reduce((acc, f) => acc + (f.count || 1), 0);
  const strippedCount = report.strippedParams.length;
  const activeProfile = report.settings.siteProfile || report.settings.protectionProfile || 'strict';
  const profileMeta = getProfileMeta(activeProfile);

  document.getElementById('sp-summary-line').textContent = report.isRestrictedPage
    ? 'Selaimen sisäinen sivu — laajennusauditointi käytettävissä'
    : `${profileMeta.labelFi} • ${report.trackers.length} seurainta (${blockedCount} estetty) • ${strippedCount} URL-parametria siivottu • ${trackingCookiesCount} seuranta-/3p-evästettä • ${fpTotalCalls} sormenjälkiyritystä`;

  // Sync toggles & profile selector
  const profileSelect = document.getElementById('sp-profile-selector');
  profileSelect.value = profileMeta.id;
  profileSelect.disabled = report.isRestrictedPage;

  document.getElementById('sp-toggle-global').checked = Boolean(report.settings.globalBlockingEnabled);
  document.getElementById('sp-toggle-fp-shield').checked = Boolean(report.settings.fingerprintShieldEnabled);
  document.getElementById('sp-pane-fp-toggle').checked = Boolean(report.settings.fingerprintShieldEnabled);
  document.getElementById('sp-toggle-url-clean').checked = Boolean(report.settings.urlCleaningEnabled);

  const siteAllowToggle = document.getElementById('sp-toggle-site-allow');
  siteAllowToggle.checked = Boolean(report.settings.siteAllowlisted);
  siteAllowToggle.disabled = report.isRestrictedPage;

  // Navigation Tab Counts
  document.getElementById('tab-count-trackers').textContent = String(report.trackers.length + strippedCount);
  document.getElementById('tab-count-cookies').textContent = String(report.cookies.length);
  const fpAndDomTotal =
    report.fingerprints.length +
    report.dom.pixels.length +
    report.dom.iframes.length +
    report.dom.injectedExtensions.length;
  document.getElementById('tab-count-fp').textContent = String(fpAndDomTotal);

  const storageTotal =
    report.storage.localStorage.length +
    report.storage.sessionStorage.length +
    report.storage.indexedDB.length +
    report.storage.caches.length +
    report.storage.serviceWorkers.length;
  document.getElementById('tab-count-storage').textContent = String(storageTotal);
  document.getElementById('tab-count-extensions').textContent = String(report.extensions.length);

  // Render all 5 tabs
  renderTrackersTab(report);
  renderCookiesTab(report);
  renderFingerprintsTab(report);
  renderStorageTab(report);
  renderExtensionsTab(report);
}

/**
 * Renders the Real-Time Extension Watchdog Alert Banner (#sp-ext-alert-banner) in Side Panel.
 */
function renderSidePanelExtensionAlert(report) {
  const banner = document.getElementById('sp-ext-alert-banner');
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
      ? `<div class="ext-alert-reasons">${escapeHtml(alert.riskReasonsFi.join(' • '))}</div>`
      : '';

  banner.innerHTML = `
    <div class="ext-alert-header">
      <div class="ext-alert-title">
        <span>Laajennusvahti: ${escapeHtml(alert.eventLabelFi)}</span>
      </div>
      <span class="badge ${isModerate ? 'badge-warning' : 'badge-danger'}">
        Riskipisteet ${escapeHtml(alert.riskScore)}/100 (${escapeHtml(alert.riskLevel)})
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
        data-sp-alert-disable="${escapeHtml(alert.extId)}"
        data-sp-alert-id="${escapeHtml(alert.id)}"
      >
        Poista käytöstä
      </button>
      <button
        type="button"
        class="btn btn-xs"
        data-sp-alert-dismiss="${escapeHtml(alert.id)}"
        data-sp-alert-ext="${escapeHtml(alert.extId)}"
      >
        Kuittaa
      </button>
    </div>
  `;

  banner.querySelectorAll('button[data-sp-alert-disable]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const extId = btn.getAttribute('data-sp-alert-disable');
      const alertId = btn.getAttribute('data-sp-alert-id');
      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'TOGGLE_EXTENSION',
          tabId: activeTab?.id,
          extensionId: extId,
          id: extId,
          enabled: false
        });
        await chrome.runtime.sendMessage({
          type: 'DISMISS_EXTENSION_ALERT',
          tabId: activeTab?.id,
          alertId,
          id: alertId,
          extId
        });
        showToast(`Laajennus ${alert.name} poistettiin käytöstä`, 'success');
        await loadSidePanelReport();
      } catch (err) {
        console.error(err);
        showToast('Laajennuksen poistaminen käytöstä epäonnistui', 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });

  banner.querySelectorAll('button[data-sp-alert-dismiss]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const alertId = btn.getAttribute('data-sp-alert-dismiss');
      const extId = btn.getAttribute('data-sp-alert-ext');
      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'DISMISS_EXTENSION_ALERT',
          tabId: activeTab?.id,
          alertId,
          id: alertId,
          extId
        });
        showToast('Laajennushälytys kuitattu', 'success');
        await loadSidePanelReport();
      } catch (err) {
        console.error(err);
      } finally {
        btn.disabled = false;
      }
    });
  });
}

/**
 * TAB 1: Verkkoseuraimet (Trackers) & Siivotut URL-seurantaparametrit
 */
function renderTrackersTab(report) {
  // 1. Cleaned / Detected URL Tracking Parameters (#list-stripped-params)
  const strippedContainer = document.getElementById('list-stripped-params');
  if (report.strippedParams.length === 0) {
    strippedContainer.innerHTML = `
      <div class="empty-state" style="padding: 12px;">
        <div class="empty-state-title">Ei havaittuja URL-seurantaparametreja</div>
        <div class="empty-state-desc">Osoiterivillä ei havaittu utm_*, fbclid, gclid, msclkid tai muita klikkausseurantatunnisteita.</div>
      </div>
    `;
  } else {
    strippedContainer.innerHTML = report.strippedParams
      .map(
        (param) => `
        <div class="inspector-card card-blocked">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">?${escapeHtml(param.name)}${param.value ? `=${escapeHtml(param.value.slice(0, 42))}` : ''}</div>
              <div class="card-subtitle">${escapeHtml(param.trackerName)} • ${escapeHtml(param.categoryFi)}</div>
            </div>
            <span class="badge badge-safe">Siivottu osoitteesta</span>
          </div>
        </div>
      `
      )
      .join('');
  }

  // 2. Third-party Network Trackers (#list-trackers)
  const container = document.getElementById('list-trackers');
  const query = trackerSearchQuery.trim().toLowerCase();

  const filtered = report.trackers.filter((t) => {
    if (trackerCategoryFilter !== 'all' && t.category !== trackerCategoryFilter) {
      return false;
    }
    if (query) {
      const hay = `${t.domain} ${t.company} ${t.categoryFi}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei suodattimeen sopivia verkkoseuraimia</div>
        <div class="empty-state-desc">
          ${report.trackers.length === 0
            ? 'Sivustolla ei ole havaittu kolmannen osapuolen seurantapyyntöjä.'
            : 'Kokeile tyhjentää hakukenttä tai vaihtaa luokkasuodatinta.'}
        </div>
      </div>
    `;
    return;
  }

  container.innerHTML = filtered
    .map((t, idx) => {
      const riskMeta = getRiskMeta(t.risk);
      const cardBorderClass = t.blocked
        ? 'card-blocked'
        : t.risk === 'high'
          ? 'card-high-risk'
          : 'card-medium-risk';

      const cnameBadge = t.cnameCloakingSuspected
        ? `<span class="badge badge-danger" title="Ensimmäisen osapuolen alitoimialueeksi naamioitu seurain">CNAME-naamiointiepäily</span>`
        : '';
      const etagBadge = t.etagTracking
        ? `<span class="badge badge-warning" title="Kolmannen osapuolen ETag-tunniste voi seurata ilman evästeitä">ETag-seuranta</span>`
        : '';

      const sampleUrlsHtml =
        t.sampleUrls && t.sampleUrls.length > 0
          ? `<div class="card-detail-box">${t.sampleUrls.slice(0, 3).map((u) => escapeHtml(u)).join('<br>')}</div>`
          : '';

      return `
        <div class="inspector-card ${cardBorderClass}">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">${escapeHtml(t.domain)}</div>
              <div class="card-subtitle">${escapeHtml(t.company)}</div>
            </div>
            <button
              type="button"
              class="btn btn-xs ${t.blocked ? 'btn-safe' : 'btn-danger'}"
              data-tracker-domain="${escapeHtml(t.domain)}"
              data-tracker-blocked="${t.blocked ? 'true' : 'false'}"
              data-idx="${idx}"
            >
              ${t.blocked ? 'Estetty (Salli)' : 'Estä seurain'}
            </button>
          </div>
          <div class="card-badges-row">
            <span class="badge badge-info">${escapeHtml(t.categoryFi)}</span>
            <span class="badge ${riskMeta.badgeClass}">${escapeHtml(riskMeta.label)}</span>
            <span class="badge badge-neutral">${escapeHtml(t.count)} pyyntöä</span>
            ${t.blocked ? '<span class="badge badge-safe">Estetty säännöllä</span>' : '<span class="badge badge-warning">Sallittu</span>'}
            ${cnameBadge}
            ${etagBadge}
          </div>
          ${sampleUrlsHtml}
        </div>
      `;
    })
    .join('');

  container.querySelectorAll('button[data-tracker-domain]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!activeTab) return;
      const domain = btn.getAttribute('data-tracker-domain');
      const currentlyBlocked = btn.getAttribute('data-tracker-blocked') === 'true';
      const nextBlockState = !currentlyBlocked;

      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'TOGGLE_DOMAIN_BLOCK',
          tabId: activeTab.id,
          domain,
          hostname: domain,
          block: nextBlockState,
          enabled: nextBlockState
        });
        showToast(
          nextBlockState
            ? `Toimialue ${domain} lisättiin estolistalle`
            : `Toimialueen ${domain} esto poistettiin`,
          nextBlockState ? 'success' : 'warning'
        );
        await loadSidePanelReport();
      } catch (err) {
        console.error(err);
        showToast('Seuraimen tilan muuttaminen epäonnistui', 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });
}

/**
 * TAB 2: Evästeet (Cookies)
 */
function renderCookiesTab(report) {
  const container = document.getElementById('list-cookies');
  const query = cookieSearchQuery.trim().toLowerCase();

  const filtered = report.cookies.filter((c) => {
    if (cookieFilterMode === 'tracking' && !c.isTracker) return false;
    if (cookieFilterMode === 'thirdParty' && !c.isThirdParty) return false;
    if (cookieFilterMode === 'firstParty' && c.isThirdParty) return false;
    if (query) {
      const hay = `${c.name} ${c.domain} ${c.trackerName} ${c.categoryFi}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei näytettäviä evästeitä</div>
        <div class="empty-state-desc">Valitulla suodattimella ei löytynyt yhtään evästettä tältä sivustolta.</div>
      </div>
    `;
    return;
  }

  container.innerHTML = filtered
    .map((c, idx) => {
      const borderClass = c.isTracker
        ? 'card-high-risk'
        : c.isThirdParty
          ? 'card-medium-risk'
          : '';

      return `
        <div class="inspector-card ${borderClass}">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">${escapeHtml(c.name)}</div>
              <div class="card-subtitle">${escapeHtml(c.domain)}${c.trackerName ? ` • ${escapeHtml(c.trackerName)}` : ''}</div>
            </div>
            <button
              type="button"
              class="btn btn-xs btn-danger"
              data-cookie-idx="${idx}"
            >
              Poista
            </button>
          </div>
          <div class="card-badges-row">
            ${c.isTracker ? '<span class="badge badge-danger">Seurantaeväste</span>' : ''}
            ${c.isThirdParty ? '<span class="badge badge-warning">3. osapuoli</span>' : '<span class="badge badge-safe">1. osapuoli</span>'}
            ${c.session ? '<span class="badge badge-neutral">Istunto</span>' : '<span class="badge badge-neutral">Pysyvä</span>'}
            ${c.httpOnly ? '<span class="badge badge-info">HttpOnly</span>' : ''}
            ${c.secure ? '<span class="badge badge-safe">Secure</span>' : ''}
            <span class="badge badge-neutral">SameSite: ${escapeHtml(c.sameSite)}</span>
          </div>
          ${c.valuePreview ? `<div class="card-detail-box">Arvo: ${escapeHtml(c.valuePreview)}</div>` : ''}
        </div>
      `;
    })
    .join('');

  container.querySelectorAll('button[data-cookie-idx]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!activeTab) return;
      const idx = Number(btn.getAttribute('data-cookie-idx'));
      const cookie = filtered[idx];
      if (!cookie) return;

      btn.disabled = true;
      try {
        await chrome.runtime.sendMessage({
          type: 'DELETE_COOKIE',
          tabId: activeTab.id,
          cookie,
          name: cookie.name,
          domain: cookie.domain,
          path: cookie.path,
          secure: cookie.secure,
          storeId: cookie.storeId,
          url: cookie.url || activeTab.url
        });
        showToast(`Poistettiin eväste: ${cookie.name}`, 'success');
        await loadSidePanelReport();
      } catch (err) {
        console.error(err);
        showToast('Evästeen poistaminen epäonnistui', 'error');
      } finally {
        btn.disabled = false;
      }
    });
  });
}

/**
 * TAB 3: Sormenjälki & DOM (Fingerprinting, Pixels, Iframes, Injected Extensions)
 */
function renderFingerprintsTab(report) {
  const fpContainer = document.getElementById('list-fingerprints');
  const domContainer = document.getElementById('list-dom-trackers');
  const injContainer = document.getElementById('list-injected-extensions');

  // 1. Fingerprinting API Calls
  if (report.fingerprints.length === 0) {
    fpContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei havaittua sormenjälkiseurantaa</div>
        <div class="empty-state-desc">Sivusto ei ole kutsunut Canvas-, WebGL-, AudioContext- tai laitteistoprofiloinnin rajapintoja.</div>
      </div>
    `;
  } else {
    fpContainer.innerHTML = report.fingerprints
      .map((fp) => {
        const riskMeta = getRiskMeta(fp.risk);
        return `
          <div class="inspector-card ${fp.blocked ? 'card-blocked' : 'card-high-risk'}">
            <div class="card-header-row">
              <div>
                <div class="card-title-mono">${escapeHtml(fp.api)}</div>
                <div class="card-subtitle">${escapeHtml(fp.categoryFi)}</div>
              </div>
              <span class="badge ${fp.blocked ? 'badge-safe' : 'badge-danger'}">
                ${fp.blocked ? 'Kohinasuojattu / Torjuttu' : 'Havaittu'}
              </span>
            </div>
            <div class="card-badges-row">
              <span class="badge ${riskMeta.badgeClass}">${escapeHtml(riskMeta.label)}</span>
              <span class="badge badge-neutral">${escapeHtml(fp.count)} kutsua</span>
            </div>
            ${fp.detail ? `<div class="card-detail-box">${escapeHtml(fp.detail)}</div>` : ''}
          </div>
        `;
      })
      .join('');
  }

  // 2. Tracking Pixels & External Iframes
  const domItems = [
    ...report.dom.pixels.map((p) => ({
      typeLabel: 'Seurantapikseli (1x1)',
      badgeClass: 'badge-danger',
      url: typeof p === 'string' ? p : p.url || p.src || '',
      domain: typeof p === 'string' ? '' : p.domain || p.hostname || '',
      reason: typeof p === 'object' ? p.reason || p.indicator || 'Piilotettu 1x1 kuvaelementti' : 'Piilotettu 1x1 pikseli'
    })),
    ...report.dom.iframes.map((f) => ({
      typeLabel: 'Ulkoinen kehys (iframe)',
      badgeClass: 'badge-warning',
      url: typeof f === 'string' ? f : f.url || f.src || '',
      domain: typeof f === 'string' ? '' : f.domain || f.hostname || '',
      reason: 'Kolmannen osapuolen upotettu kehys'
    }))
  ];

  if (domItems.length === 0) {
    domContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei piilotettuja seurantapikseleitä tai ulkoisia kehyksiä</div>
        <div class="empty-state-desc">DOM-skannaus ei löytänyt 1x1-seurantakuvia tai kolmannen osapuolen kehyksiä.</div>
      </div>
    `;
  } else {
    domContainer.innerHTML = domItems
      .map(
        (item) => `
        <div class="inspector-card card-medium-risk">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">${escapeHtml(item.domain || item.url)}</div>
              <div class="card-subtitle">${escapeHtml(item.reason)}</div>
            </div>
            <span class="badge ${escapeHtml(item.badgeClass)}">${escapeHtml(item.typeLabel)}</span>
          </div>
          ${item.url ? `<div class="card-detail-box">${escapeHtml(item.url)}</div>` : ''}
        </div>
      `
      )
      .join('');
  }

  // 3. Injected Browser Extension Scripts in DOM
  if (report.dom.injectedExtensions.length === 0) {
    injContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei DOM-injektoituja laajennusresursseja</div>
        <div class="empty-state-desc">Mikään ulkopuolinen selainlaajennus ei ole lisännyt skriptejä sivun DOM-puuhun.</div>
      </div>
    `;
  } else {
    injContainer.innerHTML = report.dom.injectedExtensions
      .map((inj) => {
        const extId = typeof inj === 'string' ? inj : inj.extensionId || inj.id || '';
        const matchedExt = report.extensions.find((e) => e.id === extId);
        const title = matchedExt ? `${matchedExt.name} (${extId})` : extId;
        const src = typeof inj === 'object' ? inj.src || inj.url || '' : '';
        return `
          <div class="inspector-card card-medium-risk">
            <div class="card-header-row">
              <div>
                <div class="card-title-mono">${escapeHtml(title)}</div>
                <div class="card-subtitle">Laajennus injektoi elementin tälle verkkosivulle</div>
              </div>
              <span class="badge badge-purple">chrome-extension://</span>
            </div>
            ${src ? `<div class="card-detail-box">${escapeHtml(src)}</div>` : ''}
          </div>
        `;
      })
      .join('');
  }
}

/**
 * TAB 4: Tallennustila (LocalStorage, SessionStorage, IndexedDB, Caches, ServiceWorkers)
 */
function renderStorageTab(report) {
  const kvContainer = document.getElementById('list-storage-kv');
  const advContainer = document.getElementById('list-storage-advanced');

  const allKv = [
    ...report.storage.localStorage,
    ...report.storage.sessionStorage
  ];

  if (allKv.length === 0) {
    kvContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">LocalStorage ja SessionStorage ovat tyhjiä</div>
        <div class="empty-state-desc">Sivusto ei ole tallentanut avain-arvo-pareja selaimen paikalliseen muistiin.</div>
      </div>
    `;
  } else {
    kvContainer.innerHTML = allKv
      .map(
        (item, idx) => `
        <div class="inspector-card ${item.isTracker ? 'card-high-risk' : ''}">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">${escapeHtml(item.key)}</div>
              <div class="card-subtitle">
                ${escapeHtml(item.storageArea)} • ${escapeHtml(formatBytes(item.sizeBytes))}
                ${item.trackerName ? ` • ${escapeHtml(item.trackerName)}` : ''}
              </div>
            </div>
            <button
              type="button"
              class="btn btn-xs btn-danger"
              data-storage-idx="${idx}"
            >
              Poista avain
            </button>
          </div>
          <div class="card-badges-row">
            <span class="badge ${item.isTracker ? 'badge-danger' : 'badge-neutral'}">
              ${escapeHtml(item.categoryFi)}
            </span>
            <span class="badge badge-info">${escapeHtml(item.storageArea)}</span>
          </div>
          ${item.valuePreview ? `<div class="card-detail-box">${escapeHtml(item.valuePreview)}</div>` : ''}
        </div>
      `
      )
      .join('');

    kvContainer.querySelectorAll('button[data-storage-idx]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!activeTab) return;
        const idx = Number(btn.getAttribute('data-storage-idx'));
        const item = allKv[idx];
        if (!item) return;

        btn.disabled = true;
        try {
          await chrome.runtime.sendMessage({
            type: 'CLEAR_STORAGE',
            tabId: activeTab.id,
            target: item.storageArea,
            area: item.storageArea,
            keys: [item.key]
          });
          showToast(`Poistettiin tallennusavain: ${item.key}`, 'success');
          await loadSidePanelReport();
        } catch (err) {
          console.error(err);
          showToast('Avaimen poistaminen epäonnistui', 'error');
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  // IndexedDB, CacheStorage & Service Workers
  const advCards = [];
  for (const db of report.storage.indexedDB) {
    const dbName = typeof db === 'string' ? db : db.name || 'IndexedDB';
    const dbVer = typeof db === 'object' && db.version ? ` (v${db.version})` : '';
    advCards.push(`
      <div class="inspector-card">
        <div class="card-header-row">
          <div>
            <div class="card-title-mono">${escapeHtml(dbName)}${escapeHtml(dbVer)}</div>
            <div class="card-subtitle">IndexedDB-selaintietokanta</div>
          </div>
          <span class="badge badge-purple">IndexedDB</span>
        </div>
      </div>
    `);
  }

  for (const cacheName of report.storage.caches) {
    const cName = typeof cacheName === 'string' ? cacheName : cacheName.name || 'Cache';
    advCards.push(`
      <div class="inspector-card">
        <div class="card-header-row">
          <div>
            <div class="card-title-mono">${escapeHtml(cName)}</div>
            <div class="card-subtitle">CacheStorage-välimuisti</div>
          </div>
          <span class="badge badge-info">CacheStorage</span>
        </div>
      </div>
    `);
  }

  for (const sw of report.storage.serviceWorkers) {
    const scope = typeof sw === 'string' ? sw : sw.scope || sw.scriptURL || 'Service Worker';
    const scriptUrl = typeof sw === 'object' ? sw.scriptURL || '' : '';
    advCards.push(`
      <div class="inspector-card card-medium-risk">
        <div class="card-header-row">
          <div>
            <div class="card-title-mono">${escapeHtml(scope)}</div>
            <div class="card-subtitle">Rekisteröity taustapalvelu (Service Worker)</div>
          </div>
          <span class="badge badge-warning">Service Worker</span>
        </div>
        ${scriptUrl ? `<div class="card-detail-box">${escapeHtml(scriptUrl)}</div>` : ''}
      </div>
    `);
  }

  if (advCards.length === 0) {
    advContainer.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei IndexedDB-tietokantoja tai Service Workereita</div>
        <div class="empty-state-desc">Sivustolla ei havaittu pysyviä tietokantoja tai taustapalveluita.</div>
      </div>
    `;
  } else {
    advContainer.innerHTML = advCards.join('');
  }
}

/**
 * TAB 5: Laajennukset (Installed Browser Extensions Risk Audit)
 */
function renderExtensionsTab(report) {
  const container = document.getElementById('list-extensions');
  const query = extensionSearchQuery.trim().toLowerCase();

  const filtered = report.extensions.filter((ext) => {
    if (!query) return true;
    const hay = `${ext.name} ${ext.id} ${ext.permissions.join(' ')} ${ext.hostPermissions.join(' ')}`.toLowerCase();
    return hay.includes(query);
  });

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">Ei hakua vastaavia laajennuksia</div>
        <div class="empty-state-desc">Muuta hakusanaa nähdäksesi muut asennetut selainlaajennukset.</div>
      </div>
    `;
    return;
  }

  container.innerHTML = filtered
    .map((ext) => {
      const riskMeta = getRiskMeta(ext.riskLevel);
      const borderClass =
        ext.riskScore >= 60
          ? 'card-high-risk'
          : ext.riskScore >= 30
            ? 'card-medium-risk'
            : 'card-blocked';

      const installBadge =
        ext.installType === 'development' || ext.installType === 'sideload'
          ? '<span class="badge badge-warning">Kehittäjätila / Sideload</span>'
          : '<span class="badge badge-neutral">Chrome Web Store</span>';

      const activeBadge = ext.injectedInCurrentTab
        ? '<span class="badge badge-danger">Aktiivinen tällä sivulla</span>'
        : '';

      const reasonsHtml =
        ext.riskReasonsFi && ext.riskReasonsFi.length > 0
          ? `<ul class="risk-reasons-list">
              ${ext.riskReasonsFi.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}
            </ul>`
          : '';

      const allPerms = [...ext.hostPermissions, ...ext.permissions];
      const permsHtml =
        allPerms.length > 0
          ? `<div class="card-badges-row" style="margin-top: 8px;">
              ${allPerms
                .slice(0, 12)
                .map((p) => `<span class="badge badge-neutral">${escapeHtml(p)}</span>`)
                .join('')}
            </div>`
          : '';

      return `
        <div class="inspector-card ${borderClass}">
          <div class="card-header-row">
            <div>
              <div class="card-title-mono">
                ${escapeHtml(ext.name)}
                <span class="badge badge-neutral">v${escapeHtml(ext.version)}</span>
              </div>
              <div class="card-subtitle">ID: ${escapeHtml(ext.id)}</div>
            </div>
            ${
              ext.isSelf
                ? '<span class="badge badge-safe">Tutka (Tämä laajennus)</span>'
                : `<label class="switch-label" title="Kytke laajennus päälle tai pois käytöstä">
                    <span>${ext.enabled ? 'Käytössä' : 'Pois käytöstä'}</span>
                    <input
                      type="checkbox"
                      class="switch-input"
                      data-ext-toggle="${escapeHtml(ext.id)}"
                      ${ext.enabled ? 'checked' : ''}
                    >
                    <span class="switch-slider"></span>
                  </label>`
            }
          </div>

          <div class="card-badges-row">
            <span class="badge ${riskMeta.badgeClass}">
              Riskipisteet: ${escapeHtml(ext.riskScore)}/100 (${escapeHtml(riskMeta.label)})
            </span>
            ${installBadge}
            ${activeBadge}
          </div>

          ${reasonsHtml}
          ${permsHtml}
        </div>
      `;
    })
    .join('');

  container.querySelectorAll('input[data-ext-toggle]').forEach((input) => {
    input.addEventListener('change', async (e) => {
      const extensionId = e.target.getAttribute('data-ext-toggle');
      const enabled = e.target.checked;
      try {
        await chrome.runtime.sendMessage({
          type: 'TOGGLE_EXTENSION',
          tabId: activeTab?.id,
          extensionId,
          id: extensionId,
          enabled
        });
        showToast(
          enabled ? 'Laajennus otettiin käyttöön' : 'Laajennus poistettiin käytöstä',
          enabled ? 'warning' : 'success'
        );
        await loadSidePanelReport();
      } catch (err) {
        console.error(err);
        showToast('Laajennuksen tilan muuttaminen epäonnistui', 'error');
        await loadSidePanelReport();
      }
    });
  });
}

/**
 * Sets up navigation tabs, search inputs, filter pills, bulk buttons, and tab/message listeners.
 */
function setupWorkbenchListeners() {
  // Navigation Tabs switching
  document.querySelectorAll('.sp-tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetTab = btn.getAttribute('data-tab');
      document.querySelectorAll('.sp-tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.sp-tab-pane').forEach((p) => p.classList.remove('active'));

      btn.classList.add('active');
      const pane = document.getElementById(`pane-${targetTab}`);
      if (pane) pane.classList.add('active');
    });
  });

  // Top toolbar: Refresh scan
  document.getElementById('btn-sp-refresh').addEventListener('click', async () => {
    if (!activeTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'REFRESH_TAB_SCAN',
        tabId: activeTab.id
      });
      await loadSidePanelReport();
      showToast('Sivuston syväskannaus päivitetty', 'success');
    } catch {
      await loadSidePanelReport();
    }
  });

  // Top toolbar: Export JSON security report
  document.getElementById('btn-sp-export').addEventListener('click', () => {
    if (!currentReport) return;
    const exportPayload = {
      generatedAt: new Date().toISOString(),
      scanner: 'Tutka — Yksityisyys- ja Seurantavahti v1.0.0',
      site: {
        hostname: currentReport.hostname,
        url: currentReport.url,
        grade: currentReport.grade,
        score: currentReport.score,
        riskLevel: currentReport.riskLevel
      },
      settings: currentReport.settings,
      trackers: currentReport.trackers,
      cookies: currentReport.cookies,
      fingerprints: currentReport.fingerprints,
      dom: currentReport.dom,
      storage: currentReport.storage,
      extensions: currentReport.extensions
    };

    const blob = new Blob([JSON.stringify(exportPayload, null, 2)], {
      type: 'application/json'
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const safeHost = (currentReport.hostname || 'sivusto').replace(/[^a-z0-9.-]/gi, '_');
    a.href = url;
    a.download = `tutka-raportti-${safeHost}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    showToast('JSON-turvaraportti ladattu', 'success');
  });

  // Global Blocking Toggle
  document.getElementById('sp-toggle-global').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_GLOBAL_BLOCKING',
        tabId: activeTab?.id,
        enabled
      });
      showToast(
        enabled ? 'Globaali seurainten esto kytketty päälle' : 'Globaali seurainten esto keskeytetty',
        enabled ? 'success' : 'warning'
      );
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
    }
  });

  // Fingerprint Shield Toggles (both top bar and Fingerprinting tab)
  const handleFpToggle = async (e) => {
    const enabled = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_FINGERPRINT_SHIELD',
        tabId: activeTab?.id,
        enabled
      });
      showToast(
        enabled ? 'Aktiivinen sormenjälkisuojaus kytketty päälle' : 'Sormenjälkisuojaus kytketty pois',
        enabled ? 'success' : 'warning'
      );
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
    }
  };
  document.getElementById('sp-toggle-fp-shield').addEventListener('change', handleFpToggle);
  document.getElementById('sp-pane-fp-toggle').addEventListener('change', handleFpToggle);

  // Site Allowlist Toggle
  document.getElementById('sp-toggle-site-allow').addEventListener('change', async (e) => {
    if (!currentReport || !activeTab) return;
    const allowlisted = e.target.checked;
    try {
      await chrome.runtime.sendMessage({
        type: 'TOGGLE_SITE_ALLOWLIST',
        tabId: activeTab.id,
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
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
    }
  });

  // Trackers Search & Category Filter
  document.getElementById('search-trackers').addEventListener('input', (e) => {
    trackerSearchQuery = e.target.value;
    if (currentReport) renderTrackersTab(currentReport);
  });

  document.querySelectorAll('#tracker-category-pills .filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      document.querySelectorAll('#tracker-category-pills .filter-pill').forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      trackerCategoryFilter = pill.getAttribute('data-cat') || 'all';
      if (currentReport) renderTrackersTab(currentReport);
    });
  });

  document.getElementById('btn-sp-block-all-trackers').addEventListener('click', async () => {
    if (!activeTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'BLOCK_ALL_TAB_TRACKERS',
        tabId: activeTab.id
      });
      showToast('Kaikki havaitut seuraimet lisättiin estolistalle', 'success');
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
      showToast('Seurainten esto epäonnistui', 'error');
    }
  });

  // Cookies Search, Filter Pills & Bulk Delete
  document.getElementById('search-cookies').addEventListener('input', (e) => {
    cookieSearchQuery = e.target.value;
    if (currentReport) renderCookiesTab(currentReport);
  });

  document.querySelectorAll('#cookie-filter-pills .filter-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      document.querySelectorAll('#cookie-filter-pills .filter-pill').forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      cookieFilterMode = pill.getAttribute('data-cookie-filter') || 'all';
      if (currentReport) renderCookiesTab(currentReport);
    });
  });

  const handleBulkCookieDelete = async (mode, successMsg) => {
    if (!activeTab || !currentReport) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'DELETE_COOKIES_BULK',
        tabId: activeTab.id,
        mode,
        filter: mode,
        target: mode,
        domain: currentReport.hostname,
        hostname: currentReport.hostname,
        url: activeTab.url
      });
      showToast(successMsg, 'success');
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
      showToast('Evästeiden poistaminen epäonnistui', 'error');
    }
  };

  document.getElementById('btn-cookies-del-tracking').addEventListener('click', () =>
    handleBulkCookieDelete('tracking', 'Seurantaevästeet poistettu')
  );
  document.getElementById('btn-cookies-del-3p').addEventListener('click', () =>
    handleBulkCookieDelete('thirdParty', 'Kolmannen osapuolen evästeet poistettu')
  );
  document.getElementById('btn-cookies-del-all').addEventListener('click', () =>
    handleBulkCookieDelete('all', 'Kaikki sivuston evästeet poistettu')
  );

  // Storage Bulk Clear
  document.getElementById('btn-storage-clean-tracking').addEventListener('click', async () => {
    if (!activeTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'CLEAR_STORAGE',
        tabId: activeTab.id,
        target: 'tracking',
        mode: 'tracking',
        area: 'tracking'
      });
      showToast('Seurantatunnisteet siivottu tallennustilasta', 'success');
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
      showToast('Seurantadatan siivous epäonnistui', 'error');
    }
  });

  document.getElementById('btn-storage-clear-all').addEventListener('click', async () => {
    if (!activeTab) return;
    try {
      await chrome.runtime.sendMessage({
        type: 'CLEAR_STORAGE',
        tabId: activeTab.id,
        target: 'all',
        mode: 'all',
        area: 'all'
      });
      showToast('Kaikki sivuston tallennustilat tyhjennetty', 'success');
      await loadSidePanelReport();
    } catch (err) {
      console.error(err);
      showToast('Tallennustilan tyhjennys epäonnistui', 'error');
    }
  });

  // Extensions Search
  document.getElementById('search-extensions').addEventListener('input', (e) => {
    extensionSearchQuery = e.target.value;
    if (currentReport) renderExtensionsTab(currentReport);
  });

  // Automatically track active tab changes and updates across the window
  chrome.tabs.onActivated.addListener(async () => {
    await loadSidePanelReport();
  });

  chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
    if (activeTab && tabId === activeTab.id && (changeInfo.status === 'complete' || changeInfo.url)) {
      await loadSidePanelReport();
    }
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === 'TAB_REPORT_UPDATED') {
      if (!activeTab || !message.tabId || message.tabId === activeTab.id) {
        loadSidePanelReport();
      }
    }
  });
}

document.addEventListener('DOMContentLoaded', async () => {
  setupWorkbenchListeners();
  await loadSidePanelReport();
});
