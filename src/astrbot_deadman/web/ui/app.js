(() => {
  'use strict';

  const I18N = window.DeadmanI18n;
  const t = (key, vars) => (I18N ? I18N.t(key, vars) : key);

  const THEME_STORAGE_KEY = 'deadman_ui_theme';
  const MOBILE_CHECKED_KEY = 'deadman_mobile_checked';
  const POLL_INTERVAL_MS = 30000;
  const TICK_INTERVAL_MS = 1000;

  const CLOUD_INTERVAL_MINUTES = {
    1: 720,
    3: 240,
    6: 120,
    12: 60,
  };

  const ARCH_SCENARIOS = {
    daily: {
      nodes: { local: 'is-active', vault: 'is-active' },
      edges: { 'local-vault': 'is-active' },
    },
    idle: {
      nodes: { local: 'is-warn', mobile: 'is-warn', release: 'is-danger' },
      edges: { 'local-mobile': 'is-warn', 'local-vault': 'is-warn', 'vault-release': 'is-danger' },
    },
    offline: {
      nodes: { vault: 'is-warn', mobile: 'is-warn', release: 'is-danger' },
      edges: { 'vault-mobile': 'is-warn', 'vault-release': 'is-danger', 'release-mobile': 'is-danger' },
    },
    mobile: {
      nodes: { mobile: 'is-active', vault: 'is-active' },
      edges: { 'mobile-vault': 'is-active' },
    },
  };

  /* ==========================================================================
     Application State
     ========================================================================== */
  const state = {
    csrfToken: '',
    online: false,
    authRequired: false,
    bootstrap: null,
    lastSyncLocalMs: 0,
    activeView: 'overview',
    coverOpen: false,
    configDirty: false,
    messageDirty: false,
    onboardingAutoOpened: false,
    initialLangAdopted: false,
    theme: 'dark',
    logStatus: 'idle',
    wizDryrunStatus: null,

    // Draft collections for Rules tab
    adapterDraft: 'astrbot',
    folderPiiDraft: 'scan_only',
    cloudIntervalDraft: 3,
    githubProxyMode: 'system',
    detectedSystemProxy: '',
    whitelistDraft: [],
    denylistDraft: [],
    pluginPoliciesDraft: {},
    discoveredData: null,
    discoveredCandidates: [],
    discoveredAdapter: null,
    webhooksDraft: [],
    contactsDraft: [],
    pendingSecretsDraft: {},

    // Wizard state
    wizStep: 1,
    wizAdapter: 'astrbot',
    wizIntervalHours: 3,
    wizDiscovery: null,
    wizCandidates: [],
    wizWhitelist: [],
    wizPluginPolicies: {},

    // Webhook modal edit context
    whModalMode: 'webhook', // 'webhook' | 'contact'
    whEditIndex: -1,

    // Architecture diagram active scenario
    archScenario: 'daily',

    // Background job SSE
    currentJobId: null,
    jobEventSource: null,
    jobRunning: false,
    jobTargetLog: 'main', // 'main' | 'wizard'

    // Modal confirm callback
    pendingConfirmAction: null,
    lastArmNetworkDetail: '',

    isRefreshing: false,
    pollTimer: null,
    tickTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  const dom = {
    // Topbar
    brandMonogram: $('brand-monogram'),
    brandTitle: $('brand-title'),
    topModeBadge: $('top-mode-badge'),
    topDemoBadge: $('top-demo-badge'),
    btnPatExpiryPill: $('btn-pat-expiry-pill'),
    patPillLed: $('pat-pill-led'),
    patPillText: $('pat-pill-text'),
    topbarRepoMeta: $('topbar-repo-meta'),
    topbarPlatform: $('topbar-platform'),
    lastSyncClock: $('last-sync-clock'),
    connLed: $('conn-led'),
    connLabel: $('conn-label'),
    tasksLed: $('tasks-led'),
    tasksLabel: $('tasks-label'),
    navTabs: Array.from(document.querySelectorAll('.tab-btn[data-view]')),
    navRulesDirty: $('nav-rules-dirty'),
    navSealDirty: $('nav-seal-dirty'),
    btnOpenWizard: $('btn-open-wizard'),
    btnOpenArch: $('btn-open-arch'),
    btnLangToggle: $('btn-lang-toggle'),
    langToggleText: $('lang-toggle-text'),
    btnThemeToggle: $('btn-theme-toggle'),
    themeToggleText: $('theme-toggle-text'),
    btnRefresh: $('btn-refresh'),

    // Banners
    bannerWorkflowDisabled: $('banner-workflow-disabled'),
    bannerWorkflowDesc: $('banner-workflow-desc'),
    btnEnableWorkflow: $('btn-enable-workflow'),
    bannerTriggerLocked: $('banner-trigger-locked'),
    btnOpenUnlockModal: $('btn-open-unlock-modal'),
    globalAlert: $('global-alert'),
    globalAlertTitle: $('global-alert-title'),
    globalAlertDesc: $('global-alert-desc'),
    globalAlertBtn: $('global-alert-btn'),

    // Views
    views: {
      overview: $('view-overview'),
      rules: $('view-rules'),
      seal: $('view-seal'),
      audit: $('view-audit'),
    },

    // Tab 1: Overview
    clockBay: $('clock-bay'),
    stateLed: $('state-led'),
    stateHeading: $('state-heading'),
    nextStageChip: $('next-stage-chip'),
    clockModeTag: $('clock-mode-tag'),
    bigClock: $('big-clock'),
    clockSub: $('clock-sub'),
    livenessSignalsBar: $('liveness-signals-bar'),
    rulerLabels: document.querySelector('.ruler-labels'),
    rulerStartLabel: document.querySelector('.ruler-lbl-start'),
    rulerWarnLabel: $('ruler-warn-label'),
    rulerTriggerLabel: $('ruler-trigger-label'),
    rulerEndLabel: document.querySelector('.ruler-lbl-end'),
    rulerWarnZone: $('ruler-warn-zone'),
    rulerFinalZone: $('ruler-final-zone'),
    scaleFill: $('scale-fill'),
    scaleNeedle: $('scale-needle'),
    phaseCaption: $('phase-caption'),
    btnKeepalive: $('btn-keepalive'),
    keepaliveSub: $('keepalive-sub'),
    keepaliveTag: $('keepalive-tag'),
    btnPauseResume: $('btn-pause-resume'),
    pauseTitle: $('pause-title'),
    pauseSub: $('pause-sub'),
    btnPreviewPopup: $('btn-preview-popup'),
    popupTitle: $('popup-title'),
    popupSub: $('popup-sub'),

    armLed: $('arm-led'),
    armLedText: $('arm-led-text'),
    guardHousing: $('guard-housing'),
    safetyCover: $('safety-cover'),
    metalToggle: $('metal-toggle'),
    switchFooterZone: $('switch-footer-zone'),
    armTitle: $('arm-title'),
    armDesc: $('arm-desc'),
    btnCloseCover: $('btn-close-cover'),

    backupEncryptedBadge: $('backup-encrypted-badge'),
    backupAuditBadge: $('backup-audit-badge'),
    valBackupSize: $('val-backup-size'),
    valBackupCycle: $('val-backup-cycle'),
    valLastBackup: $('val-last-backup'),
    valArchiveScope: $('val-archive-scope'),
    valLeakSummary: $('val-leak-summary'),
    valBackupSha: $('val-backup-sha'),
    btnCopyShaMini: $('btn-copy-sha-mini'),
    btnBackupSync: $('btn-backup-sync'),
    btnTestNotify: $('btn-test-notify'),
    linkRepo: $('link-repo'),
    linkReleases: $('link-releases'),
    linkActions: $('link-actions'),

    logDrawer: $('log-drawer'),
    btnToggleLog: $('btn-toggle-log'),
    logStatusBadge: $('log-status-badge'),
    logJobId: $('log-job-id'),
    btnClearLog: $('btn-clear-log'),
    logBody: $('log-body'),
    logOutput: $('log-output'),
    logEmpty: $('log-empty'),
    sealedNoteQuote: $('sealed-note-quote'),
    statusLine: $('status-line'),

    // Tab 2: Rules
    configForm: $('config-form'),
    cfgBrandName: $('cfg-brand-name'),
    cfgBotName: $('cfg-bot-name'),
    cfgOsIdle: $('cfg-os-idle'),
    cfgAstrbotChat: $('cfg-astrbot-chat'),
    astrbotChatDrawer: $('astrbot-chat-drawer'),
    cfgAstrbotOwnerIds: $('cfg-astrbot-owner-ids'),
    cfgWebhookKeepalive: $('cfg-webhook-keepalive'),
    badgeWebhookKeepaliveToken: $('badge-webhook-keepalive-token'),
    cfgBackupIntervalDays: $('cfg-backup-interval-days'),
    backupIntervalPresets: Array.from(document.querySelectorAll('#backup-interval-presets .preset-btn')),
    cfgWarningHours: $('cfg-warning-hours'),
    cfgTriggerHours: $('cfg-trigger-hours'),
    cfgPopupMinutes: $('cfg-popup-minutes'),
    cfgCloudGraceMinutes: $('cfg-cloud-grace-minutes'),
    cloudMinutesReadout: $('cloud-minutes-readout'),
    cloudIntervalBtns: Array.from(document.querySelectorAll('#cloud-interval-pills .cloud-int-btn')),
    cloudWatchdogInfo: $('cloud-watchdog-info'),
    configValidationMsg: $('config-validation-msg'),

    adapterBtns: Array.from(document.querySelectorAll('#adapter-switch-group .adapter-btn')),
    paneAdapterAstrbot: $('pane-adapter-astrbot'),
    paneAdapterFolder: $('pane-adapter-folder'),
    cfgAstrbotDataDir: $('cfg-astrbot-data-dir'),
    btnRulesDiscover: $('btn-rules-discover'),
    rulesDiscoverCandidates: $('rules-discover-candidates'),
    rulesDiscoverMeta: $('rules-discover-meta'),
    rulesDiscoveredGroups: $('rules-discovered-groups'),
    whitelistChips: $('whitelist-chips'),
    inputNewGroup: $('input-new-group'),
    btnAddGroup: $('btn-add-group'),
    cfgDefaultUnknownPolicy: $('cfg-default-unknown-policy'),
    rulesPluginTableWrap: $('rules-plugin-table-wrap'),

    cfgFolderSourceDir: $('cfg-folder-source-dir'),
    btnFolderDiscover: $('btn-folder-discover'),
    folderDiscoverMeta: $('folder-discover-meta'),
    cfgFolderDeadmanignore: $('cfg-folder-deadmanignore'),
    folderPiiBtns: Array.from(document.querySelectorAll('#folder-pii-mode-group .folder-pii-btn')),
    cfgFolderExcludes: $('cfg-folder-excludes'),

    denylistChips: $('denylist-chips'),
    inputNewDenylist: $('input-new-denylist'),
    btnAddDenylist: $('btn-add-denylist'),

    cryptoPassphraseBadge: $('crypto-passphrase-badge'),
    cfgEncryptionEnabled: $('cfg-encryption-enabled'),
    cryptoPassphraseDrawer: $('crypto-passphrase-drawer'),
    inputArchivePassphrase: $('input-archive-passphrase'),
    btnSavePassphrase: $('btn-save-passphrase'),
    btnClearPassphrase: $('btn-clear-passphrase'),
    passphraseStrengthBar: $('passphrase-strength-bar'),
    passphraseStrengthLabel: $('passphrase-strength-label'),

    cfgAstrbotImEnabled: $('cfg-astrbot-im-enabled'),
    imConfigDrawer: $('im-config-drawer'),
    cfgImApiUrl: $('cfg-im-api-url'),
    cfgImTargetUmo: $('cfg-im-target-umo'),
    cfgDesktopNotify: $('cfg-desktop-notify'),
    cfgEmailEnabled: $('cfg-email-enabled'),
    emailConfiguredBadge: $('email-configured-badge'),
    emailConfigDrawer: $('email-config-drawer'),
    cfgSmtpHost: $('cfg-smtp-host'),
    cfgSmtpPort: $('cfg-smtp-port'),
    cfgSmtpUser: $('cfg-smtp-user'),
    cfgSmtpFrom: $('cfg-smtp-from'),
    cfgEmailTo: $('cfg-email-to'),
    cfgSmtpSecurity: $('cfg-smtp-security'),
    cfgSmtpPassword: $('cfg-smtp-password'),
    cfgCloudPrewarning: $('cfg-cloud-prewarning'),
    btnAddWebhook: $('btn-add-webhook'),
    webhookList: $('webhook-list'),
    btnAddContact: $('btn-add-contact'),
    contactsList: $('contacts-list'),
    cfgPostReleaseEmails: $('cfg-post-release-emails'),

    proxyModeBadge: $('proxy-mode-badge'),
    proxyModeBtns: Array.from(document.querySelectorAll('#proxy-mode-group .proxy-mode-btn')),
    sysProxyLed: $('sys-proxy-led'),
    sysProxyReadout: $('sys-proxy-readout'),
    btnTestGithub: $('btn-test-github'),
    customProxyField: $('custom-proxy-field'),
    cfgGithubProxyUrl: $('cfg-github-proxy-url'),
    proxyTestResult: $('proxy-test-result'),
    configDirtyIndicator: $('config-dirty-indicator'),
    btnResetConfig: $('btn-reset-config'),
    btnSaveConfig: $('btn-save-config'),

    tasksOsDesc: $('tasks-os-desc'),
    btnTasksInstall: $('btn-tasks-install'),
    btnTasksUninstall: $('btn-tasks-uninstall'),
    taskList: $('task-list'),

    // Tab 3: Seal & Arm
    messageDirtyBadge: $('message-dirty-badge'),
    messageTextarea: $('message-textarea'),
    messageSourceTag: $('message-source-tag'),
    messageCharCount: $('message-char-count'),
    btnSaveMsgLocal: $('btn-save-msg-local'),
    btnSaveMsgPush: $('btn-save-msg-push'),
    previewRepoPath: $('preview-repo-path'),
    plateBrandHeading: $('plate-brand-heading'),
    messagePreviewQuote: $('message-preview-quote'),

    patConfigCard: $('pat-config-card'),
    patStoreBadge: $('pat-store-badge'),
    patSecretBadge: $('pat-secret-badge'),
    patExpiryDetailBadge: $('pat-expiry-detail-badge'),
    patGuideDetails: $('pat-guide-details'),
    patGuideStep2: $('pat-guide-step2'),
    tokenForm: $('token-form'),
    inputGithubPat: $('input-github-pat'),
    btnSaveToken: $('btn-save-token'),
    chkSyncGithubSecret: $('chk-sync-github-secret'),
    chkSyncCloudNotify: $('chk-sync-cloud-notify'),
    chkSyncPostRelease: $('chk-sync-post-release'),

    sealArmBadge: $('seal-arm-badge'),
    step1Led: $('step-1-led'),
    step1Badge: $('step-1-badge'),
    step1Desc: $('step-1-desc'),
    step2Led: $('step-2-led'),
    step2Badge: $('step-2-badge'),
    step2Desc: $('step-2-desc'),
    step3Led: $('step-3-led'),
    step3Badge: $('step-3-badge'),
    step3Desc: $('step-3-desc'),
    step4Led: $('step-4-led'),
    step4Badge: $('step-4-badge'),
    chkMobileReady: $('chk-mobile-ready'),
    linkStep4Actions: $('link-step4-actions'),
    armFooter: $('arm-footer'),
    armFooterTitle: $('arm-footer-title'),
    armFooterDesc: $('arm-footer-desc'),
    btnOpenArmModal: $('btn-open-arm-modal'),
    btnDisarm: $('btn-disarm'),

    // Tab 4: Audit
    auditHeroCard: $('audit-hero-card'),
    auditHeroLed: $('audit-hero-led'),
    auditHeroTitle: $('audit-hero-title'),
    auditHeroSub: $('audit-hero-sub'),
    auditGeneratedAt: $('audit-generated-at'),
    auditRatioBadge: $('audit-ratio-badge'),
    auditEncryptedBadge: $('audit-encrypted-badge'),
    auditHitsBadge: $('audit-hits-badge'),
    auditGatesGrid: $('audit-gates-grid'),
    statFilesScanned: $('stat-files-scanned'),
    statTablesScanned: $('stat-tables-scanned'),
    statTotalHits: $('stat-total-hits'),
    statZipSize: $('stat-zip-size'),
    auditSha256: $('audit-sha256'),
    btnCopySha: $('btn-copy-sha'),

    // Modal 1: Wizard
    modalWizard: $('modal-wizard'),
    btnCloseWizard: $('btn-close-wizard'),
    wizStepTabs: Array.from(document.querySelectorAll('.wiz-step-tab')),
    wizPanes: {
      1: $('wiz-pane-1'),
      2: $('wiz-pane-2'),
      3: $('wiz-pane-3'),
      4: $('wiz-pane-4'),
    },
    wizAdapterBtns: Array.from(document.querySelectorAll('.wiz-adapter-btn')),
    wizSourceLabel: $('wiz-source-label'),
    wizSourcePath: $('wiz-source-path'),
    wizBtnDiscover: $('wiz-btn-discover'),
    wizCandidates: $('wiz-candidates'),
    wizDiscoverMeta: $('wiz-discover-meta'),
    wizAstrbotScope: $('wiz-astrbot-scope'),
    wizGroupsList: $('wiz-groups-list'),
    wizPluginsList: $('wiz-plugins-list'),
    wizRepoSlug: $('wiz-repo-slug'),
    wizPatInput: $('wiz-pat-input'),
    wizMinutesReadout: $('wiz-minutes-readout'),
    wizIntervalBtns: Array.from(document.querySelectorAll('.wiz-int-btn')),
    wizMessageInput: $('wiz-message-input'),
    wizBtnBootstrap: $('wiz-btn-bootstrap'),
    wizBootstrapStatus: $('wiz-bootstrap-status'),
    wizBtnDryrun: $('wiz-btn-dryrun'),
    wizDryrunBadge: $('wiz-dryrun-badge'),
    wizLogOutput: $('wiz-log-output'),
    wizAuditSummary: $('wiz-audit-summary'),
    wizBtnPreviewPopup: $('wiz-btn-preview-popup'),
    wizBtnTestNotify: $('wiz-btn-test-notify'),
    wizBtnPrev: $('wiz-btn-prev'),
    wizBtnNext: $('wiz-btn-next'),
    wizBtnFinish: $('wiz-btn-finish'),

    // Modal 2: Architecture
    modalArch: $('modal-arch'),
    btnCloseArch: $('btn-close-arch'),
    btnArchDone: $('btn-arch-done'),
    archScenarioBtns: Array.from(document.querySelectorAll('.arch-sc-btn')),
    archScTitle: $('arch-sc-title'),
    archScDesc: $('arch-sc-desc'),
    archSvgLocal: $('arch-svg-local'),
    archSvgLocalSub: $('arch-svg-local-sub'),
    archSvgVault: $('arch-svg-vault'),
    archSvgVaultSub: $('arch-svg-vault-sub'),
    archSvgRelease: $('arch-svg-release'),
    archSvgReleaseSub: $('arch-svg-release-sub'),
    archSvgMobile: $('arch-svg-mobile'),
    archSvgMobileSub: $('arch-svg-mobile-sub'),

    // Modal 3: Arm
    modalArm: $('modal-arm'),
    btnCloseArmModal: $('btn-close-arm-modal'),
    modalArmChecks: $('modal-arm-checks'),
    modalArmNetworkError: $('modal-arm-network-error'),
    modalArmNetworkDetail: $('modal-arm-network-detail'),
    modalLocalOnlyBox: $('modal-local-only-box'),
    btnGotoPatConfig: $('btn-goto-pat-config'),
    chkArmLocalOnly: $('chk-arm-local-only'),
    armPhraseCode: $('arm-phrase-code'),
    inputArmConfirm: $('input-arm-confirm'),
    armLockReason: $('arm-lock-reason'),
    armLockReasonText: $('arm-lock-reason-text'),
    btnCancelArm: $('btn-cancel-arm'),
    btnConfirmArm: $('btn-confirm-arm'),

    // Modal 4: Unlock
    modalUnlock: $('modal-unlock'),
    btnCloseUnlockModal: $('btn-close-unlock-modal'),
    unlockPhraseCode: $('unlock-phrase-code'),
    inputUnlockConfirm: $('input-unlock-confirm'),
    btnCancelUnlock: $('btn-cancel-unlock'),
    btnConfirmUnlock: $('btn-confirm-unlock'),

    // Modal 5: Webhook Editor
    modalWebhook: $('modal-webhook'),
    modalWebhookTitle: $('modal-webhook-title'),
    btnCloseWebhookModal: $('btn-close-webhook-modal'),
    whProvider: $('wh-provider'),
    whName: $('wh-name'),
    whUrl: $('wh-url'),
    whProviderHint: $('wh-provider-hint'),
    whChatIdWrap: $('wh-chat-id-wrap'),
    whChatId: $('wh-chat-id'),
    whSecretWrap: $('wh-secret-wrap'),
    whSecret: $('wh-secret'),
    whEnabled: $('wh-enabled'),
    whTestResult: $('wh-test-result'),
    btnWebhookModalTest: $('btn-webhook-modal-test'),
    btnWebhookModalCancel: $('btn-webhook-modal-cancel'),
    btnWebhookModalSave: $('btn-webhook-modal-save'),

    // Modal 6: Confirm
    modalConfirm: $('modal-confirm'),
    modalConfirmTitle: $('modal-confirm-title'),
    modalConfirmDesc: $('modal-confirm-desc'),
    btnCloseConfirmModal: $('btn-close-confirm-modal'),
    btnConfirmCancel: $('btn-confirm-cancel'),
    btnConfirmOk: $('btn-confirm-ok'),

    // Modal 7: Login
    modalLogin: $('modal-login'),
    loginForm: $('login-form'),
    inputLoginToken: $('input-login-token'),
    loginErrorMsg: $('login-error-msg'),
    btnLoginSubmit: $('btn-login-submit'),

    // Toast
    toastStack: $('toast-stack'),
  };

  /* ==========================================================================
     Pure Utility Helpers (Safe DOM Only)
     ========================================================================== */
  function clamp(num, min, max) {
    return Math.min(Math.max(num, min), max);
  }

  function isFiniteNum(v) {
    return typeof v === 'number' && Number.isFinite(v);
  }

  function pad2(n) {
    return String(Math.floor(Math.abs(n))).padStart(2, '0');
  }

  function clearEl(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function isSafeHttpUrl(url) {
    return typeof url === 'string' && /^https?:\/\//i.test(url.trim());
  }

  function setSafeHref(anchorEl, url) {
    if (!anchorEl) return;
    if (isSafeHttpUrl(url)) {
      anchorEl.href = url.trim();
      anchorEl.removeAttribute('aria-disabled');
    } else {
      anchorEl.removeAttribute('href');
      anchorEl.setAttribute('aria-disabled', 'true');
    }
  }

  function formatBytes(bytes) {
    if (!isFiniteNum(bytes) || bytes <= 0) return '--';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = bytes;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
  }

  function formatNumber(n) {
    if (!isFiniteNum(n)) return '--';
    return n.toLocaleString(I18N && I18N.getLang() === 'en' ? 'en-US' : 'zh-CN');
  }

  function formatClock(dateObj) {
    if (!(dateObj instanceof Date) || Number.isNaN(dateObj.getTime())) return '--:--:--';
    return `${pad2(dateObj.getHours())}:${pad2(dateObj.getMinutes())}:${pad2(dateObj.getSeconds())}`;
  }

  function formatLocalDateTime(isoStr, shortYear = false) {
    if (!isoStr || typeof isoStr !== 'string') return '--';
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    const yyyy = d.getFullYear();
    const mm = pad2(d.getMonth() + 1);
    const dd = pad2(d.getDate());
    const hh = pad2(d.getHours());
    const mi = pad2(d.getMinutes());
    return shortYear ? `${mm}-${dd} ${hh}:${mi}` : `${yyyy}-${mm}-${dd} ${hh}:${mi}`;
  }

  function formatBigHMS(totalSec) {
    if (!isFiniteNum(totalSec)) return '-- : -- : --';
    const s = Math.max(0, Math.floor(totalSec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const hStr = h < 100 ? pad2(h) : String(h);
    return `${hStr} : ${pad2(m)} : ${pad2(sec)}`;
  }

  function formatCompactCountdown(hours) {
    if (!isFiniteNum(hours)) return '--';
    const isEn = I18N && I18N.getLang() === 'en';
    if (hours <= 0) return isEn ? 'Imminent' : '即将执行';
    const totalMin = Math.floor(hours * 60);
    const days = Math.floor(totalMin / 1440);
    const remH = Math.floor((totalMin % 1440) / 60);
    const remM = totalMin % 60;
    if (days >= 1) return isEn ? `${days}d ${remH}h` : `${days}天 ${remH}小时`;
    if (remH >= 1) return isEn ? `${remH}h ${remM}m` : `${remH}小时 ${remM}分`;
    return isEn ? `${Math.max(1, remM)}m` : `${Math.max(1, remM)}分钟`;
  }

  function formatIdleCompact(seconds) {
    if (!isFiniteNum(seconds)) return '--';
    const isEn = I18N && I18N.getLang() === 'en';
    const s = Math.max(0, Math.floor(seconds));
    if (s < 60) return isEn ? `${s}s` : `${s} 秒`;
    const m = Math.floor(s / 60);
    if (m < 60) return isEn ? `${m}m ${s % 60}s` : `${m} 分 ${s % 60} 秒`;
    const h = Math.floor(m / 60);
    if (h < 24) return isEn ? `${h}h ${m % 60}m` : `${h} 小时 ${m % 60} 分`;
    const d = Math.floor(h / 24);
    return isEn ? `${d}d ${h % 24}h` : `${d} 天 ${h % 24} 小时`;
  }

  function formatPopupShort(popupSeconds) {
    const mins = isFiniteNum(popupSeconds) ? popupSeconds / 60 : 5;
    return Number.isInteger(mins) ? `${mins}m` : `${mins.toFixed(1)}m`;
  }

  function deriveMonogram(brandName) {
    const clean = String(brandName || 'AD').trim();
    const parts = clean.split(/[\s\-_/]+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase() || 'AD';
  }

  function mapAliveSource(src) {
    if (!src || typeof src !== 'string') return '--';
    const isEn = I18N && I18N.getLang() === 'en';
    const key = src.toLowerCase();
    if (key.includes('os_idle') || key.includes('input')) return isEn ? 'OS Idle' : '本机键鼠';
    if (key.includes('chat') || key.includes('astrbot')) return isEn ? 'AstrBot Chat' : 'AstrBot 对话';
    if (key.includes('webhook')) return isEn ? 'Webhook' : 'Webhook 保活';
    if (key.includes('web') || key.includes('manual') || key.includes('console') || key.includes('keepalive')) {
      return isEn ? 'Manual Reset' : '手动重置';
    }
    if (key.includes('cloud') || key.includes('action') || key.includes('mobile') || key.includes('workflow')) {
      return isEn ? 'Remote Cloud' : '手机远程重置';
    }
    if (key.includes('popup')) return isEn ? 'Popup Cancel' : '确认窗取消';
    if (key.includes('bootstrap') || key.includes('init')) return isEn ? 'Bootstrap' : '初始化记录';
    return src;
  }

  function setTag(el, text, variant) {
    if (!el) return;
    el.textContent = text;
    el.className = `tag ${variant} mono`;
  }

  function setModeBadge(el, text, variant) {
    if (!el) return;
    el.textContent = text;
    el.className = `mode-badge ${variant} mono`;
  }

  function setStatusLine(msg) {
    if (!dom.statusLine) return;
    dom.statusLine.textContent = `${formatClock(new Date())} · ${msg}`;
  }

  function maskUrlDisplay(url) {
    const raw = String(url || '').trim();
    if (!raw) return '--';
    try {
      const u = new URL(raw);
      const pathPart = u.pathname.length > 16 ? `${u.pathname.slice(0, 12)}…` : u.pathname;
      return `${u.protocol}//${u.host}${pathPart}`;
    } catch (_err) {
      return raw.length > 36 ? `${raw.slice(0, 32)}…` : raw;
    }
  }

  function showToast(message, type = 'info', durationMs = 3600) {
    if (!dom.toastStack) return;
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;

    const dot = document.createElement('span');
    const ledType = type === 'ok' ? 'led-ok' : type === 'warn' ? 'led-warn' : type === 'danger' ? 'led-danger' : 'led-idle';
    dot.className = `led ${ledType}`;
    dot.setAttribute('aria-hidden', 'true');

    const text = document.createElement('span');
    text.textContent = String(message || '');

    toast.appendChild(dot);
    toast.appendChild(text);
    dom.toastStack.appendChild(toast);

    const dismiss = () => {
      if (!toast.isConnected || toast.classList.contains('is-leaving')) return;
      toast.classList.add('is-leaving');
      window.setTimeout(() => toast.remove(), 220);
    };
    toast.addEventListener('click', dismiss);
    window.setTimeout(dismiss, durationMs);
  }

  async function copyToClipboard(text) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(t('toast.copy_ok'), 'ok', 2200);
    } catch (_err) {
      showToast(t('toast.copy_fail'), 'warn');
    }
  }

  function parseCsvList(str) {
    return String(str || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function setModalVisible(backdropEl, open) {
    if (!backdropEl) return;
    backdropEl.classList.toggle('is-hidden', !open);
    backdropEl.setAttribute('aria-hidden', open ? 'false' : 'true');
  }

  /* ==========================================================================
     API Transport Layer (Session Cookie + X-CSRF-Token)
     ========================================================================== */
  async function apiGet(path) {
    const resp = await fetch(path, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = { ok: false, error: `HTTP ${resp.status}` };
    }
    if (resp.status === 401 || data.auth_required === true) {
      openLoginModal();
    }
    return { status: resp.status, ok: resp.ok && data.ok !== false, data };
  }

  async function apiPost(path, body = {}) {
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    if (state.csrfToken) {
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const resp = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify(body),
    });
    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = { ok: false, error: `HTTP ${resp.status}` };
    }
    if (resp.status === 401 || data.auth_required === true) {
      openLoginModal();
    }
    return { status: resp.status, ok: resp.ok && data.ok !== false, data };
  }

  /* ==========================================================================
     Theme & Language Switching
     ========================================================================== */
  function renderLogStatusBadge() {
    if (!dom.logStatusBadge) return;
    const map = {
      idle: { key: 'log.idle', cls: 'tag-neutral' },
      running: { key: 'log.running', cls: 'tag-warn' },
      done: { key: 'log.done', cls: 'tag-ok' },
      failed: { key: 'log.failed', cls: 'tag-danger' },
    };
    const entry = map[state.logStatus] || map.idle;
    setTag(dom.logStatusBadge, t(entry.key), entry.cls);
  }

  function setLogStatus(status) {
    state.logStatus = ['idle', 'running', 'done', 'failed'].includes(status) ? status : 'idle';
    renderLogStatusBadge();
  }

  function renderWizDryrunBadge() {
    if (!dom.wizDryrunBadge || !state.wizDryrunStatus) return;
    if (state.wizDryrunStatus === 'running') {
      setTag(dom.wizDryrunBadge, t('log.running'), 'tag-warn');
    } else if (state.wizDryrunStatus === 'pass') {
      setTag(dom.wizDryrunBadge, t('archive.audit_pass'), 'tag-ok');
    } else if (state.wizDryrunStatus === 'fail') {
      setTag(dom.wizDryrunBadge, t('archive.audit_fail'), 'tag-danger');
    }
  }

  function applyTheme(theme, persist = true) {
    const normalized = theme === 'light' ? 'light' : 'dark';
    state.theme = normalized;
    document.documentElement.dataset.theme = normalized;
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', normalized === 'light' ? '#eceef1' : '#0b0c10');
    }
    if (dom.themeToggleText) {
      dom.themeToggleText.textContent = normalized === 'light' ? t('common.theme_dark') : t('common.theme_light');
    }
    if (persist) {
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
      } catch (_err) {
        // ignore
      }
    }
  }

  function initTheme() {
    let saved = 'dark';
    try {
      const s = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (s === 'light' || s === 'dark') saved = s;
    } catch (_err) {
      saved = 'dark';
    }
    applyTheme(saved, false);
  }

  async function syncDemoLanguage(lang) {
    if (!state.online || !state.bootstrap || !state.bootstrap.demo_mode) return;
    try {
      const normalized = String(lang || '').toLowerCase().startsWith('en') ? 'en' : 'zh';
      await apiPost('/api/config', { profile: { language: normalized }, sync_cloud: false });
      await loadBootstrap(false, true);
      if (state.discoveredData && state.discoveredAdapter) {
        const qs = new URLSearchParams({ adapter: state.discoveredAdapter });
        const pathVal = state.discoveredAdapter === 'folder'
          ? (dom.cfgFolderSourceDir ? dom.cfgFolderSourceDir.value.trim() : '')
          : (dom.cfgAstrbotDataDir ? dom.cfgAstrbotDataDir.value.trim() : '');
        if (pathVal) qs.set('path', pathVal);
        const res = await apiGet(`/api/discover?${qs.toString()}`);
        if (res.ok && res.data && res.data.discovery) {
          state.discoveredData = res.data.discovery;
          state.discoveredCandidates = Array.isArray(res.data.candidates) ? res.data.candidates : state.discoveredCandidates;
          renderRulesDiscoveryInfo();
          renderRulesDiscoveredGroups();
          renderRulesPluginTable();
        }
      }
    } catch (_err) {
      // non-fatal demo sync
    }
  }

  function applyLanguage(lang, persist = true) {
    if (!I18N) return;
    I18N.setLang(lang, persist);
    if (dom.langToggleText) {
      dom.langToggleText.textContent = t('common.lang_toggle');
    }
    applyTheme(state.theme, false);
    renderLogStatusBadge();
    renderWizDryrunBadge();
    populateWebhookProviderSelect();
    updateArchModalContent();
    syncWizardAdapterUI();
    syncWizardIntervalUI();
    renderWizardDiscoveryInfo();
    renderWizardAuditSummary();
    if (state.bootstrap) {
      renderAll(false);
      setStatusLine(state.online ? t('common.online') : t('common.offline'));
      if (persist && state.bootstrap.demo_mode && state.online) {
        syncDemoLanguage(I18N.getLang());
      }
    }
  }

  /* ==========================================================================
     Tab Navigation
     ========================================================================== */
  function switchView(viewName) {
    if (!dom.views[viewName]) return;
    state.activeView = viewName;
    dom.navTabs.forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    Object.entries(dom.views).forEach(([k, el]) => {
      if (!el) return;
      const active = k === viewName;
      el.hidden = !active;
      el.classList.toggle('is-active', active);
    });
    if (viewName === 'overview') {
      updateDynamicClockTick();
    }
  }

  function jumpToPatCard() {
    switchView('seal');
    if (dom.patGuideDetails) dom.patGuideDetails.open = true;
    if (dom.patConfigCard) {
      dom.patConfigCard.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
    window.setTimeout(() => {
      if (dom.inputGithubPat) dom.inputGithubPat.focus();
    }, 220);
  }

  /* ==========================================================================
     Bootstrap Fetch & Polling
     ========================================================================== */
  async function loadBootstrap(forceRefresh = false, quiet = false) {
    if (state.isRefreshing) return;
    state.isRefreshing = true;
    if (dom.btnRefresh && !quiet) dom.btnRefresh.classList.add('is-spinning');

    try {
      const url = forceRefresh ? '/api/bootstrap?refresh=1' : '/api/bootstrap';
      const res = await apiGet(url);
      if (!res.ok) {
        state.online = false;
        renderOfflineState(res.data && (res.data.detail || res.data.error));
        return;
      }

      const data = res.data;
      if (data.auth_required) {
        state.authRequired = true;
        state.online = true;
        openLoginModal();
        return;
      }

      state.authRequired = false;
      closeLoginModal();
      state.csrfToken = data.csrf_token || state.csrfToken;
      state.online = true;
      state.bootstrap = data;
      state.lastSyncLocalMs = Date.now();

      // Adopt server language ONCE on first bootstrap only if user hasn't explicitly chosen in localStorage
      if (!state.initialLangAdopted) {
        state.initialLangAdopted = true;
        if (I18N && data.profile && data.profile.language) {
          let hasSavedLang = false;
          try {
            hasSavedLang = Boolean(window.localStorage.getItem(I18N.STORAGE_KEY));
          } catch (_err) {
            hasSavedLang = false;
          }
          if (!hasSavedLang) {
            const targetLang = String(data.profile.language).toLowerCase().startsWith('en') ? 'en' : 'zh';
            if (targetLang !== I18N.getLang()) {
              I18N.setLang(data.profile.language, false);
              if (dom.langToggleText) dom.langToggleText.textContent = t('common.lang_toggle');
              populateWebhookProviderSelect();
              updateArchModalContent();
            }
          }
        }
        applyTheme(state.theme, false);
        renderLogStatusBadge();
      }

      renderAll(true);

      // Attach SSE stream if an active background job exists
      if (data.active_job && data.active_job.job_id && data.active_job.status === 'running') {
        if (state.currentJobId !== data.active_job.job_id) {
          attachJobStream(data.active_job.job_id, 'main');
        }
      }

      // Auto-open onboarding wizard once if needs_onboarding === true
      if (data.needs_onboarding === true && !state.onboardingAutoOpened) {
        state.onboardingAutoOpened = true;
        openWizardModal(1);
      }

      setStatusLine(t('common.online'));
    } catch (err) {
      state.online = false;
      renderOfflineState(err && err.message ? err.message : 'Network error');
    } finally {
      state.isRefreshing = false;
      if (dom.btnRefresh) dom.btnRefresh.classList.remove('is-spinning');
    }
  }

  function renderOfflineState(detail) {
    if (dom.connLed) dom.connLed.className = 'led led-danger';
    if (dom.connLabel) dom.connLabel.textContent = t('common.offline');
    setModeBadge(dom.topModeBadge, t('common.offline'), 'badge-danger');
    showGlobalAlert(
      t('banner.offline_title'),
      detail || t('banner.offline_desc'),
      'danger',
      t('banner.offline_btn'),
      () => loadBootstrap(true)
    );
    setStatusLine(t('common.offline'));
  }

  /* ==========================================================================
     Master Render Pipeline
     ========================================================================== */
  function renderAll(syncFormsIfClean) {
    const b = state.bootstrap;
    if (!b) return;
    renderTopbar(b);
    renderBanners(b);
    renderOverview(b);
    renderInterlock(b);
    renderArchiveBay(b);
    renderRulesForm(b, syncFormsIfClean);
    renderTasks(b);
    renderSealView(b, syncFormsIfClean);
    renderAuditView(b);
    updateDynamicClockTick();
  }

  function renderTopbar(b) {
    const profile = b.profile || {};
    const status = b.status || {};
    const repo = b.repo || {};
    const brandName = (profile.brand_name || 'AstrBot Deadman').trim();
    const botName = (profile.bot_name || '').trim();

    document.title = `${brandName} // ${t('meta.title_suffix')}`;
    if (dom.brandMonogram) dom.brandMonogram.textContent = deriveMonogram(brandName);
    if (dom.brandTitle) {
      dom.brandTitle.textContent = botName && botName !== brandName
        ? `${brandName.toUpperCase()} // ${botName}`
        : brandName.toUpperCase();
    }

    if (status.trigger_locked) {
      setModeBadge(dom.topModeBadge, t('top.mode_locked'), 'badge-danger');
    } else if (status.paused) {
      setModeBadge(dom.topModeBadge, t('top.mode_paused'), 'badge-warn');
    } else if (status.armed) {
      setModeBadge(dom.topModeBadge, t('top.mode_armed'), 'badge-armed');
    } else {
      setModeBadge(dom.topModeBadge, t('top.mode_drill'), 'badge-ok');
    }

    if (dom.topDemoBadge) {
      dom.topDemoBadge.classList.toggle('is-hidden', !b.demo_mode);
    }

    // PAT Expiry Countdown Pill
    renderPatExpiryPill(repo.pat_expiry);

    if (dom.topbarRepoMeta) {
      dom.topbarRepoMeta.textContent = repo.slug ? repo.slug : 'local-only';
    }
    if (dom.topbarPlatform) {
      dom.topbarPlatform.textContent = `${b.platform || 'unknown'} · v${b.version || '1.0'}`;
    }
    if (dom.lastSyncClock) {
      dom.lastSyncClock.textContent = formatClock(new Date(state.lastSyncLocalMs || Date.now()));
    }

    if (dom.connLed) dom.connLed.className = 'led led-ok';
    if (dom.connLabel) dom.connLabel.textContent = t('common.online');

    const tasks = Array.isArray(b.tasks) ? b.tasks : [];
    const totalTasks = tasks.length;
    const readyTasks = tasks.filter((item) => {
      const st = String(item.state || item.status || '').toLowerCase();
      return st === 'ready' || st === 'running' || st === 'active';
    }).length;
    if (dom.tasksLed && dom.tasksLabel) {
      if (totalTasks === 0) {
        dom.tasksLed.className = 'led led-idle';
        dom.tasksLabel.textContent = t('top.tasks_na');
      } else {
        dom.tasksLed.className = readyTasks === totalTasks ? 'led led-ok' : 'led led-warn';
        dom.tasksLabel.textContent = t('top.tasks_label', { ok: readyTasks, total: totalTasks });
      }
    }
  }

  function renderPatExpiryPill(patExp) {
    if (!dom.btnPatExpiryPill || !dom.patPillLed || !dom.patPillText) return;
    if (!patExp || !patExp.stage || patExp.stage === 'unknown') {
      dom.btnPatExpiryPill.classList.add('is-hidden');
      return;
    }
    const stage = patExp.stage;
    const days = isFiniteNum(patExp.days_remaining) ? Math.max(0, Math.round(patExp.days_remaining)) : null;

    if (stage === 'ok') {
      if (days === null) {
        dom.btnPatExpiryPill.classList.add('is-hidden');
        return;
      }
      dom.btnPatExpiryPill.className = 'pat-pill mono';
      dom.patPillLed.className = 'led led-ok';
      dom.patPillText.textContent = t('top.pat_ok', { days });
      return;
    }

    if (stage === '30d' || stage === '7d') {
      dom.btnPatExpiryPill.className = 'pat-pill mono is-warn';
      dom.patPillLed.className = 'led led-warn';
      dom.patPillText.textContent = days !== null ? t('top.pat_warn', { days }) : `PAT ${stage}`;
      return;
    }

    dom.btnPatExpiryPill.className = 'pat-pill mono is-danger';
    dom.patPillLed.className = 'led led-danger';
    dom.patPillText.textContent = stage === 'expired' ? t('top.pat_expired') : t('top.pat_critical');
  }

  function showGlobalAlert(title, desc, variant, btnLabel, btnHandler) {
    if (!dom.globalAlert) return;
    dom.globalAlert.className = `alert-strip ${variant === 'danger' ? 'is-danger' : variant === 'info' ? 'is-info' : ''}`;
    if (dom.globalAlertTitle) dom.globalAlertTitle.textContent = title || '';
    if (dom.globalAlertDesc) dom.globalAlertDesc.textContent = desc || '';
    if (dom.globalAlertBtn) {
      if (btnLabel && typeof btnHandler === 'function') {
        dom.globalAlertBtn.textContent = btnLabel;
        dom.globalAlertBtn.classList.remove('is-hidden');
        dom.globalAlertBtn.onclick = btnHandler;
      } else {
        dom.globalAlertBtn.classList.add('is-hidden');
        dom.globalAlertBtn.onclick = null;
      }
    }
  }

  function hideGlobalAlert() {
    if (dom.globalAlert) dom.globalAlert.classList.add('is-hidden');
  }

  function renderBanners(b) {
    const repo = b.repo || {};
    const status = b.status || {};

    // 1. Workflow Disabled Banner
    const wfDisabled = repo.workflow_state === 'disabled_inactivity' || repo.workflow_state === 'disabled_manually';
    if (dom.bannerWorkflowDisabled) {
      dom.bannerWorkflowDisabled.classList.toggle('is-hidden', !wfDisabled);
      if (wfDisabled && dom.bannerWorkflowDesc) {
        dom.bannerWorkflowDesc.textContent = repo.workflow_state === 'disabled_manually'
          ? t('banner.workflow_manual')
          : t('banner.workflow_inactivity');
      }
    }

    // 2. Post-Trigger Read-Only Lock Banner
    if (dom.bannerTriggerLocked) {
      dom.bannerTriggerLocked.classList.toggle('is-hidden', !status.trigger_locked);
    }

    // 3. Global Alert priority
    if (repo.reachable && repo.is_private === false) {
      showGlobalAlert(t('banner.public_title'), t('banner.public_desc'), 'danger');
    } else if (status.paused) {
      showGlobalAlert(
        t('banner.paused_title'),
        t('banner.paused_desc'),
        'warn',
        t('banner.paused_btn'),
        () => handlePauseResume(false)
      );
    } else if (status.snoozed && status.snooze_until_utc) {
      showGlobalAlert(
        t('banner.snoozed_title'),
        t('banner.snoozed_desc', { until: formatLocalDateTime(status.snooze_until_utc) }),
        'info'
      );
    } else if (b.demo_mode) {
      showGlobalAlert(t('banner.demo_title'), t('banner.demo_desc'), 'info');
    } else {
      hideGlobalAlert();
    }
  }

  /* ==========================================================================
     Tab 1: Overview & Dynamic 1-Second Clock Tick
     ========================================================================== */
  function renderOverview(b) {
    const status = b.status || {};
    const cfg = b.config || {};
    const actCfg = cfg.activity || {};
    const popupShort = formatPopupShort(status.popup_seconds);

    if (dom.popupSub) {
      dom.popupSub.textContent = t('overview.btn_popup_sub', { p: popupShort });
    }
    if (dom.pauseTitle && dom.pauseSub) {
      if (status.paused) {
        dom.pauseTitle.textContent = t('overview.btn_resume');
        dom.pauseSub.textContent = t('overview.btn_resume_sub');
      } else {
        dom.pauseTitle.textContent = t('overview.btn_pause');
        dom.pauseSub.textContent = t('overview.btn_pause_sub');
      }
    }

    if (dom.btnKeepalive) {
      dom.btnKeepalive.disabled = Boolean(status.trigger_locked);
    }
    if (dom.btnPauseResume) {
      dom.btnPauseResume.disabled = Boolean(status.trigger_locked);
    }

    // Active Liveness Source Badges
    renderLivenessSignals(status.activity_signals || [], actCfg);

    // Sealed Note Footer
    const msgText = (b.message && b.message.text) ? b.message.text.trim() : '';
    const firstLine = (msgText.split(/\r?\n/).find((l) => l.trim()) || '--').replace(/^#+\s*/, '');
    if (dom.sealedNoteQuote) dom.sealedNoteQuote.textContent = firstLine;
  }

  function renderLivenessSignals(signals, actCfg) {
    if (!dom.livenessSignalsBar) return;
    clearEl(dom.livenessSignalsBar);

    const findSig = (needle) => signals.find((s) => String(s.source || '').toLowerCase().includes(needle));
    const osSig = findSig('os_idle') || findSig('win32') || findSig('darwin') || findSig('linux');
    const chatSig = findSig('astrbot') || findSig('chat');
    const manualSig = findSig('manual') || findSig('keepalive');

    const pills = [
      {
        label: t('overview.signal_os'),
        enabled: actCfg.os_idle_enabled !== false,
        sig: osSig,
      },
      {
        label: t('overview.signal_chat'),
        enabled: Boolean(actCfg.astrbot_chat_enabled),
        sig: chatSig,
      },
      {
        label: t('overview.signal_mobile'),
        enabled: true,
        sig: manualSig,
      },
      {
        label: t('overview.signal_webhook'),
        enabled: Boolean(actCfg.webhook_keepalive_enabled),
        sig: findSig('webhook'),
      },
    ];

    pills.forEach((p) => {
      const chip = document.createElement('span');
      const led = document.createElement('span');
      led.setAttribute('aria-hidden', 'true');
      let meta = '';
      if (!p.enabled) {
        chip.className = 'signal-pill mono';
        led.className = 'led led-idle';
        meta = t('overview.signal_off');
      } else if (p.sig && p.sig.healthy === false) {
        chip.className = 'signal-pill is-warn mono';
        led.className = 'led led-warn';
        meta = t('overview.signal_unhealthy');
      } else {
        chip.className = 'signal-pill is-active mono';
        led.className = 'led led-ok';
        if (p.sig && isFiniteNum(p.sig.idle_seconds)) {
          meta = t('overview.signal_idle_s', { idle: formatIdleCompact(p.sig.idle_seconds) });
        } else {
          meta = t('overview.signal_healthy');
        }
      }
      const lbl = document.createElement('span');
      lbl.textContent = `${p.label} · ${meta}`;
      chip.appendChild(led);
      chip.appendChild(lbl);
      dom.livenessSignalsBar.appendChild(chip);
    });
  }

  function layoutRulerLabels(warnH, trigH, popupSec, warnPct, trigPct) {
    const popupShort = formatPopupShort(popupSec);
    const containerW = dom.rulerLabels ? dom.rulerLabels.clientWidth : 0;
    const isNarrow = (containerW > 0 && containerW < 460) || (containerW === 0 && window.innerWidth <= 520);

    if (dom.rulerWarnLabel) {
      dom.rulerWarnLabel.textContent = t('overview.ruler_warn', { h: warnH });
    }
    if (dom.rulerTriggerLabel) {
      dom.rulerTriggerLabel.textContent = t(
        isNarrow ? 'overview.ruler_trigger_compact' : 'overview.ruler_trigger',
        { h: trigH, p: popupShort }
      );
    }

    if (!dom.rulerWarnLabel || !dom.rulerTriggerLabel) return;

    if (containerW <= 0) {
      const safeTrigPct = isNarrow ? clamp(trigPct, 66, 70) : clamp(trigPct, 68, 78);
      const safeWarnPct = clamp(warnPct, 18, safeTrigPct - 16);
      dom.rulerWarnLabel.style.left = `${safeWarnPct}%`;
      dom.rulerWarnLabel.style.transform = 'translateX(-50%)';
      dom.rulerTriggerLabel.style.left = `${safeTrigPct}%`;
      dom.rulerTriggerLabel.style.transform = 'translateX(-100%)';
      return;
    }

    const gap = 12;
    const wStart = dom.rulerStartLabel ? dom.rulerStartLabel.offsetWidth : 0;
    const wWarn = dom.rulerWarnLabel.offsetWidth;
    const wTrig = dom.rulerTriggerLabel.offsetWidth;
    const wEnd = dom.rulerEndLabel ? dom.rulerEndLabel.offsetWidth : 0;

    const maxTrigLeft = Math.max(0, containerW - wEnd - gap - wTrig);
    const minTrigLeft = Math.min(maxTrigLeft, wStart + gap + wWarn + gap);
    const desiredTrigLeft = (trigPct / 100) * containerW - wTrig;
    const trigLeft = clamp(desiredTrigLeft, minTrigLeft, maxTrigLeft);

    const maxWarnLeft = Math.max(0, trigLeft - gap - wWarn);
    const minWarnLeft = Math.min(maxWarnLeft, wStart + gap);
    const desiredWarnLeft = (warnPct / 100) * containerW - wWarn / 2;
    const warnLeft = clamp(desiredWarnLeft, minWarnLeft, maxWarnLeft);

    dom.rulerWarnLabel.style.left = `${warnLeft.toFixed(1)}px`;
    dom.rulerWarnLabel.style.transform = 'none';
    dom.rulerTriggerLabel.style.left = `${trigLeft.toFixed(1)}px`;
    dom.rulerTriggerLabel.style.transform = 'none';
  }

  function updateDynamicClockTick() {
    const b = state.bootstrap;
    if (!b || !b.status) return;
    const status = b.status;

    const warnH = isFiniteNum(status.warning_hours) && status.warning_hours > 0 ? status.warning_hours : 48;
    const trigH = isFiniteNum(status.trigger_hours) && status.trigger_hours > warnH ? status.trigger_hours : 72;
    const popupSec = isFiniteNum(status.popup_seconds) ? status.popup_seconds : 300;
    const graceMin = isFiniteNum(status.cloud_grace_minutes) ? status.cloud_grace_minutes : 15;
    const extraH = Math.max(popupSec / 3600, graceMin / 60, trigH * 0.06);
    const totalScaleH = trigH + extraH;

    // Position ruler zones dynamically
    const warnPct = clamp((warnH / totalScaleH) * 100, 10, 80);
    const trigPct = clamp((trigH / totalScaleH) * 100, warnPct + 6, 95);
    layoutRulerLabels(warnH, trigH, popupSec, warnPct, trigPct);
    if (dom.rulerWarnZone) {
      dom.rulerWarnZone.style.left = `${warnPct}%`;
      dom.rulerWarnZone.style.width = `${Math.max(0, trigPct - warnPct)}%`;
    }
    if (dom.rulerFinalZone) {
      dom.rulerFinalZone.style.left = `${trigPct}%`;
      dom.rulerFinalZone.style.width = `${Math.max(0, 100 - trigPct)}%`;
    }

    // Compute live elapsed seconds since bootstrap sync
    const elapsedSecSinceSync = state.lastSyncLocalMs > 0 ? Math.max(0, (Date.now() - state.lastSyncLocalMs) / 1000) : 0;
    const baseIdleSec = isFiniteNum(status.idle_hours) ? status.idle_hours * 3600 : 0;
    const liveIdleSec = (status.paused || status.trigger_locked) ? baseIdleSec : baseIdleSec + elapsedSecSinceSync;
    const liveIdleH = liveIdleSec / 3600;
    const remTriggerSec = Math.max(0, trigH * 3600 - liveIdleSec);
    const remWarnH = Math.max(0, warnH - liveIdleH);
    const remTrigH = remTriggerSec / 3600;

    if (dom.bigClock) {
      if (status.trigger_locked) {
        dom.bigClock.textContent = '00 : 00 : 00';
        dom.bigClock.className = 'big-clock mono is-danger';
      } else if (status.paused) {
        dom.bigClock.textContent = formatBigHMS(remTriggerSec);
        dom.bigClock.className = 'big-clock mono is-muted';
      } else {
        dom.bigClock.textContent = formatBigHMS(remTriggerSec);
        if (liveIdleH >= trigH) dom.bigClock.className = 'big-clock mono is-danger';
        else if (liveIdleH >= warnH) dom.bigClock.className = 'big-clock mono is-warn';
        else dom.bigClock.className = 'big-clock mono';
      }
    }

    if (dom.clockModeTag) {
      dom.clockModeTag.textContent = status.trigger_locked
        ? 'LOCKED'
        : status.paused
          ? 'PAUSED'
          : status.armed
            ? 'ARMED'
            : 'DRILL';
    }

    const lastAliveStr = formatLocalDateTime(status.last_alive_utc, true);
    const srcStr = mapAliveSource(status.last_alive_source);
    if (dom.clockSub) {
      if (status.trigger_locked) {
        dom.clockSub.textContent = t('overview.clock_sub_locked');
      } else if (status.paused) {
        dom.clockSub.textContent = t('overview.clock_sub_paused', { last: lastAliveStr });
      } else {
        dom.clockSub.textContent = t('overview.clock_sub_tpl', {
          idle: formatIdleCompact(liveIdleSec),
          last: lastAliveStr,
          source: srcStr,
        });
      }
    }

    // Header LED & stage chip
    if (status.trigger_locked) {
      if (dom.stateLed) dom.stateLed.className = 'led led-danger';
      if (dom.stateHeading) dom.stateHeading.textContent = t('overview.stage_locked');
      if (dom.nextStageChip) dom.nextStageChip.textContent = t('overview.next_locked');
      if (dom.phaseCaption) dom.phaseCaption.textContent = t('overview.phase_locked');
    } else if (status.paused) {
      if (dom.stateLed) dom.stateLed.className = 'led led-idle';
      if (dom.stateHeading) dom.stateHeading.textContent = t('overview.stage_paused');
      if (dom.nextStageChip) dom.nextStageChip.textContent = t('overview.next_paused');
      if (dom.phaseCaption) dom.phaseCaption.textContent = t('overview.phase_paused');
    } else if (liveIdleH >= trigH) {
      if (dom.stateLed) dom.stateLed.className = 'led led-danger';
      if (dom.stateHeading) dom.stateHeading.textContent = t('overview.stage_confirm');
      if (dom.nextStageChip) dom.nextStageChip.textContent = t('overview.next_trigger', { time: formatCompactCountdown(0) });
      if (dom.phaseCaption) dom.phaseCaption.textContent = t('overview.phase_final');
    } else if (liveIdleH >= warnH) {
      if (dom.stateLed) dom.stateLed.className = 'led led-warn';
      if (dom.stateHeading) dom.stateHeading.textContent = t('overview.stage_warning');
      if (dom.nextStageChip) dom.nextStageChip.textContent = t('overview.next_trigger', { time: formatCompactCountdown(remTrigH) });
      if (dom.phaseCaption) dom.phaseCaption.textContent = t('overview.phase_warn');
    } else {
      if (dom.stateLed) dom.stateLed.className = 'led led-ok';
      if (dom.stateHeading) dom.stateHeading.textContent = status.snoozed ? t('overview.stage_snoozed') : t('overview.stage_active');
      if (dom.nextStageChip) dom.nextStageChip.textContent = t('overview.next_warn', { time: formatCompactCountdown(remWarnH) });
      if (dom.phaseCaption) dom.phaseCaption.textContent = t('overview.phase_normal');
    }

    // Needle & fill
    const fillPct = status.trigger_locked ? 100 : clamp((liveIdleH / totalScaleH) * 100, 0, 100);
    if (dom.scaleFill) {
      dom.scaleFill.style.width = `${fillPct.toFixed(2)}%`;
      dom.scaleFill.className = 'scale-fill' + (fillPct >= trigPct ? ' is-danger' : fillPct >= warnPct ? ' is-warn' : '');
    }
    if (dom.scaleNeedle) {
      dom.scaleNeedle.style.left = `${clamp(fillPct, 0, 99.6).toFixed(2)}%`;
    }
  }

  /* ==========================================================================
     3D Flip-Up Safety Cover Interlock & Archive Bay
     ========================================================================== */
  function setCoverOpen(open) {
    state.coverOpen = Boolean(open);
    if (dom.safetyCover) {
      dom.safetyCover.classList.toggle('is-open', state.coverOpen);
      dom.safetyCover.setAttribute('aria-expanded', state.coverOpen ? 'true' : 'false');
    }
    if (dom.btnCloseCover) {
      dom.btnCloseCover.classList.toggle('is-hidden', !state.coverOpen);
    }
  }

  function renderInterlock(b) {
    const status = b.status || {};
    const locked = Boolean(status.trigger_locked);
    const armed = Boolean(status.armed);

    if (dom.metalToggle) {
      dom.metalToggle.classList.toggle('is-armed', armed);
      dom.metalToggle.disabled = locked;
    }
    if (dom.safetyCover) {
      dom.safetyCover.disabled = locked;
    }
    if (locked && state.coverOpen) setCoverOpen(false);

    if (locked) {
      if (dom.armLed) dom.armLed.className = 'led led-danger';
      if (dom.armLedText) {
        dom.armLedText.textContent = t('interlock.locked_label');
        dom.armLedText.className = 'mono interlock-led-label is-armed';
      }
      if (dom.armTitle) dom.armTitle.textContent = t('interlock.title_locked');
      if (dom.armDesc) dom.armDesc.textContent = t('interlock.desc_locked');
    } else if (armed) {
      if (dom.armLed) dom.armLed.className = 'led led-armed';
      if (dom.armLedText) {
        dom.armLedText.textContent = t('interlock.armed_label');
        dom.armLedText.className = 'mono interlock-led-label is-armed';
      }
      if (dom.armTitle) dom.armTitle.textContent = t('interlock.title_armed');
      if (dom.armDesc) dom.armDesc.textContent = t('interlock.desc_armed');
    } else {
      if (dom.armLed) dom.armLed.className = 'led led-safe';
      if (dom.armLedText) {
        dom.armLedText.textContent = t('interlock.safe_label');
        dom.armLedText.className = 'mono interlock-led-label';
      }
      if (dom.armTitle) dom.armTitle.textContent = t('interlock.title_safe');
      if (dom.armDesc) dom.armDesc.textContent = t('interlock.desc_safe');
    }
  }

  function renderArchiveBay(b) {
    const status = b.status || {};
    const repo = b.repo || {};
    const audit = b.audit || {};
    const cfg = b.config || {};
    const archCfg = cfg.archive || {};

    const encrypted = Boolean(audit.encrypted || archCfg.encryption_enabled);
    if (dom.backupEncryptedBadge) {
      dom.backupEncryptedBadge.classList.toggle('is-hidden', !encrypted);
    }

    if (audit.available) {
      setTag(
        dom.backupAuditBadge,
        audit.passed ? t('archive.audit_pass') : t('archive.audit_fail'),
        audit.passed ? 'tag-ok' : 'tag-danger'
      );
    } else {
      setTag(dom.backupAuditBadge, t('archive.audit_none'), 'tag-neutral');
    }

    if (dom.valBackupSize) dom.valBackupSize.textContent = formatBytes(status.last_backup_size_bytes);
    if (dom.valBackupCycle) {
      dom.valBackupCycle.textContent = t('archive.cycle_fmt', { days: status.backup_interval_days || 7 });
    }
    if (dom.valLastBackup) dom.valLastBackup.textContent = formatLocalDateTime(status.last_backup_utc, true);
    if (dom.valArchiveScope) {
      const adapterName = archCfg.adapter === 'folder' ? 'Folder' : 'AstrBot';
      const wlCount = (archCfg.astrbot && Array.isArray(archCfg.astrbot.whitelist_groups))
        ? archCfg.astrbot.whitelist_groups.length : 0;
      dom.valArchiveScope.textContent = archCfg.adapter === 'folder'
        ? `${adapterName} (${(archCfg.folder && archCfg.folder.pii_mode) || 'scan_only'})`
        : `${adapterName} · WL ${wlCount}`;
    }

    if (dom.valLeakSummary) {
      if (!audit.available) {
        dom.valLeakSummary.textContent = '--';
        dom.valLeakSummary.className = 'mono';
      } else if (audit.passed) {
        const gates = Array.isArray(audit.gates) ? audit.gates : [];
        const passed = gates.filter((g) => g.passed).length;
        dom.valLeakSummary.textContent = t('archive.leaks_clean', { passed, total: gates.length || 7 });
        dom.valLeakSummary.className = 'mono is-ok';
      } else {
        dom.valLeakSummary.textContent = t('archive.leaks_hits', { hits: audit.total_hits || 0 });
        dom.valLeakSummary.className = 'mono is-danger';
      }
    }

    const sha = status.last_backup_sha256 || audit.archive_sha256 || '';
    if (dom.valBackupSha) {
      dom.valBackupSha.textContent = sha ? `${sha.slice(0, 12)}…` : '--';
      dom.valBackupSha.title = sha;
    }
    if (dom.btnCopyShaMini) {
      dom.btnCopyShaMini.disabled = !sha;
      dom.btnCopyShaMini.dataset.sha = sha;
    }

    const slug = (repo.slug || '').trim();
    const repoUrl = slug ? `https://github.com/${slug}` : '';
    setSafeHref(dom.linkRepo, repoUrl);
    setSafeHref(dom.linkReleases, repoUrl ? `${repoUrl}/releases` : '');
    setSafeHref(dom.linkActions, repoUrl ? `${repoUrl}/actions` : '');
  }

  /* ==========================================================================
     Tab 2: Rules Form Synchronization & Rendering
     ========================================================================== */
  function setConfigDirty(dirty) {
    state.configDirty = Boolean(dirty);
    if (dom.navRulesDirty) dom.navRulesDirty.classList.toggle('is-hidden', !state.configDirty);
    if (dom.configDirtyIndicator) dom.configDirtyIndicator.classList.toggle('is-hidden', !state.configDirty);
  }

  function renderRulesForm(b, syncIfClean) {
    const cfg = b.config || {};
    state.detectedSystemProxy = cfg.detected_system_proxy || '';

    // Always update non-draft read-only indicators
    if (dom.badgeWebhookKeepaliveToken) {
      const hasTk = Boolean(cfg.has_webhook_keepalive_token);
      setTag(
        dom.badgeWebhookKeepaliveToken,
        hasTk ? t('common.configured') : t('common.not_configured'),
        hasTk ? 'tag-ok' : 'tag-neutral'
      );
    }
    if (dom.cryptoPassphraseBadge) {
      const hasPass = Boolean(cfg.has_archive_passphrase);
      setTag(
        dom.cryptoPassphraseBadge,
        hasPass ? t('common.configured') : t('common.not_configured'),
        hasPass ? 'tag-ok' : 'tag-neutral'
      );
    }
    if (dom.emailConfiguredBadge) {
      const hasPw = Boolean(cfg.has_smtp_password);
      setTag(
        dom.emailConfiguredBadge,
        hasPw ? t('common.configured') : t('common.not_configured'),
        hasPw ? 'tag-ok' : 'tag-neutral'
      );
    }
    updateSystemProxyReadout();

    // Update watchdog info text
    const watchdogDays = (cfg.timing && cfg.timing.cloud_watchdog_days) || 45;
    if (dom.cloudWatchdogInfo) {
      dom.cloudWatchdogInfo.textContent = t('rules.watchdog_note', { days: watchdogDays });
    }

    if (!syncIfClean || state.configDirty) {
      selectCloudInterval(state.cloudIntervalDraft, false);
      selectProxyMode(state.githubProxyMode, false);
      renderWhitelistChips();
      renderDenylistChips();
      renderRulesDiscoveryInfo();
      renderRulesDiscoveredGroups();
      renderRulesPluginTable();
      renderWebhookList('webhook');
      renderWebhookList('contact');
      updatePassphraseStrengthUI();
      if (dom.configValidationMsg && !dom.configValidationMsg.classList.contains('is-hidden')) {
        validateConfigDraft();
      }
      return;
    }

    const prof = cfg.profile || {};
    const timing = cfg.timing || {};
    const act = cfg.activity || {};
    const gh = cfg.github || {};
    const arch = cfg.archive || {};
    const ab = arch.astrbot || {};
    const fl = arch.folder || {};
    const notif = cfg.notifications || {};
    const im = notif.astrbot_im || {};
    const mail = notif.email || {};

    if (dom.cfgBrandName) dom.cfgBrandName.value = prof.brand_name || '';
    if (dom.cfgBotName) dom.cfgBotName.value = prof.bot_name || '';

    if (dom.cfgOsIdle) dom.cfgOsIdle.checked = act.os_idle_enabled !== false;
    if (dom.cfgAstrbotChat) dom.cfgAstrbotChat.checked = Boolean(act.astrbot_chat_enabled);
    if (dom.astrbotChatDrawer) dom.astrbotChatDrawer.classList.toggle('is-collapsed', !act.astrbot_chat_enabled);
    if (dom.cfgAstrbotOwnerIds) {
      dom.cfgAstrbotOwnerIds.value = Array.isArray(act.astrbot_owner_ids) ? act.astrbot_owner_ids.join(', ') : '';
    }
    if (dom.cfgWebhookKeepalive) dom.cfgWebhookKeepalive.checked = Boolean(act.webhook_keepalive_enabled);

    if (dom.cfgBackupIntervalDays) dom.cfgBackupIntervalDays.value = timing.backup_interval_days ?? 7;
    syncBackupIntervalPresets();
    if (dom.cfgWarningHours) dom.cfgWarningHours.value = timing.warning_hours ?? 48;
    if (dom.cfgTriggerHours) dom.cfgTriggerHours.value = timing.trigger_hours ?? 72;
    if (dom.cfgPopupMinutes) dom.cfgPopupMinutes.value = ((timing.popup_seconds ?? 300) / 60);
    if (dom.cfgCloudGraceMinutes) dom.cfgCloudGraceMinutes.value = timing.cloud_grace_minutes ?? 15;
    selectCloudInterval(timing.cloud_check_interval_hours || 3, false);

    selectAdapter(arch.adapter === 'folder' ? 'folder' : 'astrbot', false);
    if (dom.cfgAstrbotDataDir) dom.cfgAstrbotDataDir.value = ab.data_dir || '';
    if (dom.cfgDefaultUnknownPolicy) dom.cfgDefaultUnknownPolicy.value = ab.default_unknown_plugin_policy || 'holdback';
    state.whitelistDraft = Array.isArray(ab.whitelist_groups) ? [...ab.whitelist_groups] : [];
    state.pluginPoliciesDraft = ab.plugin_policies ? { ...ab.plugin_policies } : {};
    renderWhitelistChips();
    renderRulesDiscoveredGroups();
    renderRulesPluginTable();

    if (dom.cfgFolderSourceDir) dom.cfgFolderSourceDir.value = fl.source_dir || '';
    if (dom.cfgFolderDeadmanignore) dom.cfgFolderDeadmanignore.checked = fl.respect_deadmanignore !== false;
    selectFolderPiiMode(fl.pii_mode === 'scrub_and_audit' ? 'scrub_and_audit' : 'scan_only', false);
    if (dom.cfgFolderExcludes) {
      dom.cfgFolderExcludes.value = Array.isArray(fl.exclude_globs) ? fl.exclude_globs.join(', ') : '';
    }

    state.denylistDraft = Array.isArray(arch.custom_denylist) ? [...arch.custom_denylist] : [];
    renderDenylistChips();
    renderRulesDiscoveryInfo();

    if (dom.cfgEncryptionEnabled) dom.cfgEncryptionEnabled.checked = Boolean(arch.encryption_enabled);
    if (dom.cryptoPassphraseDrawer) {
      dom.cryptoPassphraseDrawer.classList.toggle('is-collapsed', !arch.encryption_enabled);
    }
    updatePassphraseStrengthUI();

    if (dom.cfgAstrbotImEnabled) dom.cfgAstrbotImEnabled.checked = Boolean(im.enabled);
    if (dom.imConfigDrawer) dom.imConfigDrawer.classList.toggle('is-collapsed', !im.enabled);
    if (dom.cfgImApiUrl) dom.cfgImApiUrl.value = im.api_url || '';
    if (dom.cfgImTargetUmo) dom.cfgImTargetUmo.value = im.target_umo || '';

    if (dom.cfgDesktopNotify) dom.cfgDesktopNotify.checked = notif.desktop ? notif.desktop.enabled !== false : true;
    if (dom.cfgEmailEnabled) dom.cfgEmailEnabled.checked = Boolean(mail.enabled);
    if (dom.emailConfigDrawer) dom.emailConfigDrawer.classList.toggle('is-collapsed', !mail.enabled);
    if (dom.cfgSmtpHost) dom.cfgSmtpHost.value = mail.smtp_host || '';
    if (dom.cfgSmtpPort) dom.cfgSmtpPort.value = mail.smtp_port ?? 465;
    if (dom.cfgSmtpUser) dom.cfgSmtpUser.value = mail.username || '';
    if (dom.cfgSmtpFrom) dom.cfgSmtpFrom.value = mail.from_addr || '';
    if (dom.cfgEmailTo) dom.cfgEmailTo.value = Array.isArray(mail.to_addrs) ? mail.to_addrs.join(', ') : '';
    if (dom.cfgSmtpSecurity) {
      dom.cfgSmtpSecurity.value = mail.use_starttls ? 'starttls' : (mail.use_ssl === false ? 'none' : 'ssl');
    }
    if (dom.cfgSmtpPassword) dom.cfgSmtpPassword.value = '';
    if (dom.cfgCloudPrewarning) dom.cfgCloudPrewarning.checked = notif.cloud_prewarning_enabled !== false;

    state.webhooksDraft = Array.isArray(notif.webhooks) ? notif.webhooks.map((w) => ({ ...w })) : [];
    state.contactsDraft = Array.isArray(notif.post_release_contacts) ? notif.post_release_contacts.map((c) => ({ ...c })) : [];
    state.pendingSecretsDraft = {};
    renderWebhookList('webhook');
    renderWebhookList('contact');
    if (dom.cfgPostReleaseEmails) {
      dom.cfgPostReleaseEmails.value = Array.isArray(notif.post_release_emails) ? notif.post_release_emails.join(', ') : '';
    }

    if (dom.cfgGithubProxyUrl) dom.cfgGithubProxyUrl.value = gh.proxy_url || '';
    selectProxyMode(gh.proxy_mode || 'system', false);
    setConfigDirty(false);
  }

  function syncBackupIntervalPresets() {
    const val = Number(dom.cfgBackupIntervalDays ? dom.cfgBackupIntervalDays.value : 7);
    dom.backupIntervalPresets.forEach((btn) => {
      btn.classList.toggle('is-selected', Number(btn.dataset.days) === val);
    });
  }

  function selectCloudInterval(hours, markDirty) {
    const h = [1, 3, 6, 12].includes(Number(hours)) ? Number(hours) : 3;
    state.cloudIntervalDraft = h;
    dom.cloudIntervalBtns.forEach((btn) => {
      const sel = Number(btn.dataset.hours) === h;
      btn.classList.toggle('is-selected', sel);
      btn.setAttribute('aria-checked', sel ? 'true' : 'false');
    });
    const mins = CLOUD_INTERVAL_MINUTES[h] || 240;
    if (dom.cloudMinutesReadout) {
      dom.cloudMinutesReadout.textContent = `${t('common.minutes_per_month', { mins })} ${t('common.free_quota_note')}`;
    }
    if (markDirty) setConfigDirty(true);
  }

  function selectAdapter(adapter, markDirty) {
    state.adapterDraft = adapter === 'folder' ? 'folder' : 'astrbot';
    dom.adapterBtns.forEach((btn) => {
      const sel = btn.dataset.adapter === state.adapterDraft;
      btn.classList.toggle('is-selected', sel);
      btn.setAttribute('aria-checked', sel ? 'true' : 'false');
    });
    if (dom.paneAdapterAstrbot) dom.paneAdapterAstrbot.classList.toggle('is-hidden', state.adapterDraft !== 'astrbot');
    if (dom.paneAdapterFolder) dom.paneAdapterFolder.classList.toggle('is-hidden', state.adapterDraft !== 'folder');
    if (markDirty) setConfigDirty(true);
  }

  function selectFolderPiiMode(mode, markDirty) {
    state.folderPiiDraft = mode === 'scrub_and_audit' ? 'scrub_and_audit' : 'scan_only';
    dom.folderPiiBtns.forEach((btn) => {
      const sel = btn.dataset.pii === state.folderPiiDraft;
      btn.classList.toggle('is-selected', sel);
      btn.setAttribute('aria-checked', sel ? 'true' : 'false');
    });
    if (markDirty) setConfigDirty(true);
  }

  function selectProxyMode(mode, markDirty) {
    const m = ['system', 'custom', 'direct'].includes(mode) ? mode : 'system';
    state.githubProxyMode = m;
    dom.proxyModeBtns.forEach((btn) => {
      const sel = btn.dataset.proxyMode === m;
      btn.classList.toggle('is-selected', sel);
      btn.setAttribute('aria-checked', sel ? 'true' : 'false');
    });
    if (dom.proxyModeBadge) {
      const labelKey = m === 'custom' ? 'rules.proxy_custom' : m === 'direct' ? 'rules.proxy_direct' : 'rules.proxy_system';
      setTag(dom.proxyModeBadge, t(labelKey), m === 'direct' ? 'tag-neutral' : 'tag-ok');
    }
    const isCustom = m === 'custom';
    if (dom.customProxyField) dom.customProxyField.classList.toggle('is-hidden', !isCustom);
    if (dom.cfgGithubProxyUrl) dom.cfgGithubProxyUrl.disabled = !isCustom;
    if (markDirty) setConfigDirty(true);
  }

  function updateSystemProxyReadout() {
    if (!dom.sysProxyLed || !dom.sysProxyReadout) return;
    if (state.detectedSystemProxy) {
      dom.sysProxyLed.className = 'led led-ok';
      dom.sysProxyReadout.textContent = t('rules.proxy_sys_detect', { val: state.detectedSystemProxy });
    } else {
      dom.sysProxyLed.className = 'led led-idle';
      dom.sysProxyReadout.textContent = t('rules.proxy_sys_none');
    }
  }

  function renderChipRack(container, items, emptyKey, onRemove) {
    if (!container) return;
    clearEl(container);
    if (!items.length) {
      const empty = document.createElement('span');
      empty.className = 'empty-line mono';
      empty.textContent = t(emptyKey);
      container.appendChild(empty);
      return;
    }
    items.forEach((val, idx) => {
      const chip = document.createElement('span');
      chip.className = 'group-chip mono';
      const txt = document.createElement('span');
      txt.textContent = val;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-del';
      btn.textContent = '×';
      btn.setAttribute('aria-label', `${t('common.delete')} ${val}`);
      btn.addEventListener('click', () => onRemove(idx));
      chip.appendChild(txt);
      chip.appendChild(btn);
      container.appendChild(chip);
    });
  }

  function renderWhitelistChips() {
    renderChipRack(dom.whitelistChips, state.whitelistDraft, 'rules.whitelist_empty', (idx) => {
      state.whitelistDraft.splice(idx, 1);
      renderWhitelistChips();
      renderRulesDiscoveredGroups();
      setConfigDirty(true);
    });
  }

  function renderDenylistChips() {
    renderChipRack(dom.denylistChips, state.denylistDraft, 'rules.denylist_empty', (idx) => {
      state.denylistDraft.splice(idx, 1);
      renderDenylistChips();
      setConfigDirty(true);
    });
  }

  function renderDiscoveredGroupsInto(container, groups, whitelistArr, onToggle) {
    if (!container) return;
    clearEl(container);
    if (!Array.isArray(groups) || !groups.length) {
      container.classList.add('is-hidden');
      return;
    }
    container.classList.remove('is-hidden');
    groups.forEach((g) => {
      const gid = String(g.group_id || '').trim();
      if (!gid) return;
      const label = document.createElement('label');
      label.className = 'group-check-card';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = whitelistArr.includes(gid);
      cb.addEventListener('change', () => onToggle(gid, cb.checked));

      const meta = document.createElement('div');
      meta.className = 'group-check-meta';
      const nameEl = document.createElement('span');
      nameEl.className = 'group-check-name mono';
      nameEl.textContent = g.display_name ? `${g.display_name} (${gid})` : gid;
      const subEl = document.createElement('span');
      subEl.className = 'group-check-sub mono';
      subEl.textContent = `${g.platform_id || 'im'} · ${formatNumber(g.message_count || 0)} msgs`;
      meta.appendChild(nameEl);
      meta.appendChild(subEl);

      label.appendChild(cb);
      label.appendChild(meta);
      container.appendChild(label);
    });
  }

  function renderRulesDiscoveredGroups() {
    const groups = state.discoveredData && Array.isArray(state.discoveredData.groups) ? state.discoveredData.groups : [];
    renderDiscoveredGroupsInto(dom.rulesDiscoveredGroups, groups, state.whitelistDraft, (gid, checked) => {
      if (checked && !state.whitelistDraft.includes(gid)) {
        state.whitelistDraft.push(gid);
      } else if (!checked) {
        state.whitelistDraft = state.whitelistDraft.filter((x) => x !== gid);
      }
      renderWhitelistChips();
      setConfigDirty(true);
    });
  }

  function renderPluginPolicyTableInto(container, plugins, policyMap, onPolicyChange) {
    if (!container) return;
    clearEl(container);

    // Merge discovered plugins with any manually configured plugin policies
    const byId = new Map();
    if (Array.isArray(plugins)) {
      plugins.forEach((p) => {
        if (p && p.plugin_id) byId.set(p.plugin_id, p);
      });
    }
    Object.keys(policyMap || {}).forEach((pid) => {
      if (!byId.has(pid)) {
        const configuredPol = policyMap[pid];
        byId.set(pid, {
          plugin_id: pid,
          display_name: pid,
          matched_rule: null,
          configured_rule_pending_discover: configuredPol === 'rule',
          data_size_bytes: 0,
          recommended_policy: configuredPol === 'rule' ? 'rule' : 'holdback',
          effective_policy: configuredPol,
        });
      }
    });

    const list = Array.from(byId.values());
    if (!list.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-line mono';
      empty.textContent = t('rules.plugins_empty');
      container.appendChild(empty);
      return;
    }

    const table = document.createElement('table');
    table.className = 'plugin-table';
    const thead = document.createElement('thead');
    const htr = document.createElement('tr');
    ['rules.plugin_col_name', 'rules.plugin_col_status', 'rules.plugin_col_policy'].forEach((k) => {
      const th = document.createElement('th');
      th.textContent = t(k);
      htr.appendChild(th);
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    list.forEach((p) => {
      const tr = document.createElement('tr');

      const tdName = document.createElement('td');
      tdName.className = 'mono';
      tdName.textContent = p.display_name && p.display_name !== p.plugin_id
        ? `${p.plugin_id} (${p.display_name})`
        : p.plugin_id;

      const tdStatus = document.createElement('td');
      const badge = document.createElement('span');
      const isConfiguredRule = Boolean(!p.matched_rule && p.configured_rule_pending_discover);
      const isUnknown = !p.matched_rule && !isConfiguredRule;
      if (isConfiguredRule) {
        badge.className = 'tag tag-neutral mono';
        badge.textContent = t('rules.plugin_rule_configured_badge');
      } else if (isUnknown) {
        badge.className = 'tag tag-warn mono';
        badge.textContent = t('rules.plugin_unknown_badge');
      } else {
        badge.className = 'tag tag-ok mono';
        badge.textContent = `${t('rules.plugin_rule_badge')}: ${p.matched_rule}`;
      }
      tdStatus.appendChild(badge);
      if (p.data_size_bytes > 0) {
        const sz = document.createElement('span');
        sz.className = 'mono plugin-size-meta';
        sz.textContent = formatBytes(p.data_size_bytes);
        tdStatus.appendChild(sz);
      }

      const tdPolicy = document.createElement('td');
      const sel = document.createElement('select');
      sel.className = 'hw-select mono';
      ['rule', 'holdback', 'generic_scrub', 'exclude'].forEach((pol) => {
        if (pol === 'rule' && isUnknown) return; // 'rule' only valid when rule matched or configured pre-discover
        const opt = document.createElement('option');
        opt.value = pol;
        opt.textContent = t(`policy.${pol}`);
        sel.appendChild(opt);
      });
      const currentVal = (policyMap && policyMap[p.plugin_id]) || p.effective_policy || p.recommended_policy || 'holdback';
      sel.value = Array.from(sel.options).some((o) => o.value === currentVal) ? currentVal : 'holdback';
      sel.addEventListener('change', () => onPolicyChange(p.plugin_id, sel.value));
      tdPolicy.appendChild(sel);

      tr.appendChild(tdName);
      tr.appendChild(tdStatus);
      tr.appendChild(tdPolicy);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function renderRulesPluginTable() {
    const plugins = state.discoveredData && Array.isArray(state.discoveredData.plugins) ? state.discoveredData.plugins : [];
    renderPluginPolicyTableInto(dom.rulesPluginTableWrap, plugins, state.pluginPoliciesDraft, (pid, val) => {
      state.pluginPoliciesDraft[pid] = val;
      setConfigDirty(true);
    });
  }

  /* ==========================================================================
     10-Platform Universal Webhook & Post-Release Contact Manager
     ========================================================================== */
  function populateWebhookProviderSelect() {
    if (!dom.whProvider || !I18N) return;
    const prev = dom.whProvider.value || 'telegram';
    clearEl(dom.whProvider);
    I18N.listWebhookProviders().forEach((item) => {
      const opt = document.createElement('option');
      opt.value = item.id;
      opt.textContent = item.label;
      dom.whProvider.appendChild(opt);
    });
    dom.whProvider.value = prev;
    syncWebhookModalProviderFields();
  }

  function syncWebhookModalProviderFields() {
    if (!dom.whProvider || !I18N) return;
    const meta = I18N.getWebhookMeta(dom.whProvider.value);
    const lang = I18N.getLang();
    if (dom.whUrl) dom.whUrl.placeholder = meta.urlPlaceholder;
    if (dom.whProviderHint) dom.whProviderHint.textContent = meta.hint[lang] || meta.hint.en;
    if (dom.whChatIdWrap) dom.whChatIdWrap.classList.toggle('is-hidden', !meta.needsChatId);
    if (dom.whSecretWrap) dom.whSecretWrap.classList.toggle('is-hidden', !meta.needsSecret && dom.whProvider.value !== 'generic');
  }

  function renderWebhookList(mode) {
    const container = mode === 'contact' ? dom.contactsList : dom.webhookList;
    const arr = mode === 'contact' ? state.contactsDraft : state.webhooksDraft;
    if (!container) return;
    clearEl(container);

    if (!arr.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-line mono';
      empty.textContent = t(mode === 'contact' ? 'rules.contacts_empty' : 'rules.webhooks_empty');
      container.appendChild(empty);
      return;
    }

    arr.forEach((item, idx) => {
      const row = document.createElement('div');
      row.className = 'channel-row';

      const info = document.createElement('div');
      info.className = 'channel-info';

      const led = document.createElement('span');
      led.className = `led ${item.enabled !== false ? 'led-ok' : 'led-idle'}`;
      led.setAttribute('aria-hidden', 'true');

      const badge = document.createElement('span');
      badge.className = 'tag tag-neutral mono';
      badge.textContent = String(item.provider || 'generic').toUpperCase();

      const nameEl = document.createElement('span');
      nameEl.className = 'channel-name';
      nameEl.textContent = item.name || item.provider || 'webhook';

      const urlEl = document.createElement('span');
      urlEl.className = 'channel-url mono';
      urlEl.textContent = maskUrlDisplay(item.url);

      info.appendChild(led);
      info.appendChild(badge);
      info.appendChild(nameEl);
      info.appendChild(urlEl);

      const actions = document.createElement('div');
      actions.className = 'channel-actions';

      const btnTest = document.createElement('button');
      btnTest.type = 'button';
      btnTest.className = 'hw-btn hw-btn-micro';
      btnTest.textContent = t('common.test');
      btnTest.addEventListener('click', () => runSingleWebhookTest(item, btnTest));

      const btnEdit = document.createElement('button');
      btnEdit.type = 'button';
      btnEdit.className = 'hw-btn hw-btn-micro';
      btnEdit.textContent = t('common.edit');
      btnEdit.addEventListener('click', () => openWebhookModal(mode, idx));

      const btnDel = document.createElement('button');
      btnDel.type = 'button';
      btnDel.className = 'hw-btn hw-btn-micro hw-btn-danger-outline';
      btnDel.textContent = t('common.delete');
      btnDel.addEventListener('click', () => {
        arr.splice(idx, 1);
        renderWebhookList(mode);
        setConfigDirty(true);
      });

      actions.appendChild(btnTest);
      actions.appendChild(btnEdit);
      actions.appendChild(btnDel);

      row.appendChild(info);
      row.appendChild(actions);
      container.appendChild(row);
    });
  }

  function openWebhookModal(mode, index) {
    state.whModalMode = mode;
    state.whEditIndex = index;
    const arr = mode === 'contact' ? state.contactsDraft : state.webhooksDraft;
    const existing = index >= 0 ? arr[index] : null;

    if (dom.modalWebhookTitle) {
      const titleKey = mode === 'contact'
        ? (existing ? 'modal.webhook_contact_edit' : 'modal.webhook_contact_add')
        : (existing ? 'modal.webhook_title_edit' : 'modal.webhook_title_add');
      dom.modalWebhookTitle.textContent = t(titleKey);
    }

    populateWebhookProviderSelect();
    if (dom.whProvider) dom.whProvider.value = existing ? (existing.provider || 'generic') : 'telegram';
    if (dom.whName) dom.whName.value = existing ? (existing.name || '') : '';
    if (dom.whUrl) dom.whUrl.value = existing ? (existing.url || '') : '';
    if (dom.whChatId) dom.whChatId.value = existing ? (existing.chat_id || '') : '';
    if (dom.whSecret) dom.whSecret.value = existing && existing.secret_key && state.pendingSecretsDraft[existing.secret_key]
      ? state.pendingSecretsDraft[existing.secret_key]
      : '';
    if (dom.whEnabled) dom.whEnabled.checked = existing ? existing.enabled !== false : true;
    if (dom.whTestResult) dom.whTestResult.classList.add('is-hidden');

    syncWebhookModalProviderFields();
    setModalVisible(dom.modalWebhook, true);
    if (dom.whName) dom.whName.focus();
  }

  function buildWebhookFromModal() {
    const provider = (dom.whProvider ? dom.whProvider.value : 'generic').trim().toLowerCase();
    const name = (dom.whName ? dom.whName.value : '').trim() || provider;
    const url = (dom.whUrl ? dom.whUrl.value : '').trim();
    const chatId = (dom.whChatId ? dom.whChatId.value : '').trim();
    const rawSecret = (dom.whSecret ? dom.whSecret.value : '').trim();
    const enabled = dom.whEnabled ? dom.whEnabled.checked : true;
    const arr = state.whModalMode === 'contact' ? state.contactsDraft : state.webhooksDraft;
    const existing = state.whEditIndex >= 0 ? arr[state.whEditIndex] : null;

    let secretKey = existing && existing.secret_key ? existing.secret_key : '';
    if (rawSecret && !secretKey) {
      secretKey = `wh_${state.whModalMode}_${provider}_${Date.now().toString(36)}`;
    }
    return {
      configObj: {
        name,
        provider,
        enabled,
        url,
        url_secret_key: existing && existing.url_secret_key ? existing.url_secret_key : '',
        secret_key: secretKey,
        chat_id: chatId,
        events: existing && Array.isArray(existing.events) ? existing.events : [],
        timeout_seconds: (existing && existing.timeout_seconds) || 20,
      },
      rawSecret,
    };
  }

  async function runSingleWebhookTest(whObj, btnEl, resultBoxEl, rawSecretOverride) {
    if (btnEl) btnEl.disabled = true;
    try {
      const payload = { ...whObj };
      const rawSec = rawSecretOverride !== undefined
        ? rawSecretOverride
        : (whObj.secret_key && state.pendingSecretsDraft[whObj.secret_key] ? state.pendingSecretsDraft[whObj.secret_key] : '');
      if (rawSec) payload.secret = rawSec;
      const res = await apiPost('/api/webhook/test', { webhook: payload });
      const detail = (res.data && res.data.detail) || (res.ok ? 'OK' : 'Failed');
      if (resultBoxEl) {
        resultBoxEl.className = `proxy-test-result mono mt-12 ${res.ok ? 'is-ok' : 'is-danger'}`;
        resultBoxEl.textContent = detail;
      }
      if (res.ok) showToast(t('toast.webhook_test_ok'), 'ok');
      else showToast(t('toast.webhook_test_fail', { detail }), 'danger');
    } catch (err) {
      showToast(t('toast.webhook_test_fail', { detail: String(err) }), 'danger');
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  /* ==========================================================================
     Passphrase Strength Meter & Crypto Endpoint
     ========================================================================== */
  function evaluatePassphraseStrength(val) {
    if (!val) return { level: 'empty', cls: '', key: 'rules.crypto_strength_empty' };
    let score = 0;
    if (val.length >= 8) score += 1;
    if (val.length >= 12) score += 1;
    if (val.length >= 16) score += 1;
    if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 1;
    if (/\d/.test(val)) score += 1;
    if (/[^A-Za-z0-9]/.test(val)) score += 1;

    if (score <= 2 || val.length < 8) return { level: 'weak', cls: 'is-weak', key: 'rules.crypto_strength_weak' };
    if (score === 3) return { level: 'fair', cls: 'is-fair', key: 'rules.crypto_strength_fair' };
    if (score === 4) return { level: 'good', cls: 'is-good', key: 'rules.crypto_strength_good' };
    return { level: 'strong', cls: 'is-strong', key: 'rules.crypto_strength_strong' };
  }

  function updatePassphraseStrengthUI() {
    const val = dom.inputArchivePassphrase ? dom.inputArchivePassphrase.value : '';
    const info = evaluatePassphraseStrength(val);
    if (dom.passphraseStrengthBar) {
      dom.passphraseStrengthBar.className = `strength-fill ${info.cls}`;
    }
    if (dom.passphraseStrengthLabel) {
      dom.passphraseStrengthLabel.textContent = t(info.key);
    }
  }

  /* ==========================================================================
     Scheduled Tasks Renderer
     ========================================================================== */
  function renderTasks(b) {
    if (dom.tasksOsDesc) {
      const p = String(b.platform || '').toLowerCase();
      const descKey = p.startsWith('win')
        ? 'rules.tasks_desc_win'
        : p.startsWith('darwin')
          ? 'rules.tasks_desc_mac'
          : p.startsWith('linux')
            ? 'rules.tasks_desc_linux'
            : 'rules.tasks_desc_generic';
      dom.tasksOsDesc.textContent = t(descKey);
    }

    if (!dom.taskList) return;
    clearEl(dom.taskList);
    const tasks = Array.isArray(b.tasks) ? b.tasks : [];
    if (!tasks.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-line mono';
      empty.textContent = t('rules.tasks_empty');
      dom.taskList.appendChild(empty);
      return;
    }

    tasks.forEach((tk) => {
      const row = document.createElement('div');
      row.className = 'task-item';

      const main = document.createElement('div');
      main.className = 'task-main';
      const lbl = document.createElement('span');
      lbl.className = 'task-label mono';
      lbl.textContent = tk.name || 'deadman-task';
      main.appendChild(lbl);

      const meta = document.createElement('div');
      meta.className = 'task-meta mono';
      const st = String(tk.state || tk.status || 'unknown');
      const stLow = st.toLowerCase();
      const badge = document.createElement('span');
      badge.className = `tag mono ${stLow === 'ready' || stLow === 'running' || stLow === 'active' ? 'tag-ok' : stLow.includes('error') ? 'tag-danger' : 'tag-neutral'}`;
      badge.textContent = st;
      meta.appendChild(badge);

      if (tk.last_run) {
        const lr = document.createElement('span');
        lr.textContent = `Last: ${tk.last_run}`;
        meta.appendChild(lr);
      }
      if (tk.next_run) {
        const nr = document.createElement('span');
        nr.textContent = `Next: ${tk.next_run}`;
        meta.appendChild(nr);
      }

      row.appendChild(main);
      row.appendChild(meta);
      dom.taskList.appendChild(row);
    });
  }

  /* ==========================================================================
     Tab 3: Seal & Arm View
     ========================================================================== */
  function setMessageDirty(dirty) {
    state.messageDirty = Boolean(dirty);
    if (dom.messageDirtyBadge) dom.messageDirtyBadge.classList.toggle('is-hidden', !state.messageDirty);
    if (dom.navSealDirty) dom.navSealDirty.classList.toggle('is-hidden', !state.messageDirty);
  }

  function syncMessagePreview() {
    const val = dom.messageTextarea ? dom.messageTextarea.value : '';
    if (dom.messageCharCount) {
      dom.messageCharCount.textContent = t('seal.msg_chars', { len: val.length });
    }
    if (dom.messagePreviewQuote) {
      dom.messagePreviewQuote.textContent = val.trim() || '--';
    }
  }

  function renderSealView(b, syncMessageIfClean) {
    const profile = b.profile || {};
    const status = b.status || {};
    const repo = b.repo || {};
    const cfg = b.config || {};
    const audit = b.audit || {};
    const msg = b.message || {};

    if (dom.plateBrandHeading) {
      dom.plateBrandHeading.textContent = `${(profile.brand_name || 'ASTRBOT DEADMAN').toUpperCase()} // ARCHIVE`;
    }
    if (dom.previewRepoPath) {
      dom.previewRepoPath.textContent = `${repo.slug || 'private-vault'} · README.md`;
    }
    if (dom.messageSourceTag) {
      dom.messageSourceTag.textContent = `MESSAGE.md (${msg.source || 'local'})`;
    }

    if (syncMessageIfClean && !state.messageDirty && dom.messageTextarea) {
      dom.messageTextarea.value = msg.text || '';
    }
    syncMessagePreview();

    // PAT Guide Step 2 dynamic repo slug
    if (dom.patGuideStep2) {
      dom.patGuideStep2.textContent = t('seal.pat_step2', { repo: repo.slug || '<owner>/<private-repo>' });
    }

    // PAT Badges
    const hasLocalPat = Boolean(cfg.has_github_pat || (repo.github_auth_source && repo.github_auth_source !== 'none'));
    setTag(
      dom.patStoreBadge,
      hasLocalPat ? t('seal.pat_store_ok', { src: repo.github_auth_source || 'store' }) : t('seal.pat_store_no'),
      hasLocalPat ? 'tag-ok' : 'tag-warn'
    );
    setTag(
      dom.patSecretBadge,
      repo.has_cloud_release_secret ? t('seal.pat_secret_ok') : t('seal.pat_secret_no'),
      repo.has_cloud_release_secret ? 'tag-ok' : 'tag-warn'
    );

    if (dom.patExpiryDetailBadge) {
      const pe = repo.pat_expiry;
      if (pe && pe.stage && pe.stage !== 'unknown') {
        dom.patExpiryDetailBadge.classList.remove('is-hidden');
        const days = isFiniteNum(pe.days_remaining) ? Math.max(0, Math.round(pe.days_remaining)) : null;
        const cls = pe.stage === 'ok' ? 'tag-ok' : (pe.stage === '30d' || pe.stage === '7d') ? 'tag-warn' : 'tag-danger';
        const txt = pe.stage === 'expired'
          ? t('top.pat_expired')
          : days !== null
            ? `PAT ${days}d`
            : `PAT ${pe.stage}`;
        setTag(dom.patExpiryDetailBadge, txt, cls);
      } else {
        dom.patExpiryDetailBadge.classList.add('is-hidden');
      }
    }

    // 4-Item Readiness Checklist
    const auditOk = Boolean(audit.available && audit.passed);
    const gates = Array.isArray(audit.gates) ? audit.gates : [];
    const passedCount = gates.filter((g) => g.passed).length;
    if (dom.step1Led) dom.step1Led.className = `led ${auditOk ? 'led-ok' : 'led-warn'}`;
    setTag(dom.step1Badge, auditOk ? `${passedCount}/${gates.length || 7} PASS` : t('archive.audit_none'), auditOk ? 'tag-ok' : 'tag-warn');
    if (dom.step1Desc) {
      dom.step1Desc.textContent = auditOk
        ? `${t('audit.pass_title')} (${formatLocalDateTime(audit.created_at_utc, true)})`
        : t('audit.wait_sub');
    }

    const repoOk = Boolean(repo.reachable && repo.is_private === true);
    if (dom.step2Led) dom.step2Led.className = `led ${repoOk ? 'led-ok' : repo.is_private === false ? 'led-danger' : 'led-warn'}`;
    setTag(
      dom.step2Badge,
      repoOk ? 'PRIVATE' : repo.is_private === false ? 'PUBLIC' : 'UNREACHABLE',
      repoOk ? 'tag-ok' : repo.is_private === false ? 'tag-danger' : 'tag-warn'
    );
    if (dom.step2Desc) {
      dom.step2Desc.textContent = repo.slug ? `${repo.slug} (${repo.detail || (repoOk ? 'online' : 'check connection')})` : t('err.empty_repo');
    }

    const secretOk = Boolean(hasLocalPat && repo.has_cloud_release_secret);
    if (dom.step3Led) dom.step3Led.className = `led ${secretOk ? 'led-ok' : 'led-warn'}`;
    setTag(dom.step3Badge, secretOk ? 'READY' : 'INCOMPLETE', secretOk ? 'tag-ok' : 'tag-warn');
    if (dom.step3Desc) {
      dom.step3Desc.textContent = secretOk
        ? `${t('seal.pat_store_ok', { src: repo.github_auth_source || 'store' })} · ${t('seal.pat_secret_ok')}`
        : `${hasLocalPat ? t('seal.pat_secret_no') : t('seal.pat_store_no')}`;
    }

    let mobileChecked = false;
    try {
      mobileChecked = window.localStorage.getItem(MOBILE_CHECKED_KEY) === '1';
    } catch (_err) {
      mobileChecked = false;
    }
    if (dom.chkMobileReady) dom.chkMobileReady.checked = mobileChecked;
    if (dom.step4Led) dom.step4Led.className = `led ${mobileChecked ? 'led-ok' : 'led-idle'}`;
    setTag(dom.step4Badge, mobileChecked ? 'OK' : 'TODO', mobileChecked ? 'tag-ok' : 'tag-neutral');
    const actionsUrl = repo.slug ? `https://github.com/${repo.slug}/actions` : '';
    setSafeHref(dom.linkStep4Actions, actionsUrl);

    // Arm footer
    const armed = Boolean(status.armed);
    const locked = Boolean(status.trigger_locked);
    if (dom.sealArmBadge) {
      setModeBadge(
        dom.sealArmBadge,
        locked ? t('top.mode_locked') : armed ? t('top.mode_armed') : t('top.mode_drill'),
        locked || armed ? 'badge-armed' : 'badge-ok'
      );
    }
    if (dom.armFooter) dom.armFooter.classList.toggle('is-armed', armed);
    if (dom.armFooterTitle) dom.armFooterTitle.textContent = armed ? t('seal.footer_armed_title') : t('seal.footer_safe_title');
    if (dom.armFooterDesc) dom.armFooterDesc.textContent = armed ? t('seal.footer_armed_desc') : t('seal.footer_safe_desc');
    if (dom.btnOpenArmModal) {
      dom.btnOpenArmModal.classList.toggle('is-hidden', armed);
      dom.btnOpenArmModal.disabled = locked;
    }
    if (dom.btnDisarm) {
      dom.btnDisarm.classList.toggle('is-hidden', !armed);
      dom.btnDisarm.disabled = locked;
    }
  }

  /* ==========================================================================
     Tab 4: 7-Gate Zero-Leak Audit View
     ========================================================================== */
  function renderAuditView(b) {
    const audit = b.audit || {};
    const status = b.status || {};
    const gates = Array.isArray(audit.gates) ? audit.gates : [];
    const passedCount = gates.filter((g) => g.passed).length;

    if (!audit.available) {
      if (dom.auditHeroCard) dom.auditHeroCard.classList.remove('is-failed');
      if (dom.auditHeroLed) dom.auditHeroLed.className = 'led led-idle';
      if (dom.auditHeroTitle) dom.auditHeroTitle.textContent = t('audit.wait_title');
      if (dom.auditHeroSub) dom.auditHeroSub.textContent = t('audit.wait_sub');
      if (dom.auditGeneratedAt) dom.auditGeneratedAt.textContent = t('audit.time_label', { time: '--' });
      setTag(dom.auditRatioBadge, '-- / 7', 'tag-neutral');
      setTag(dom.auditEncryptedBadge, '--', 'tag-neutral');
      setTag(dom.auditHitsBadge, '--', 'tag-neutral');
    } else {
      const ok = Boolean(audit.passed);
      if (dom.auditHeroCard) dom.auditHeroCard.classList.toggle('is-failed', !ok);
      if (dom.auditHeroLed) dom.auditHeroLed.className = `led ${ok ? 'led-ok' : 'led-danger'}`;
      if (dom.auditHeroTitle) dom.auditHeroTitle.textContent = ok ? t('audit.pass_title') : t('audit.fail_title');
      if (dom.auditHeroSub) dom.auditHeroSub.textContent = ok ? t('audit.pass_sub') : t('audit.fail_sub');
      if (dom.auditGeneratedAt) {
        dom.auditGeneratedAt.textContent = t('audit.time_label', { time: formatLocalDateTime(audit.created_at_utc) });
      }
      if (dom.auditRatioBadge) {
        dom.auditRatioBadge.textContent = `${passedCount} / ${gates.length || 7}`;
        dom.auditRatioBadge.className = `verdict-stamp mono ${ok ? 'tag-ok' : 'tag-danger'}`;
      }
      setTag(
        dom.auditEncryptedBadge,
        audit.encrypted ? t('audit.encrypted_yes') : t('audit.encrypted_no'),
        audit.encrypted ? 'tag-ok' : 'tag-neutral'
      );
      setTag(
        dom.auditHitsBadge,
        t('audit.total_hits_label', { hits: audit.total_hits || 0 }),
        (audit.total_hits || 0) === 0 ? 'tag-ok' : 'tag-danger'
      );
    }

    // Dynamic 7-Gate cards
    if (dom.auditGatesGrid) {
      clearEl(dom.auditGatesGrid);
      const displayGates = gates.length ? gates : [
        'gate_manifest_checksums',
        'gate_excluded_paths',
        'gate_owner_and_private_identity',
        'gate_secrets_and_relays',
        'gate_sqlite_integrity_and_fts',
        'gate_os_paths_and_denylist',
        'gate_main_db_invariants',
      ].map((id) => ({ gate_id: id, passed: null, hits: null, detail: '', samples: [] }));

      displayGates.forEach((g) => {
        const card = document.createElement('article');
        const hasVal = g.passed !== null && g.passed !== undefined;
        card.className = `panel gate-card${hasVal && !g.passed ? ' is-failed' : ''}`;

        const top = document.createElement('div');
        top.className = 'gate-top';

        const titleSpan = document.createElement('span');
        titleSpan.className = 'gate-title';
        const led = document.createElement('span');
        led.className = `led ${!hasVal ? 'led-idle' : g.passed ? 'led-ok' : 'led-danger'}`;
        led.setAttribute('aria-hidden', 'true');
        const titleTxt = document.createElement('span');
        const i18nTitleKey = `gate.${g.gate_id}.title`;
        const resolvedTitle = t(i18nTitleKey);
        titleTxt.textContent = resolvedTitle !== i18nTitleKey ? resolvedTitle : g.gate_id;
        titleSpan.appendChild(led);
        titleSpan.appendChild(titleTxt);

        const badge = document.createElement('span');
        badge.className = `tag mono ${!hasVal ? 'tag-neutral' : g.passed ? 'tag-ok' : 'tag-danger'}`;
        badge.textContent = !hasVal ? '--' : g.passed ? t('audit.gate_pass') : t('audit.gate_fail');

        top.appendChild(titleSpan);
        top.appendChild(badge);
        card.appendChild(top);

        const val = document.createElement('div');
        val.className = `gate-val mono ${!hasVal ? '' : g.passed ? 'is-ok' : 'is-danger'}`;
        val.textContent = hasVal ? `${g.hits ?? 0} ${t('common.hits_unit')}` : '--';
        card.appendChild(val);

        const desc = document.createElement('p');
        desc.className = 'gate-desc';
        const i18nDescKey = `gate.${g.gate_id}.desc`;
        const resolvedDesc = t(i18nDescKey);
        desc.textContent = resolvedDesc !== i18nDescKey ? resolvedDesc : (g.detail || g.gate_id);
        card.appendChild(desc);

        if (g.detail && resolvedDesc !== i18nDescKey) {
          const det = document.createElement('p');
          det.className = 'gate-detail mono';
          det.textContent = g.detail;
          card.appendChild(det);
        }

        if (Array.isArray(g.samples) && g.samples.length > 0) {
          const details = document.createElement('details');
          details.className = 'gate-samples mono';
          const sum = document.createElement('summary');
          sum.textContent = t('audit.samples_toggle', { n: g.samples.length });
          const ul = document.createElement('ul');
          ul.className = 'gate-sample-list';
          g.samples.slice(0, 12).forEach((s) => {
            const li = document.createElement('li');
            li.textContent = String(s);
            ul.appendChild(li);
          });
          details.appendChild(sum);
          details.appendChild(ul);
          card.appendChild(details);
        }

        dom.auditGatesGrid.appendChild(card);
      });
    }

    if (dom.statFilesScanned) dom.statFilesScanned.textContent = audit.available ? formatNumber(audit.scanned_files) : '--';
    if (dom.statTablesScanned) dom.statTablesScanned.textContent = audit.available ? formatNumber(audit.scanned_sqlite_files) : '--';
    if (dom.statTotalHits) dom.statTotalHits.textContent = audit.available ? formatNumber(audit.total_hits) : '--';
    if (dom.statZipSize) dom.statZipSize.textContent = formatBytes(status.last_backup_size_bytes);

    const sha = audit.archive_sha256 || status.last_backup_sha256 || '';
    if (dom.auditSha256) dom.auditSha256.textContent = sha || '--';
    if (dom.btnCopySha) {
      dom.btnCopySha.disabled = !sha;
      dom.btnCopySha.dataset.sha = sha;
    }
  }

  /* ==========================================================================
     SSE Job Streaming (Main Log Drawer + Wizard Step 3)
     ========================================================================== */
  function setLogDrawerOpen(open) {
    if (!dom.logBody || !dom.btnToggleLog) return;
    dom.logBody.classList.toggle('is-collapsed', !open);
    dom.btnToggleLog.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function appendTerminalLine(container, message, level = '') {
    if (!container) return;
    const emptyNode = container.querySelector('.log-empty');
    if (emptyNode) emptyNode.remove();
    const line = document.createElement('div');
    line.className = `log-line${level ? ` is-${level}` : ''}`;
    line.textContent = `[${formatClock(new Date())}] ${message}`;
    container.appendChild(line);
    container.scrollTop = container.scrollHeight;
  }

  function closeJobStream() {
    if (state.jobEventSource) {
      state.jobEventSource.close();
      state.jobEventSource = null;
    }
    state.jobRunning = false;
  }

  function attachJobStream(jobId, target = 'main') {
    closeJobStream();
    state.currentJobId = jobId;
    state.jobRunning = true;
    state.jobTargetLog = target;

    const term = target === 'wizard' ? dom.wizLogOutput : dom.logOutput;
    if (target === 'main') {
      setLogDrawerOpen(true);
      setLogStatus('running');
      if (dom.logJobId) dom.logJobId.textContent = jobId;
    } else if (dom.wizDryrunBadge) {
      state.wizDryrunStatus = 'running';
      renderWizDryrunBadge();
    }

    const es = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/stream`);
    state.jobEventSource = es;

    const onLogEvent = (ev) => {
      try {
        const d = JSON.parse(ev.data || '{}');
        const stage = d.stage ? `[${d.stage}] ` : '';
        const text = d.message || JSON.stringify(d);
        appendTerminalLine(term, `${stage}${text}`);
        if (target === 'wizard' && dom.logOutput) appendTerminalLine(dom.logOutput, `${stage}${text}`);
      } catch (_err) {
        appendTerminalLine(term, ev.data || '');
      }
    };

    es.addEventListener('log', onLogEvent);
    es.addEventListener('progress', onLogEvent);

    es.addEventListener('done', async (ev) => {
      closeJobStream();
      let payload = {};
      try {
        payload = JSON.parse(ev.data || '{}');
      } catch (_err) {
        payload = { ok: false };
      }
      const ok = Boolean(payload.ok);
      const detail = (payload.result && payload.result.detail) || payload.error || (ok ? t('log.done') : t('log.failed'));
      appendTerminalLine(term, detail, ok ? 'ok' : 'error');

      if (target === 'main') {
        setLogStatus(ok ? 'done' : 'failed');
      } else {
        state.wizDryrunStatus = ok ? 'pass' : 'fail';
        renderWizDryrunBadge();
      }
      if (dom.btnBackupSync) dom.btnBackupSync.disabled = false;
      if (dom.wizBtnDryrun) dom.wizBtnDryrun.disabled = false;

      await loadBootstrap(true, true);
      if (target === 'wizard') renderWizardAuditSummary();
      showToast(detail, ok ? 'ok' : 'danger');
    });

    es.onerror = () => {
      if (!state.jobRunning) return;
      closeJobStream();
      setLogStatus('idle');
      if (dom.btnBackupSync) dom.btnBackupSync.disabled = false;
      if (dom.wizBtnDryrun) dom.wizBtnDryrun.disabled = false;
      loadBootstrap(true, true);
    };
  }

  async function triggerBackupSync(target = 'main') {
    if (state.jobRunning) return;
    if (dom.btnBackupSync) dom.btnBackupSync.disabled = true;
    if (dom.wizBtnDryrun) dom.wizBtnDryrun.disabled = true;

    const term = target === 'wizard' ? dom.wizLogOutput : dom.logOutput;
    if (target === 'wizard' && term) clearEl(term);

    const res = await apiPost('/api/action/backup-sync', { force: true });
    if (res.ok && res.data && res.data.job_id) {
      attachJobStream(res.data.job_id, target);
      return;
    }
    if (res.status === 409 && res.data && res.data.active_job && res.data.active_job.job_id) {
      attachJobStream(res.data.active_job.job_id, target);
      return;
    }
    if (dom.btnBackupSync) dom.btnBackupSync.disabled = false;
    if (dom.wizBtnDryrun) dom.wizBtnDryrun.disabled = false;
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }

  /* ==========================================================================
     Discovery (Rules Tab & Wizard Step 1)
     ========================================================================== */
  function renderRulesDiscoveryInfo() {
    const disc = state.discoveredData;
    const candidates = Array.isArray(state.discoveredCandidates) ? state.discoveredCandidates : [];
    const adapter = state.discoveredAdapter || state.adapterDraft;

    if (candidates.length) {
      renderCandidateBar(dom.rulesDiscoverCandidates, candidates, (chosen) => {
        if (dom.cfgAstrbotDataDir) dom.cfgAstrbotDataDir.value = chosen;
        setConfigDirty(true);
        runDiscovery('astrbot', chosen, 'rules');
      });
    }

    if (!disc) return;
    if (adapter === 'astrbot' && dom.rulesDiscoverMeta) {
      dom.rulesDiscoverMeta.classList.remove('is-hidden');
      const warnTxt = (disc.warnings && disc.warnings.length) ? ` · ${disc.warnings[0]}` : '';
      dom.rulesDiscoverMeta.textContent = t('rules.detected_ver', {
        ver: disc.detected_version || 'unknown',
        groups: (disc.groups || []).length,
        plugins: (disc.plugins || []).length,
      }) + warnTxt;
    } else if (adapter === 'folder' && dom.folderDiscoverMeta) {
      dom.folderDiscoverMeta.classList.remove('is-hidden');
      dom.folderDiscoverMeta.textContent = `${disc.source_dir || '--'} · ${formatBytes(disc.estimated_size_bytes)} ${(disc.warnings || []).join(' ')}`;
    }
  }

  function renderWizardDiscoveryInfo() {
    const disc = state.wizDiscovery;
    const candidates = Array.isArray(state.wizCandidates) ? state.wizCandidates : [];
    if (candidates.length) {
      renderCandidateBar(dom.wizCandidates, candidates, (chosen) => {
        if (dom.wizSourcePath) dom.wizSourcePath.value = chosen;
        runDiscovery(state.wizAdapter, chosen, 'wizard');
      });
    }
    if (!disc) return;
    if (dom.wizDiscoverMeta) {
      dom.wizDiscoverMeta.classList.remove('is-hidden');
      const warnTxt = (disc.warnings && disc.warnings.length) ? ` · ${disc.warnings[0]}` : '';
      dom.wizDiscoverMeta.textContent = state.wizAdapter === 'astrbot'
        ? t('rules.detected_ver', {
            ver: disc.detected_version || 'unknown',
            groups: (disc.groups || []).length,
            plugins: (disc.plugins || []).length,
          }) + warnTxt
        : `${disc.source_dir || '--'} · ${formatBytes(disc.estimated_size_bytes)}${warnTxt}`;
    }
    if (state.wizAdapter === 'astrbot') {
      renderDiscoveredGroupsInto(dom.wizGroupsList, disc.groups || [], state.wizWhitelist, (gid, checked) => {
        if (checked && !state.wizWhitelist.includes(gid)) state.wizWhitelist.push(gid);
        else if (!checked) state.wizWhitelist = state.wizWhitelist.filter((x) => x !== gid);
      });
      renderPluginPolicyTableInto(dom.wizPluginsList, disc.plugins || [], state.wizPluginPolicies, (pid, val) => {
        state.wizPluginPolicies[pid] = val;
      });
    }
  }

  async function runDiscovery(adapter, pathOverride, targetContext) {
    const qs = new URLSearchParams();
    if (adapter) qs.set('adapter', adapter);
    if (pathOverride) qs.set('path', pathOverride);
    const res = await apiGet(`/api/discover?${qs.toString()}`);
    if (!res.ok) {
      showToast((res.data && res.data.detail) || 'Discovery failed', 'danger');
      return null;
    }
    const candidates = Array.isArray(res.data.candidates) ? res.data.candidates : [];
    const disc = res.data.discovery || null;

    if (targetContext === 'rules') {
      state.discoveredData = disc;
      state.discoveredCandidates = candidates;
      state.discoveredAdapter = adapter;
      if (adapter === 'astrbot') {
        if (disc && disc.source_dir && dom.cfgAstrbotDataDir && !dom.cfgAstrbotDataDir.value.trim()) {
          dom.cfgAstrbotDataDir.value = disc.source_dir;
          setConfigDirty(true);
        }
        renderRulesDiscoveryInfo();
        renderRulesDiscoveredGroups();
        renderRulesPluginTable();
      } else {
        renderRulesDiscoveryInfo();
      }
      showToast(t('toast.discover_ok'), 'ok', 2600);
    } else if (targetContext === 'wizard') {
      state.wizDiscovery = disc;
      state.wizCandidates = candidates;
      if (disc && disc.source_dir && dom.wizSourcePath && !dom.wizSourcePath.value.trim()) {
        dom.wizSourcePath.value = disc.source_dir;
      }
      renderWizardDiscoveryInfo();
    }
    return res.data;
  }

  function renderCandidateBar(container, candidates, onPick) {
    if (!container) return;
    clearEl(container);
    if (!candidates.length) {
      container.classList.add('is-hidden');
      return;
    }
    container.classList.remove('is-hidden');
    const lbl = document.createElement('span');
    lbl.textContent = t('rules.detected_candidates');
    container.appendChild(lbl);
    candidates.forEach((p) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'hw-btn hw-btn-micro mono';
      btn.textContent = p;
      btn.addEventListener('click', () => onPick(p));
      container.appendChild(btn);
    });
  }

  /* ==========================================================================
     Core Control Actions (Keepalive, Pause, Popup, Notify, Config, Message, PAT)
     ========================================================================== */
  async function handleKeepalive() {
    if (dom.btnKeepalive) dom.btnKeepalive.disabled = true;
    const res = await apiPost('/api/action/keepalive', {});
    if (dom.btnKeepalive) dom.btnKeepalive.disabled = false;
    if (res.ok) {
      if (dom.clockBay) {
        dom.clockBay.classList.remove('flash-ring');
        void dom.clockBay.offsetWidth;
        dom.clockBay.classList.add('flash-ring');
      }
      showToast(t('toast.keepalive_ok'), 'ok');
      await loadBootstrap(false, true);
    } else {
      showToast((res.data && res.data.detail) || 'Keepalive failed', 'danger');
    }
  }

  async function handlePauseResume(forcePause) {
    const currentlyPaused = Boolean(state.bootstrap && state.bootstrap.status && state.bootstrap.status.paused);
    const nextPaused = typeof forcePause === 'boolean' ? forcePause : !currentlyPaused;
    const path = nextPaused ? '/api/action/pause' : '/api/action/resume';
    const res = await apiPost(path, {});
    if (res.ok) {
      showToast(nextPaused ? t('toast.paused_ok') : t('toast.resumed_ok'), nextPaused ? 'warn' : 'ok');
      await loadBootstrap(false, true);
    } else {
      showToast((res.data && res.data.detail) || 'Action failed', 'danger');
    }
  }

  async function handlePreviewPopup() {
    const res = await apiPost('/api/action/preview-popup', { seconds: 15 });
    if (res.ok) {
      showToast((res.data && res.data.detail) || t('toast.popup_ok'), 'ok');
    } else {
      showToast((res.data && res.data.detail) || 'Popup preview failed', 'danger');
    }
  }

  async function handleTestNotify() {
    if (dom.btnTestNotify) dom.btnTestNotify.disabled = true;
    const res = await apiPost('/api/action/test-notify', {});
    if (dom.btnTestNotify) dom.btnTestNotify.disabled = false;
    if (res.ok) {
      showToast((res.data && res.data.detail) || t('toast.notify_ok'), 'ok');
    } else {
      showToast((res.data && res.data.detail) || 'Notification failed', 'warn');
    }
  }

  async function handleEnableWorkflow() {
    if (dom.btnEnableWorkflow) dom.btnEnableWorkflow.disabled = true;
    const res = await apiPost('/api/workflow/enable', {});
    if (dom.btnEnableWorkflow) dom.btnEnableWorkflow.disabled = false;
    if (res.ok) {
      showToast(t('toast.workflow_enabled'), 'ok');
      await loadBootstrap(true, true);
    } else {
      showToast((res.data && res.data.detail) || 'Re-enable workflow failed', 'danger');
    }
  }

  function validateConfigDraft() {
    const backupDays = Number(dom.cfgBackupIntervalDays ? dom.cfgBackupIntervalDays.value : 7);
    const warnH = Number(dom.cfgWarningHours ? dom.cfgWarningHours.value : 48);
    const trigH = Number(dom.cfgTriggerHours ? dom.cfgTriggerHours.value : 72);
    const popupMin = Number(dom.cfgPopupMinutes ? dom.cfgPopupMinutes.value : 5);
    const proxyUrl = dom.cfgGithubProxyUrl ? dom.cfgGithubProxyUrl.value.trim() : '';

    let err = '';
    if (!Number.isInteger(backupDays) || backupDays < 1 || backupDays > 365) {
      err = t('err.validation_backup_days');
    } else if (!Number.isFinite(warnH) || !Number.isFinite(trigH) || warnH <= 0 || warnH >= trigH) {
      err = t('err.validation_warn_trigger');
    } else if (!Number.isFinite(popupMin) || popupMin < 0.5) {
      err = t('err.validation_popup');
    } else if (state.githubProxyMode === 'custom' && !/^(https?|socks5h?):\/\/.+/i.test(proxyUrl)) {
      err = t('err.validation_proxy_url');
    }

    if (dom.configValidationMsg) {
      dom.configValidationMsg.textContent = err;
      dom.configValidationMsg.classList.toggle('is-hidden', !err);
    }
    return !err;
  }

  async function handleSaveConfig(ev) {
    if (ev) ev.preventDefault();
    if (!validateConfigDraft()) return;

    const smtpSec = dom.cfgSmtpSecurity ? dom.cfgSmtpSecurity.value : 'ssl';
    const payload = {
      sync_cloud: true,
      profile: {
        brand_name: (dom.cfgBrandName ? dom.cfgBrandName.value : '').trim() || 'AstrBot Deadman',
        bot_name: (dom.cfgBotName ? dom.cfgBotName.value : '').trim() || 'My Companion',
        language: I18N ? I18N.getLang() : 'zh',
      },
      activity: {
        os_idle_enabled: Boolean(dom.cfgOsIdle && dom.cfgOsIdle.checked),
        astrbot_chat_enabled: Boolean(dom.cfgAstrbotChat && dom.cfgAstrbotChat.checked),
        astrbot_owner_ids: parseCsvList(dom.cfgAstrbotOwnerIds ? dom.cfgAstrbotOwnerIds.value : ''),
        webhook_keepalive_enabled: Boolean(dom.cfgWebhookKeepalive && dom.cfgWebhookKeepalive.checked),
      },
      timing: {
        backup_interval_days: Math.round(Number(dom.cfgBackupIntervalDays.value)),
        warning_hours: Number(dom.cfgWarningHours.value),
        trigger_hours: Number(dom.cfgTriggerHours.value),
        popup_seconds: Math.round(Number(dom.cfgPopupMinutes.value) * 60),
        cloud_grace_minutes: Math.round(Number(dom.cfgCloudGraceMinutes.value)),
        cloud_check_interval_hours: state.cloudIntervalDraft,
      },
      archive: {
        adapter: state.adapterDraft,
        custom_denylist: [...state.denylistDraft],
        encryption_enabled: Boolean(dom.cfgEncryptionEnabled && dom.cfgEncryptionEnabled.checked),
        astrbot: {
          data_dir: (dom.cfgAstrbotDataDir ? dom.cfgAstrbotDataDir.value : '').trim(),
          whitelist_groups: [...state.whitelistDraft],
          plugin_policies: { ...state.pluginPoliciesDraft },
          default_unknown_plugin_policy: dom.cfgDefaultUnknownPolicy ? dom.cfgDefaultUnknownPolicy.value : 'holdback',
        },
        folder: {
          source_dir: (dom.cfgFolderSourceDir ? dom.cfgFolderSourceDir.value : '').trim(),
          respect_deadmanignore: Boolean(dom.cfgFolderDeadmanignore && dom.cfgFolderDeadmanignore.checked),
          pii_mode: state.folderPiiDraft,
          exclude_globs: parseCsvList(dom.cfgFolderExcludes ? dom.cfgFolderExcludes.value : ''),
        },
      },
      notifications: {
        astrbot_im: {
          enabled: Boolean(dom.cfgAstrbotImEnabled && dom.cfgAstrbotImEnabled.checked),
          api_url: (dom.cfgImApiUrl ? dom.cfgImApiUrl.value : '').trim(),
          target_umo: (dom.cfgImTargetUmo ? dom.cfgImTargetUmo.value : '').trim(),
        },
        desktop: {
          enabled: Boolean(dom.cfgDesktopNotify && dom.cfgDesktopNotify.checked),
        },
        email: {
          enabled: Boolean(dom.cfgEmailEnabled && dom.cfgEmailEnabled.checked),
          smtp_host: (dom.cfgSmtpHost ? dom.cfgSmtpHost.value : '').trim(),
          smtp_port: Number(dom.cfgSmtpPort ? dom.cfgSmtpPort.value : 465) || 465,
          use_ssl: smtpSec === 'ssl',
          use_starttls: smtpSec === 'starttls',
          username: (dom.cfgSmtpUser ? dom.cfgSmtpUser.value : '').trim(),
          from_addr: (dom.cfgSmtpFrom ? dom.cfgSmtpFrom.value : '').trim(),
          to_addrs: parseCsvList(dom.cfgEmailTo ? dom.cfgEmailTo.value : ''),
        },
        webhooks: state.webhooksDraft.map((w) => ({ ...w })),
        post_release_contacts: state.contactsDraft.map((c) => ({ ...c })),
        post_release_emails: parseCsvList(dom.cfgPostReleaseEmails ? dom.cfgPostReleaseEmails.value : ''),
        cloud_prewarning_enabled: Boolean(dom.cfgCloudPrewarning && dom.cfgCloudPrewarning.checked),
      },
      github: {
        proxy_mode: state.githubProxyMode,
        proxy_url: state.githubProxyMode === 'custom' && dom.cfgGithubProxyUrl ? dom.cfgGithubProxyUrl.value.trim() : '',
      },
    };

    const smtpPw = dom.cfgSmtpPassword ? dom.cfgSmtpPassword.value.trim() : '';
    if (smtpPw) payload.smtp_password = smtpPw;
    if (Object.keys(state.pendingSecretsDraft).length > 0) {
      payload.secrets = { ...state.pendingSecretsDraft };
    }

    if (dom.btnSaveConfig) dom.btnSaveConfig.disabled = true;
    const res = await apiPost('/api/config', payload);
    if (dom.btnSaveConfig) dom.btnSaveConfig.disabled = false;

    if (res.ok) {
      setConfigDirty(false);
      state.pendingSecretsDraft = {};
      if (dom.cfgSmtpPassword) dom.cfgSmtpPassword.value = '';
      showToast(t('toast.config_saved'), 'ok');
      await loadBootstrap(false, true);
    } else {
      showToast((res.data && res.data.detail) || 'Save failed', 'danger');
    }
  }

  async function handleTestGithub() {
    if (dom.btnTestGithub) dom.btnTestGithub.disabled = true;
    const body = {
      proxy_mode: state.githubProxyMode,
      proxy_url: state.githubProxyMode === 'custom' && dom.cfgGithubProxyUrl ? dom.cfgGithubProxyUrl.value.trim() : '',
    };
    const res = await apiPost('/api/action/test-github', body);
    if (dom.btnTestGithub) dom.btnTestGithub.disabled = false;
    if (dom.proxyTestResult) {
      const d = res.data || {};
      const ok = Boolean(res.ok && d.ok !== false);
      dom.proxyTestResult.className = `proxy-test-result mono ${ok ? 'is-ok' : 'is-danger'}`;
      const latency = isFiniteNum(d.latency_ms) ? `${Math.round(d.latency_ms)} ms` : '';
      const proxyUsed = d.proxy_used ? ` · proxy=${d.proxy_used}` : '';
      dom.proxyTestResult.textContent = `${ok ? 'OK' : 'FAIL'} ${latency}${proxyUsed} · ${d.detail || d.error || ''}`;
    }
  }

  async function handleSaveMessage(pushToRepo) {
    const text = dom.messageTextarea ? dom.messageTextarea.value : '';
    if (!text.trim()) return;
    if (dom.btnSaveMsgLocal) dom.btnSaveMsgLocal.disabled = true;
    if (dom.btnSaveMsgPush) dom.btnSaveMsgPush.disabled = true;
    const res = await apiPost('/api/message', { text, push_to_repo: Boolean(pushToRepo) });
    if (dom.btnSaveMsgLocal) dom.btnSaveMsgLocal.disabled = false;
    if (dom.btnSaveMsgPush) dom.btnSaveMsgPush.disabled = false;

    if (res.ok) {
      setMessageDirty(false);
      showToast(pushToRepo ? t('toast.msg_pushed') : t('toast.msg_saved'), 'ok');
      await loadBootstrap(false, true);
    } else {
      showToast((res.data && res.data.detail) || 'Save message failed', 'danger');
    }
  }

  async function handleSaveToken(ev) {
    if (ev) ev.preventDefault();
    const token = dom.inputGithubPat ? dom.inputGithubPat.value.trim() : '';
    const hasExisting = Boolean(state.bootstrap && state.bootstrap.config && state.bootstrap.config.has_github_pat);
    if (!token && !hasExisting) {
      showToast(t('err.empty_token'), 'warn');
      return;
    }

    if (dom.btnSaveToken) dom.btnSaveToken.disabled = true;
    const res = await apiPost('/api/token', {
      token,
      sync_github_secret: Boolean(dom.chkSyncGithubSecret && dom.chkSyncGithubSecret.checked),
      sync_cloud_notify: Boolean(dom.chkSyncCloudNotify && dom.chkSyncCloudNotify.checked),
      sync_post_release: Boolean(dom.chkSyncPostRelease && dom.chkSyncPostRelease.checked),
    });
    if (dom.btnSaveToken) dom.btnSaveToken.disabled = false;
    if (dom.inputGithubPat) dom.inputGithubPat.value = '';

    if (res.ok) {
      showToast((res.data && res.data.detail) || t('toast.token_saved'), 'ok');
      await loadBootstrap(true, true);
    } else {
      showToast((res.data && res.data.detail) || 'Token save failed', 'danger');
    }
  }

  async function handleSavePassphrase() {
    const pass = dom.inputArchivePassphrase ? dom.inputArchivePassphrase.value : '';
    if (pass.length < 8) {
      showToast(t('err.empty_passphrase'), 'warn');
      return;
    }
    if (dom.btnSavePassphrase) dom.btnSavePassphrase.disabled = true;
    const res = await apiPost('/api/crypto/passphrase', { passphrase: pass, clear: false });
    if (dom.btnSavePassphrase) dom.btnSavePassphrase.disabled = false;
    if (dom.inputArchivePassphrase) dom.inputArchivePassphrase.value = '';
    updatePassphraseStrengthUI();

    if (res.ok) {
      showToast(t('toast.passphrase_saved'), 'ok');
      await loadBootstrap(false, true);
    } else {
      showToast((res.data && res.data.detail) || 'Passphrase rejected', 'danger');
    }
  }

  function handleClearPassphrase() {
    openConfirmModal(t('confirm.clear_pass_title'), t('confirm.clear_pass_desc'), async () => {
      const res = await apiPost('/api/crypto/passphrase', { clear: true });
      if (res.ok) {
        if (dom.cfgEncryptionEnabled) dom.cfgEncryptionEnabled.checked = false;
        if (dom.cryptoPassphraseDrawer) dom.cryptoPassphraseDrawer.classList.add('is-collapsed');
        showToast(t('toast.passphrase_cleared'), 'ok');
        await loadBootstrap(false, true);
      } else {
        showToast((res.data && res.data.detail) || 'Clear failed', 'danger');
      }
    });
  }

  async function handleTasksAction(install) {
    const exec = async () => {
      const path = install ? '/api/tasks/install' : '/api/tasks/uninstall';
      const res = await apiPost(path, {});
      if (res.ok) {
        showToast(install ? t('toast.tasks_installed') : t('toast.tasks_uninstalled'), 'ok');
        await loadBootstrap(false, true);
      } else {
        showToast((res.data && res.data.detail) || 'Task operation failed', 'danger');
      }
    };
    if (install) {
      await exec();
    } else {
      openConfirmModal(t('confirm.uninstall_tasks_title'), t('confirm.uninstall_tasks_desc'), exec);
    }
  }

  /* ==========================================================================
     Arm, Disarm & Unlock Modals
     ========================================================================== */
  function openArmModal() {
    const b = state.bootstrap;
    if (!b) return;
    state.lastArmNetworkDetail = '';
    const repo = b.repo || {};
    const audit = b.audit || {};

    if (dom.armPhraseCode) dom.armPhraseCode.textContent = t('modal.arm_phrase');
    if (dom.inputArmConfirm) {
      dom.inputArmConfirm.value = '';
      dom.inputArmConfirm.placeholder = t('modal.arm_phrase');
    }
    if (dom.chkArmLocalOnly) dom.chkArmLocalOnly.checked = false;

    if (dom.modalArmChecks) {
      clearEl(dom.modalArmChecks);
      const items = [
        {
          label: t('seal.step1_title'),
          ok: Boolean(audit.available && audit.passed),
          tag: audit.available && audit.passed ? 'PASS' : 'PENDING',
        },
        {
          label: t('seal.step2_title'),
          ok: Boolean(repo.reachable && repo.is_private === true),
          tag: repo.reachable && repo.is_private === true ? 'PRIVATE' : (repo.reachable ? 'PUBLIC' : 'OFFLINE'),
        },
        {
          label: t('seal.step3_title'),
          ok: Boolean(repo.has_cloud_release_secret),
          tag: repo.has_cloud_release_secret ? 'SYNCED' : 'MISSING',
        },
      ];
      items.forEach((it) => {
        const li = document.createElement('li');
        li.className = 'modal-check-item';
        const left = document.createElement('span');
        left.className = 'modal-check-left';
        const led = document.createElement('span');
        led.className = `led ${it.ok ? 'led-ok' : 'led-warn'}`;
        led.setAttribute('aria-hidden', 'true');
        const txt = document.createElement('span');
        txt.textContent = it.label;
        left.appendChild(led);
        left.appendChild(txt);
        const tag = document.createElement('span');
        tag.className = `tag mono ${it.ok ? 'tag-ok' : 'tag-warn'}`;
        tag.textContent = it.tag;
        li.appendChild(left);
        li.appendChild(tag);
        dom.modalArmChecks.appendChild(li);
      });
    }

    const netUnreachable = Boolean(repo.slug && !repo.reachable && !b.demo_mode);
    const missingSecret = Boolean(!netUnreachable && !repo.has_cloud_release_secret && !b.demo_mode);

    if (dom.modalArmNetworkError) {
      dom.modalArmNetworkError.classList.toggle('is-hidden', !netUnreachable);
      if (netUnreachable && dom.modalArmNetworkDetail) {
        dom.modalArmNetworkDetail.textContent = repo.detail || 'GitHub API unreachable';
      }
    }
    if (dom.modalLocalOnlyBox) {
      dom.modalLocalOnlyBox.classList.toggle('is-hidden', !(missingSecret || netUnreachable));
    }

    evaluateArmSubmitState();
    setModalVisible(dom.modalArm, true);
    if (dom.inputArmConfirm) dom.inputArmConfirm.focus();
  }

  function closeArmModal() {
    setModalVisible(dom.modalArm, false);
    if (state.bootstrap && state.bootstrap.status && !state.bootstrap.status.armed) {
      setCoverOpen(false);
    }
  }

  function evaluateArmSubmitState() {
    const b = state.bootstrap;
    const repo = (b && b.repo) || {};
    const phrase = t('modal.arm_phrase');
    const typed = dom.inputArmConfirm ? dom.inputArmConfirm.value.trim() : '';
    const phraseOk = typed.toLowerCase() === phrase.toLowerCase()
      || typed === '确认启用'
      || typed.toUpperCase() === 'CONFIRM ARM';
    const localOnly = Boolean(dom.chkArmLocalOnly && dom.chkArmLocalOnly.checked);
    const needsCloudAck = Boolean(!b?.demo_mode && (!repo.reachable || !repo.has_cloud_release_secret));
    const ready = phraseOk && (!needsCloudAck || localOnly);

    if (dom.btnConfirmArm) {
      dom.btnConfirmArm.disabled = !ready;
      dom.btnConfirmArm.classList.toggle('is-ready', ready);
    }

    if (dom.armLockReason && dom.armLockReasonText) {
      if (ready) {
        dom.armLockReason.classList.add('is-hidden');
      } else {
        dom.armLockReason.classList.remove('is-hidden');
        dom.armLockReasonText.textContent = needsCloudAck && !localOnly
          ? t('modal.arm_local_only')
          : `${t('modal.arm_confirm_label')} ${phrase}`;
      }
    }
  }

  async function handleConfirmArm() {
    const confirmText = dom.inputArmConfirm ? dom.inputArmConfirm.value.trim() : '';
    const localOnlyOk = Boolean(dom.chkArmLocalOnly && dom.chkArmLocalOnly.checked);
    if (dom.btnConfirmArm) dom.btnConfirmArm.disabled = true;

    const res = await apiPost('/api/arm', {
      confirm_text: confirmText,
      local_only_ok: localOnlyOk,
    });
    if (dom.btnConfirmArm) dom.btnConfirmArm.disabled = false;

    if (res.ok) {
      setModalVisible(dom.modalArm, false);
      setCoverOpen(false);
      showToast(t('toast.armed_ok'), 'danger');
      await loadBootstrap(true, true);
      return;
    }

    // Honest network error (502 / remote_detail) — never falsely blames missing Secret
    const remoteDetail = res.data && (res.data.remote_detail || res.data.detail);
    if (res.status === 502 || (res.data && res.data.error === 'remote_unreachable')) {
      if (dom.modalArmNetworkError && dom.modalArmNetworkDetail) {
        dom.modalArmNetworkError.classList.remove('is-hidden');
        dom.modalArmNetworkDetail.textContent = remoteDetail || 'GitHub unreachable';
      }
      if (dom.modalLocalOnlyBox) dom.modalLocalOnlyBox.classList.remove('is-hidden');
      evaluateArmSubmitState();
    }
    showToast(remoteDetail || 'Arming failed', 'danger');
  }

  function requestDisarm() {
    openConfirmModal(t('confirm.disarm_title'), t('confirm.disarm_desc'), async () => {
      const res = await apiPost('/api/disarm', {});
      if (res.ok) {
        setCoverOpen(false);
        showToast(t('toast.disarmed_ok'), 'ok');
        await loadBootstrap(false, true);
      } else {
        showToast((res.data && res.data.detail) || 'Disarm failed', 'danger');
      }
    });
  }

  function openUnlockModal() {
    const phrase = t('modal.unlock_phrase');
    if (dom.unlockPhraseCode) dom.unlockPhraseCode.textContent = phrase;
    if (dom.inputUnlockConfirm) {
      dom.inputUnlockConfirm.value = '';
      dom.inputUnlockConfirm.placeholder = phrase;
    }
    if (dom.btnConfirmUnlock) dom.btnConfirmUnlock.disabled = true;
    setModalVisible(dom.modalUnlock, true);
    if (dom.inputUnlockConfirm) dom.inputUnlockConfirm.focus();
  }

  async function handleConfirmUnlock() {
    const confirmText = dom.inputUnlockConfirm ? dom.inputUnlockConfirm.value.trim() : '';
    if (dom.btnConfirmUnlock) dom.btnConfirmUnlock.disabled = true;
    const res = await apiPost('/api/unlock-trigger', { confirm_text: confirmText });
    if (dom.btnConfirmUnlock) dom.btnConfirmUnlock.disabled = false;
    if (res.ok) {
      setModalVisible(dom.modalUnlock, false);
      showToast(t('toast.unlocked_ok'), 'ok');
      await loadBootstrap(true, true);
    } else {
      showToast((res.data && res.data.detail) || 'Unlock failed', 'danger');
    }
  }

  function openConfirmModal(title, desc, onConfirm) {
    state.pendingConfirmAction = onConfirm;
    if (dom.modalConfirmTitle) dom.modalConfirmTitle.textContent = title;
    if (dom.modalConfirmDesc) dom.modalConfirmDesc.textContent = desc;
    setModalVisible(dom.modalConfirm, true);
  }

  /* ==========================================================================
     4-Step Interactive Onboarding Wizard Modal
     ========================================================================== */
  function openWizardModal(startStep = 1) {
    const cfg = (state.bootstrap && state.bootstrap.config) || {};
    const arch = cfg.archive || {};
    const ab = arch.astrbot || {};
    const fl = arch.folder || {};
    const gh = cfg.github || {};
    const timing = cfg.timing || {};
    const msg = (state.bootstrap && state.bootstrap.message) || {};

    state.wizAdapter = arch.adapter === 'folder' ? 'folder' : 'astrbot';
    state.wizIntervalHours = timing.cloud_check_interval_hours || 3;
    state.wizWhitelist = Array.isArray(ab.whitelist_groups) ? [...ab.whitelist_groups] : [];
    state.wizPluginPolicies = ab.plugin_policies ? { ...ab.plugin_policies } : {};

    syncWizardAdapterUI();
    if (dom.wizSourcePath) {
      dom.wizSourcePath.value = state.wizAdapter === 'folder' ? (fl.source_dir || '') : (ab.data_dir || '');
    }
    if (dom.wizRepoSlug) dom.wizRepoSlug.value = gh.repo || '';
    if (dom.wizPatInput) dom.wizPatInput.value = '';
    if (dom.wizMessageInput) dom.wizMessageInput.value = (msg.text || '').trim() || t('wizard.s2_msg_default');
    if (dom.wizBootstrapStatus) dom.wizBootstrapStatus.textContent = '';
    syncWizardIntervalUI();

    goToWizardStep(startStep);
    setModalVisible(dom.modalWizard, true);

    if (startStep === 1) {
      runDiscovery(state.wizAdapter, dom.wizSourcePath ? dom.wizSourcePath.value.trim() : '', 'wizard');
    }
  }

  function syncWizardAdapterUI() {
    dom.wizAdapterBtns.forEach((btn) => {
      btn.classList.toggle('is-selected', btn.dataset.adapter === state.wizAdapter);
    });
    if (dom.wizSourceLabel) {
      dom.wizSourceLabel.textContent = t(state.wizAdapter === 'folder' ? 'rules.folder_source_dir' : 'rules.astrbot_data_dir');
    }
    if (dom.wizSourcePath) {
      dom.wizSourcePath.placeholder = t(state.wizAdapter === 'folder' ? 'rules.folder_source_placeholder' : 'rules.astrbot_data_placeholder');
    }
    if (dom.wizAstrbotScope) {
      dom.wizAstrbotScope.classList.toggle('is-hidden', state.wizAdapter !== 'astrbot');
    }
  }

  function syncWizardIntervalUI() {
    dom.wizIntervalBtns.forEach((btn) => {
      btn.classList.toggle('is-selected', Number(btn.dataset.hours) === state.wizIntervalHours);
    });
    const mins = CLOUD_INTERVAL_MINUTES[state.wizIntervalHours] || 240;
    if (dom.wizMinutesReadout) {
      dom.wizMinutesReadout.textContent = `${t('common.minutes_per_month', { mins })} ${t('common.free_quota_note')}`;
    }
  }

  function goToWizardStep(step) {
    state.wizStep = clamp(Number(step) || 1, 1, 4);
    dom.wizStepTabs.forEach((tab) => {
      const s = Number(tab.dataset.step);
      tab.classList.toggle('is-active', s === state.wizStep);
      tab.classList.toggle('is-done', s < state.wizStep);
    });
    [1, 2, 3, 4].forEach((n) => {
      if (dom.wizPanes[n]) dom.wizPanes[n].classList.toggle('is-hidden', n !== state.wizStep);
    });
    if (dom.wizBtnPrev) dom.wizBtnPrev.classList.toggle('is-hidden', state.wizStep <= 1);
    if (dom.wizBtnNext) dom.wizBtnNext.classList.toggle('is-hidden', state.wizStep >= 4);
    if (dom.wizBtnFinish) dom.wizBtnFinish.classList.toggle('is-hidden', state.wizStep < 4);
    if (state.wizStep === 3) renderWizardAuditSummary();
  }

  async function saveWizardStep1() {
    const srcPath = dom.wizSourcePath ? dom.wizSourcePath.value.trim() : '';
    const archivePatch = { adapter: state.wizAdapter };
    if (state.wizAdapter === 'astrbot') {
      archivePatch.astrbot = {
        data_dir: srcPath,
        whitelist_groups: [...state.wizWhitelist],
        plugin_policies: { ...state.wizPluginPolicies },
      };
    } else {
      archivePatch.folder = { source_dir: srcPath };
    }
    const res = await apiPost('/api/config', { archive: archivePatch, sync_cloud: false });
    if (res.ok) {
      await loadBootstrap(false, true);
    }
  }

  async function handleWizardBootstrap() {
    const repo = dom.wizRepoSlug ? dom.wizRepoSlug.value.trim() : '';
    const token = dom.wizPatInput ? dom.wizPatInput.value.trim() : '';
    const message = dom.wizMessageInput ? dom.wizMessageInput.value.trim() : '';
    if (!repo || !repo.includes('/')) {
      showToast(t('err.empty_repo'), 'warn');
      return;
    }

    if (dom.wizBtnBootstrap) dom.wizBtnBootstrap.disabled = true;
    if (dom.wizBootstrapStatus) dom.wizBootstrapStatus.textContent = t('common.loading');
    const res = await apiPost('/api/repo/bootstrap', {
      repo,
      token,
      message,
      interval_hours: state.wizIntervalHours,
      lang: I18N ? I18N.getLang() : 'zh',
      sync_secrets: true,
    });
    if (dom.wizBtnBootstrap) dom.wizBtnBootstrap.disabled = false;
    if (dom.wizPatInput) dom.wizPatInput.value = '';

    if (res.ok) {
      if (dom.wizBootstrapStatus) dom.wizBootstrapStatus.textContent = t('toast.bootstrap_ok');
      showToast(t('toast.bootstrap_ok'), 'ok');
      await loadBootstrap(true, true);
    } else {
      const detail = (res.data && res.data.detail) || 'Bootstrap failed';
      if (dom.wizBootstrapStatus) dom.wizBootstrapStatus.textContent = detail;
      showToast(detail, 'danger');
    }
  }

  function renderWizardAuditSummary() {
    if (!dom.wizAuditSummary) return;
    const audit = state.bootstrap && state.bootstrap.audit;
    if (!audit || !audit.available) {
      dom.wizAuditSummary.classList.add('is-hidden');
      return;
    }
    clearEl(dom.wizAuditSummary);
    dom.wizAuditSummary.classList.remove('is-hidden');
    const gates = Array.isArray(audit.gates) ? audit.gates : [];
    const passed = gates.filter((g) => g.passed).length;

    const left = document.createElement('span');
    left.textContent = audit.passed ? t('audit.pass_title') : t('audit.fail_title');
    const right = document.createElement('span');
    right.className = `tag mono ${audit.passed ? 'tag-ok' : 'tag-danger'}`;
    right.textContent = `${passed}/${gates.length || 7} · ${audit.total_hits || 0} ${t('common.hits_unit')}`;
    dom.wizAuditSummary.appendChild(left);
    dom.wizAuditSummary.appendChild(right);
  }

  /* ==========================================================================
     Interactive 4-Scenario Architecture SVG Modal
     ========================================================================== */
  function setSvgMultilineText(textEl, str) {
    if (!textEl) return;
    clearEl(textEl);
    const x = textEl.getAttribute('x') || '0';
    const lines = String(str || '').split('\n');
    lines.forEach((line, idx) => {
      const tspan = document.createElementNS('http://www.w3.org/2000/svg', 'tspan');
      tspan.setAttribute('x', x);
      if (idx > 0) tspan.setAttribute('dy', '15');
      tspan.textContent = line;
      textEl.appendChild(tspan);
    });
  }

  function updateArchModalContent() {
    if (dom.archSvgLocal) dom.archSvgLocal.textContent = t('arch.svg_local');
    if (dom.archSvgLocalSub) setSvgMultilineText(dom.archSvgLocalSub, t('arch.svg_local_sub'));
    if (dom.archSvgVault) dom.archSvgVault.textContent = t('arch.svg_vault');
    if (dom.archSvgVaultSub) setSvgMultilineText(dom.archSvgVaultSub, t('arch.svg_vault_sub'));
    if (dom.archSvgRelease) dom.archSvgRelease.textContent = t('arch.svg_release');
    if (dom.archSvgReleaseSub) setSvgMultilineText(dom.archSvgReleaseSub, t('arch.svg_release_sub'));
    if (dom.archSvgMobile) dom.archSvgMobile.textContent = t('arch.svg_mobile');
    if (dom.archSvgMobileSub) setSvgMultilineText(dom.archSvgMobileSub, t('arch.svg_mobile_sub'));
    selectArchScenario(state.archScenario);
  }

  function selectArchScenario(scenario) {
    const key = ARCH_SCENARIOS[scenario] ? scenario : 'daily';
    state.archScenario = key;
    const cfg = ARCH_SCENARIOS[key];

    dom.archScenarioBtns.forEach((btn) => {
      btn.classList.toggle('is-selected', btn.dataset.scenario === key);
    });

    ['local', 'vault', 'release', 'mobile'].forEach((n) => {
      const el = $(`arch-node-${n}`);
      if (!el) return;
      el.classList.remove('is-active', 'is-warn', 'is-danger');
      if (cfg.nodes[n]) el.classList.add(cfg.nodes[n]);
    });

    ['local-vault', 'vault-release', 'local-mobile', 'mobile-vault', 'vault-mobile', 'release-mobile'].forEach((e) => {
      const el = $(`arch-path-${e}`);
      if (!el) return;
      el.classList.remove('is-active', 'is-warn', 'is-danger');
      if (cfg.edges[e]) el.classList.add(cfg.edges[e]);
    });

    if (dom.archScTitle) dom.archScTitle.textContent = t(`arch.sc_${key}_title`);
    if (dom.archScDesc) dom.archScDesc.textContent = t(`arch.sc_${key}_desc`);
  }

  /* ==========================================================================
     Headless Auth Login Overlay
     ========================================================================== */
  function openLoginModal() {
    if (dom.loginErrorMsg) dom.loginErrorMsg.classList.add('is-hidden');
    setModalVisible(dom.modalLogin, true);
    if (dom.inputLoginToken) dom.inputLoginToken.focus();
  }

  function closeLoginModal() {
    setModalVisible(dom.modalLogin, false);
    if (dom.inputLoginToken) dom.inputLoginToken.value = '';
  }

  async function handleLoginSubmit(ev) {
    ev.preventDefault();
    const token = dom.inputLoginToken ? dom.inputLoginToken.value.trim() : '';
    if (!token) return;
    if (dom.btnLoginSubmit) dom.btnLoginSubmit.disabled = true;
    const res = await apiPost('/api/auth/login', { token });
    if (dom.btnLoginSubmit) dom.btnLoginSubmit.disabled = false;

    if (res.ok) {
      state.csrfToken = (res.data && res.data.csrf_token) || state.csrfToken;
      state.authRequired = false;
      closeLoginModal();
      showToast(t('toast.login_ok'), 'ok');
      await loadBootstrap(true);
    } else if (dom.loginErrorMsg) {
      dom.loginErrorMsg.textContent = (res.data && res.data.detail) || 'Authentication failed';
      dom.loginErrorMsg.classList.remove('is-hidden');
    }
  }

  /* ==========================================================================
     Event Listeners Wiring
     ========================================================================== */
  function bindEvents() {
    // Topbar navigation & controls
    dom.navTabs.forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('[data-goto]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.goto));
    });

    if (dom.btnPatExpiryPill) dom.btnPatExpiryPill.addEventListener('click', jumpToPatCard);
    if (dom.btnRefresh) dom.btnRefresh.addEventListener('click', () => loadBootstrap(true));
    if (dom.btnThemeToggle) {
      dom.btnThemeToggle.addEventListener('click', () => {
        const cur = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
        applyTheme(cur === 'light' ? 'dark' : 'light');
      });
    }
    if (dom.btnLangToggle) {
      dom.btnLangToggle.addEventListener('click', () => {
        const next = I18N && I18N.getLang() === 'en' ? 'zh' : 'en';
        applyLanguage(next, true);
      });
    }
    if (dom.btnOpenWizard) dom.btnOpenWizard.addEventListener('click', () => openWizardModal(1));
    if (dom.btnOpenArch) {
      dom.btnOpenArch.addEventListener('click', () => {
        updateArchModalContent();
        setModalVisible(dom.modalArch, true);
      });
    }

    // Critical banners
    if (dom.btnEnableWorkflow) dom.btnEnableWorkflow.addEventListener('click', handleEnableWorkflow);
    if (dom.btnOpenUnlockModal) dom.btnOpenUnlockModal.addEventListener('click', openUnlockModal);

    // Tab 1 actions
    if (dom.btnKeepalive) dom.btnKeepalive.addEventListener('click', handleKeepalive);
    if (dom.btnPauseResume) dom.btnPauseResume.addEventListener('click', () => handlePauseResume());
    if (dom.btnPreviewPopup) dom.btnPreviewPopup.addEventListener('click', handlePreviewPopup);
    if (dom.btnBackupSync) dom.btnBackupSync.addEventListener('click', () => triggerBackupSync('main'));
    if (dom.btnTestNotify) dom.btnTestNotify.addEventListener('click', handleTestNotify);
    if (dom.btnCopyShaMini) {
      dom.btnCopyShaMini.addEventListener('click', () => copyToClipboard(dom.btnCopyShaMini.dataset.sha));
    }

    // 3D Safety Cover Interlock
    if (dom.safetyCover) {
      dom.safetyCover.addEventListener('click', () => {
        if (state.bootstrap && state.bootstrap.status && state.bootstrap.status.trigger_locked) return;
        setCoverOpen(true);
      });
    }
    if (dom.btnCloseCover) dom.btnCloseCover.addEventListener('click', () => setCoverOpen(false));
    if (dom.switchFooterZone) {
      dom.switchFooterZone.addEventListener('click', () => {
        if (state.coverOpen) setCoverOpen(false);
      });
    }
    if (dom.metalToggle) {
      dom.metalToggle.addEventListener('click', () => {
        const st = state.bootstrap && state.bootstrap.status;
        if (st && st.trigger_locked) return;
        if (!state.coverOpen) {
          if (dom.guardHousing) {
            dom.guardHousing.classList.remove('is-shaking');
            void dom.guardHousing.offsetWidth;
            dom.guardHousing.classList.add('is-shaking');
          }
          showToast(t('interlock.toast_open_cover_first'), 'warn', 2400);
          return;
        }
        if (st && st.armed) requestDisarm();
        else openArmModal();
      });
    }

    // SSE Log Console
    if (dom.btnToggleLog) {
      dom.btnToggleLog.addEventListener('click', () => {
        const isOpen = dom.btnToggleLog.getAttribute('aria-expanded') === 'true';
        setLogDrawerOpen(!isOpen);
      });
    }
    if (dom.btnClearLog) {
      dom.btnClearLog.addEventListener('click', () => {
        clearEl(dom.logOutput);
        const empty = document.createElement('div');
        empty.className = 'log-empty';
        empty.setAttribute('data-i18n', 'log.empty');
        empty.textContent = t('log.empty');
        dom.logOutput.appendChild(empty);
      });
    }

    // Tab 2 Rules form bindings
    const helperInputIds = new Set(['input-archive-passphrase', 'input-new-group', 'input-new-denylist']);
    if (dom.configForm) {
      dom.configForm.addEventListener('submit', handleSaveConfig);
      dom.configForm.addEventListener('input', (e) => {
        if (e.target && helperInputIds.has(e.target.id)) return;
        setConfigDirty(true);
        validateConfigDraft();
      });
      dom.configForm.addEventListener('change', (e) => {
        if (e.target && helperInputIds.has(e.target.id)) return;
        setConfigDirty(true);
        validateConfigDraft();
      });
    }

    if (dom.cfgAstrbotChat) {
      dom.cfgAstrbotChat.addEventListener('change', () => {
        if (dom.astrbotChatDrawer) dom.astrbotChatDrawer.classList.toggle('is-collapsed', !dom.cfgAstrbotChat.checked);
      });
    }
    if (dom.cfgEncryptionEnabled) {
      dom.cfgEncryptionEnabled.addEventListener('change', () => {
        if (dom.cryptoPassphraseDrawer) {
          dom.cryptoPassphraseDrawer.classList.toggle('is-collapsed', !dom.cfgEncryptionEnabled.checked);
        }
      });
    }
    if (dom.cfgAstrbotImEnabled) {
      dom.cfgAstrbotImEnabled.addEventListener('change', () => {
        if (dom.imConfigDrawer) dom.imConfigDrawer.classList.toggle('is-collapsed', !dom.cfgAstrbotImEnabled.checked);
      });
    }
    if (dom.cfgEmailEnabled) {
      dom.cfgEmailEnabled.addEventListener('change', () => {
        if (dom.emailConfigDrawer) dom.emailConfigDrawer.classList.toggle('is-collapsed', !dom.cfgEmailEnabled.checked);
      });
    }

    dom.backupIntervalPresets.forEach((btn) => {
      btn.addEventListener('click', () => {
        if (dom.cfgBackupIntervalDays) dom.cfgBackupIntervalDays.value = btn.dataset.days;
        syncBackupIntervalPresets();
        setConfigDirty(true);
        validateConfigDraft();
      });
    });
    if (dom.cfgBackupIntervalDays) {
      dom.cfgBackupIntervalDays.addEventListener('input', syncBackupIntervalPresets);
    }

    dom.cloudIntervalBtns.forEach((btn) => {
      btn.addEventListener('click', () => selectCloudInterval(Number(btn.dataset.hours), true));
    });

    dom.adapterBtns.forEach((btn) => {
      btn.addEventListener('click', () => selectAdapter(btn.dataset.adapter, true));
    });
    dom.folderPiiBtns.forEach((btn) => {
      btn.addEventListener('click', () => selectFolderPiiMode(btn.dataset.pii, true));
    });

    if (dom.btnRulesDiscover) {
      dom.btnRulesDiscover.addEventListener('click', async () => {
        dom.btnRulesDiscover.disabled = true;
        await runDiscovery('astrbot', dom.cfgAstrbotDataDir ? dom.cfgAstrbotDataDir.value.trim() : '', 'rules');
        dom.btnRulesDiscover.disabled = false;
      });
    }
    if (dom.btnFolderDiscover) {
      dom.btnFolderDiscover.addEventListener('click', async () => {
        dom.btnFolderDiscover.disabled = true;
        await runDiscovery('folder', dom.cfgFolderSourceDir ? dom.cfgFolderSourceDir.value.trim() : '', 'rules');
        dom.btnFolderDiscover.disabled = false;
      });
    }

    const addGroup = () => {
      const val = dom.inputNewGroup ? dom.inputNewGroup.value.trim() : '';
      if (!val) return;
      if (!state.whitelistDraft.includes(val)) {
        state.whitelistDraft.push(val);
        renderWhitelistChips();
        renderRulesDiscoveredGroups();
        setConfigDirty(true);
      }
      if (dom.inputNewGroup) dom.inputNewGroup.value = '';
    };
    if (dom.btnAddGroup) dom.btnAddGroup.addEventListener('click', addGroup);
    if (dom.inputNewGroup) {
      dom.inputNewGroup.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          addGroup();
        }
      });
    }

    const addDenyTerm = () => {
      const val = dom.inputNewDenylist ? dom.inputNewDenylist.value.trim() : '';
      if (!val) return;
      if (!state.denylistDraft.includes(val)) {
        state.denylistDraft.push(val);
        renderDenylistChips();
        setConfigDirty(true);
      }
      if (dom.inputNewDenylist) dom.inputNewDenylist.value = '';
    };
    if (dom.btnAddDenylist) dom.btnAddDenylist.addEventListener('click', addDenyTerm);
    if (dom.inputNewDenylist) {
      dom.inputNewDenylist.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          addDenyTerm();
        }
      });
    }

    // Crypto passphrase
    if (dom.inputArchivePassphrase) {
      dom.inputArchivePassphrase.addEventListener('input', updatePassphraseStrengthUI);
    }
    if (dom.btnSavePassphrase) dom.btnSavePassphrase.addEventListener('click', handleSavePassphrase);
    if (dom.btnClearPassphrase) dom.btnClearPassphrase.addEventListener('click', handleClearPassphrase);

    // Webhooks & Contacts
    if (dom.btnAddWebhook) dom.btnAddWebhook.addEventListener('click', () => openWebhookModal('webhook', -1));
    if (dom.btnAddContact) dom.btnAddContact.addEventListener('click', () => openWebhookModal('contact', -1));
    if (dom.whProvider) dom.whProvider.addEventListener('change', syncWebhookModalProviderFields);
    if (dom.btnCloseWebhookModal) dom.btnCloseWebhookModal.addEventListener('click', () => setModalVisible(dom.modalWebhook, false));
    if (dom.btnWebhookModalCancel) dom.btnWebhookModalCancel.addEventListener('click', () => setModalVisible(dom.modalWebhook, false));
    if (dom.btnWebhookModalTest) {
      dom.btnWebhookModalTest.addEventListener('click', () => {
        const { configObj, rawSecret } = buildWebhookFromModal();
        if (!configObj.url) {
          showToast(t('err.empty_webhook_url'), 'warn');
          return;
        }
        runSingleWebhookTest(configObj, dom.btnWebhookModalTest, dom.whTestResult, rawSecret);
      });
    }
    if (dom.btnWebhookModalSave) {
      dom.btnWebhookModalSave.addEventListener('click', () => {
        const { configObj, rawSecret } = buildWebhookFromModal();
        if (!configObj.url) {
          showToast(t('err.empty_webhook_url'), 'warn');
          return;
        }
        if (rawSecret && configObj.secret_key) {
          state.pendingSecretsDraft[configObj.secret_key] = rawSecret;
        }
        const arr = state.whModalMode === 'contact' ? state.contactsDraft : state.webhooksDraft;
        if (state.whEditIndex >= 0) arr[state.whEditIndex] = configObj;
        else arr.push(configObj);
        renderWebhookList(state.whModalMode);
        setConfigDirty(true);
        setModalVisible(dom.modalWebhook, false);
      });
    }

    // Proxy & Reset
    dom.proxyModeBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        selectProxyMode(btn.dataset.proxyMode, true);
        validateConfigDraft();
      });
    });
    if (dom.btnTestGithub) dom.btnTestGithub.addEventListener('click', handleTestGithub);
    if (dom.btnResetConfig) {
      dom.btnResetConfig.addEventListener('click', () => {
        setConfigDirty(false);
        if (state.bootstrap) renderRulesForm(state.bootstrap, true);
        showToast(t('toast.config_reset'), 'info', 2200);
      });
    }

    // Tasks
    if (dom.btnTasksInstall) dom.btnTasksInstall.addEventListener('click', () => handleTasksAction(true));
    if (dom.btnTasksUninstall) dom.btnTasksUninstall.addEventListener('click', () => handleTasksAction(false));

    // Tab 3 Seal & Arm
    if (dom.messageTextarea) {
      dom.messageTextarea.addEventListener('input', () => {
        setMessageDirty(true);
        syncMessagePreview();
      });
    }
    if (dom.btnSaveMsgLocal) dom.btnSaveMsgLocal.addEventListener('click', () => handleSaveMessage(false));
    if (dom.btnSaveMsgPush) dom.btnSaveMsgPush.addEventListener('click', () => handleSaveMessage(true));
    if (dom.tokenForm) dom.tokenForm.addEventListener('submit', handleSaveToken);
    if (dom.chkMobileReady) {
      dom.chkMobileReady.addEventListener('change', () => {
        try {
          window.localStorage.setItem(MOBILE_CHECKED_KEY, dom.chkMobileReady.checked ? '1' : '0');
        } catch (_err) {
          // ignore
        }
        if (state.bootstrap) renderSealView(state.bootstrap, false);
      });
    }
    if (dom.btnOpenArmModal) dom.btnOpenArmModal.addEventListener('click', openArmModal);
    if (dom.btnDisarm) dom.btnDisarm.addEventListener('click', requestDisarm);

    // Tab 4 Audit
    if (dom.btnCopySha) {
      dom.btnCopySha.addEventListener('click', () => copyToClipboard(dom.btnCopySha.dataset.sha));
    }

    // Arm Modal
    if (dom.btnCloseArmModal) dom.btnCloseArmModal.addEventListener('click', closeArmModal);
    if (dom.btnCancelArm) dom.btnCancelArm.addEventListener('click', closeArmModal);
    if (dom.btnGotoPatConfig) {
      dom.btnGotoPatConfig.addEventListener('click', () => {
        closeArmModal();
        jumpToPatCard();
      });
    }
    if (dom.inputArmConfirm) dom.inputArmConfirm.addEventListener('input', evaluateArmSubmitState);
    if (dom.chkArmLocalOnly) dom.chkArmLocalOnly.addEventListener('change', evaluateArmSubmitState);
    if (dom.btnConfirmArm) dom.btnConfirmArm.addEventListener('click', handleConfirmArm);

    // Unlock Modal
    if (dom.btnCloseUnlockModal) dom.btnCloseUnlockModal.addEventListener('click', () => setModalVisible(dom.modalUnlock, false));
    if (dom.btnCancelUnlock) dom.btnCancelUnlock.addEventListener('click', () => setModalVisible(dom.modalUnlock, false));
    if (dom.inputUnlockConfirm) {
      dom.inputUnlockConfirm.addEventListener('input', () => {
        const v = dom.inputUnlockConfirm.value.trim();
        const ok = v === '确认解除锁定' || v.toUpperCase() === 'UNLOCK';
        if (dom.btnConfirmUnlock) dom.btnConfirmUnlock.disabled = !ok;
      });
    }
    if (dom.btnConfirmUnlock) dom.btnConfirmUnlock.addEventListener('click', handleConfirmUnlock);

    // Confirm Modal
    if (dom.btnCloseConfirmModal) dom.btnCloseConfirmModal.addEventListener('click', () => setModalVisible(dom.modalConfirm, false));
    if (dom.btnConfirmCancel) dom.btnConfirmCancel.addEventListener('click', () => setModalVisible(dom.modalConfirm, false));
    if (dom.btnConfirmOk) {
      dom.btnConfirmOk.addEventListener('click', async () => {
        const fn = state.pendingConfirmAction;
        state.pendingConfirmAction = null;
        setModalVisible(dom.modalConfirm, false);
        if (typeof fn === 'function') await fn();
      });
    }

    // Wizard Modal
    if (dom.btnCloseWizard) dom.btnCloseWizard.addEventListener('click', () => setModalVisible(dom.modalWizard, false));
    dom.wizStepTabs.forEach((tab) => {
      tab.addEventListener('click', () => goToWizardStep(Number(tab.dataset.step)));
    });
    dom.wizAdapterBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.wizAdapter = btn.dataset.adapter === 'folder' ? 'folder' : 'astrbot';
        syncWizardAdapterUI();
        runDiscovery(state.wizAdapter, '', 'wizard');
      });
    });
    if (dom.wizBtnDiscover) {
      dom.wizBtnDiscover.addEventListener('click', async () => {
        dom.wizBtnDiscover.disabled = true;
        await runDiscovery(state.wizAdapter, dom.wizSourcePath ? dom.wizSourcePath.value.trim() : '', 'wizard');
        dom.wizBtnDiscover.disabled = false;
      });
    }
    dom.wizIntervalBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.wizIntervalHours = Number(btn.dataset.hours) || 3;
        syncWizardIntervalUI();
      });
    });
    if (dom.wizBtnBootstrap) dom.wizBtnBootstrap.addEventListener('click', handleWizardBootstrap);
    if (dom.wizBtnDryrun) dom.wizBtnDryrun.addEventListener('click', () => triggerBackupSync('wizard'));
    if (dom.wizBtnPreviewPopup) dom.wizBtnPreviewPopup.addEventListener('click', handlePreviewPopup);
    if (dom.wizBtnTestNotify) dom.wizBtnTestNotify.addEventListener('click', handleTestNotify);
    if (dom.wizBtnPrev) dom.wizBtnPrev.addEventListener('click', () => goToWizardStep(state.wizStep - 1));
    if (dom.wizBtnNext) {
      dom.wizBtnNext.addEventListener('click', async () => {
        if (state.wizStep === 1) await saveWizardStep1();
        goToWizardStep(state.wizStep + 1);
      });
    }
    if (dom.wizBtnFinish) {
      dom.wizBtnFinish.addEventListener('click', async () => {
        setModalVisible(dom.modalWizard, false);
        await loadBootstrap(true, true);
      });
    }

    // Architecture Modal
    if (dom.btnCloseArch) dom.btnCloseArch.addEventListener('click', () => setModalVisible(dom.modalArch, false));
    if (dom.btnArchDone) dom.btnArchDone.addEventListener('click', () => setModalVisible(dom.modalArch, false));
    dom.archScenarioBtns.forEach((btn) => {
      btn.addEventListener('click', () => selectArchScenario(btn.dataset.scenario));
    });

    // Headless Login
    if (dom.loginForm) dom.loginForm.addEventListener('submit', handleLoginSubmit);

    // Re-layout ruler labels on resize
    window.addEventListener('resize', () => {
      if (state.activeView === 'overview' && state.bootstrap) {
        updateDynamicClockTick();
      }
    });

    // Escape key closes dismissable modals (never closes headless auth gate)
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (dom.modalWebhook && !dom.modalWebhook.classList.contains('is-hidden')) {
        setModalVisible(dom.modalWebhook, false);
      } else if (dom.modalConfirm && !dom.modalConfirm.classList.contains('is-hidden')) {
        setModalVisible(dom.modalConfirm, false);
      } else if (dom.modalUnlock && !dom.modalUnlock.classList.contains('is-hidden')) {
        setModalVisible(dom.modalUnlock, false);
      } else if (dom.modalArm && !dom.modalArm.classList.contains('is-hidden')) {
        closeArmModal();
      } else if (dom.modalArch && !dom.modalArch.classList.contains('is-hidden')) {
        setModalVisible(dom.modalArch, false);
      } else if (dom.modalWizard && !dom.modalWizard.classList.contains('is-hidden')) {
        setModalVisible(dom.modalWizard, false);
      }
    });
  }

  /* ==========================================================================
     Init Entrypoint
     ========================================================================== */
  function init() {
    initTheme();
    if (I18N) {
      I18N.setLang(I18N.getLang(), false);
      if (dom.langToggleText) dom.langToggleText.textContent = t('common.lang_toggle');
    }
    applyTheme(state.theme, false);
    renderLogStatusBadge();
    if (dom.statusLine) dom.statusLine.textContent = t('common.loading');
    populateWebhookProviderSelect();
    updateArchModalContent();
    bindEvents();
    loadBootstrap(false);

    state.tickTimer = window.setInterval(updateDynamicClockTick, TICK_INTERVAL_MS);
    state.pollTimer = window.setInterval(() => {
      if (!document.hidden && !state.authRequired) {
        loadBootstrap(false, true);
      }
    }, POLL_INTERVAL_MS);
  }

  init();
})();
