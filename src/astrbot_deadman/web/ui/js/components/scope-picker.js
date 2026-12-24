/**
 * AstrBot Deadman · Unified Scope Picker Component (Zero-Teardown Edition)
 *
 * Mounted in BOTH Rules Tab (`mode: 'rules'`) AND Wizard Step 1 (`mode: 'wizard'`).
 * Backed directly by the single reactive `store.js` draft — zero state desync!
 *
 * Architecture:
 * - Visibility-gated: skips all DOM work while hidden (`!containerEl.offsetParent`)
 *   and syncs cleanly on reveal via `syncIfVisible()`.
 * - O(1) lightweight fingerprint short-circuit: 10s `/api/bootstrap` polls perform
 *   ZERO DOM work when archive draft, discovery, and encryption flags are unchanged.
 * - Persistent structural scaffold (rebuilt ONLY on first mount or language switch):
 *   * Persistent `.adapter-seg`, Wizard `.scope-subtabs-bar`, `.private-mode-bar`,
 *     `.plugin-default-bar`, Folder PII segmented control, and all 4-tier plugin
 *     row segmented pills — every `.seg-pill` glides smoothly 220ms `ease-out-expo`!
 *   * Persistent inputs with stable IDs — ZERO focus theft or wiped typing on polls.
 *   * 120ms debounced plugin search toggling `.is-hidden` on pre-built rows — ZERO
 *     `ResizeObserver` teardown/churn per keystroke or click.
 * - Unified `formatBytes()` sizing across discovery warnings and plugin footprint pills.
 * - 100% pure DOM APIs (no raw HTML injection), ZERO native `<select>`, ZERO raw English in zh.
 */

import * as store from '../store.js';
import { t, getLang, translateWarning } from '../i18n.js';
import { createIcon } from '../icons.js';
import { createSegmented } from '../ui/segmented.js';
import { setDrawerOpen } from '../ui/drawer.js';
import { setTooltip } from '../ui/tooltip.js';
import { showToast } from '../ui/toast.js';
import {
  clearEl,
  formatBytes,
  formatNumber,
  parseCsvList,
  resolvePluginMeta,
} from '../format.js';

const PLUGIN_FILTERS = ['all', 'needs_review', 'builtin', 'no_data', 'orphan', 'excluded'];
const SEARCH_DEBOUNCE_MS = 120;

const _refIds = new WeakMap();
let _nextRefId = 1;

function getRefId(obj) {
  if (!obj || typeof obj !== 'object') return '0';
  let id = _refIds.get(obj);
  if (!id) {
    id = String(_nextRefId++);
    _refIds.set(obj, id);
  }
  return id;
}

function syncInputIfNotFocused(el, nextValue) {
  if (!el || document.activeElement === el) return;
  const str = String(nextValue ?? '');
  if (el.value !== str) el.value = str;
}

function parseSizeToBytes(numStr, unitStr) {
  const n = Number(numStr);
  if (!Number.isFinite(n) || n <= 0) return null;
  const u = String(unitStr || '').toLowerCase();
  if (u === 'b') return n;
  if (u === 'kb' || u === 'kib') return n * 1024;
  if (u === 'mb' || u === 'mib') return n * 1024 * 1024;
  if (u === 'gb' || u === 'gib') return n * 1024 * 1024 * 1024;
  if (u === 'tb' || u === 'tib') return n * 1024 * 1024 * 1024 * 1024;
  return null;
}

function unifySizeUnitsInText(text) {
  return String(text || '').replace(
    /\b(\d+(?:\.\d+)?)\s*(TiB|GiB|MiB|KiB|TB|GB|MB|KB)\b/g,
    (full, numStr, unitStr) => {
      const bytes = parseSizeToBytes(numStr, unitStr);
      return bytes !== null ? formatBytes(bytes) : full;
    }
  );
}

function formatStructuredWarning(w) {
  if (!w) return '';
  if (typeof w === 'object') {
    const params = w.params && typeof w.params === 'object' ? { ...w.params } : {};
    const byteVal = params.total_bytes ?? params.size_bytes;
    if (byteVal !== undefined && Number.isFinite(Number(byteVal)) && Number(byteVal) > 0) {
      params.size = formatBytes(Number(byteVal));
    } else if (typeof params.size === 'string') {
      params.size = unifySizeUnitsInText(params.size);
    }
    return unifySizeUnitsInText(translateWarning({ ...w, params }));
  }
  return unifySizeUnitsInText(translateWarning(w));
}

function getPluginFileCount(p) {
  if (p && p.data_summary && typeof p.data_summary.file_count === 'number') {
    return p.data_summary.file_count;
  }
  return p && p.has_data && (p.data_size_bytes || 0) > 0 ? 1 : 0;
}

function getEffectivePluginPolicy(p, policyMap, defaultUnknown) {
  const pid = String(p.plugin_id || '');
  if (policyMap && policyMap[pid]) return policyMap[pid];
  if (p.matched_rule) return 'rule';
  if (p.effective_policy) return p.effective_policy;
  if (p.recommended_policy) return p.recommended_policy;
  return defaultUnknown || 'holdback';
}

function classifyPluginBucket(p) {
  if (p.is_orphan_data) return 'orphan';
  if (p.matched_rule) return 'builtin';
  const hasRealData = Boolean(p.has_data && ((p.data_size_bytes || 0) > 0 || getPluginFileCount(p) > 0));
  if (hasRealData) return 'needs_review';
  return 'no_data';
}

function sortPluginsByActionability(plugins) {
  const rank = { needs_review: 0, builtin: 1, no_data: 2, orphan: 3 };
  return [...plugins].sort((a, b) => {
    const ba = classifyPluginBucket(a);
    const bb = classifyPluginBucket(b);
    if (rank[ba] !== rank[bb]) return rank[ba] - rank[bb];
    const sa = Number(a.data_size_bytes || 0);
    const sb = Number(b.data_size_bytes || 0);
    if (sa !== sb) return sb - sa;
    return resolvePluginMeta(a).name.localeCompare(resolvePluginMeta(b).name);
  });
}

function formatDataPillSummary(p) {
  const ds = p.data_summary;
  const totalBytes = (ds && typeof ds.total_bytes === 'number') ? ds.total_bytes : Number(p.data_size_bytes || 0);
  const fileCount = getPluginFileCount(p);
  if (fileCount <= 0 && totalBytes <= 0) {
    return { empty: true, text: t('plugins.data_empty') };
  }
  const parts = [];
  if (ds) {
    if (ds.db_count > 0) parts.push(t('plugins.data_summary_db', { n: ds.db_count }));
    if (ds.json_count > 0) parts.push(t('plugins.data_summary_json', { n: ds.json_count }));
    if (ds.media_count > 0) parts.push(t('plugins.data_summary_media', { n: ds.media_count }));
    const other = (ds.archive_count || 0) + (ds.other_count || 0);
    if (other > 0 && parts.length < 2) parts.push(t('plugins.data_summary_other', { n: other }));
  }
  parts.push(formatBytes(totalBytes));
  return { empty: false, text: parts.join(' · ') };
}

function buildPolicyTooltipConfig(policy) {
  return {
    title: t(`policy.tooltip.${policy}.title`),
    body: t(`policy.tooltip.${policy}.body`),
    meta: t(`policy.tooltip.${policy}.meta`),
    tone: policy,
  };
}

function buildPrivateTooltipConfig(policy) {
  return {
    title: t(`private.tooltip.${policy}.title`),
    body: t(`private.tooltip.${policy}.body`),
    meta: t(`private.tooltip.${policy}.meta`),
    tone: policy,
  };
}

function createChipRack(items, emptyKey, onRemove) {
  const rack = document.createElement('div');
  rack.className = 'chip-rack';
  if (!items.length) {
    const empty = document.createElement('span');
    empty.className = 'empty-line mono';
    empty.textContent = t(emptyKey);
    rack.appendChild(empty);
    return rack;
  }
  items.forEach((val, idx) => {
    const chip = document.createElement('span');
    chip.className = 'group-chip mono';
    const lbl = document.createElement('span');
    lbl.textContent = String(val);
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'chip-del';
    del.setAttribute('aria-label', `${t('common.delete')} ${val}`);
    del.appendChild(createIcon('x', { size: 12 }));
    del.addEventListener('click', () => onRemove(idx, val));
    chip.appendChild(lbl);
    chip.appendChild(del);
    rack.appendChild(chip);
  });
  return rack;
}

function buildDiscoveryWarnings(disc) {
  const rawWarnings = [];
  const structured = disc && disc.raw_metadata && Array.isArray(disc.raw_metadata.structured_warnings)
    ? disc.raw_metadata.structured_warnings
    : null;

  if (structured && structured.length > 0) {
    structured.forEach((w) => {
      const msg = formatStructuredWarning(w);
      if (msg) rawWarnings.push(msg);
    });
  } else if (disc && Array.isArray(disc.warnings) && disc.warnings.length > 0) {
    disc.warnings.forEach((w) => {
      const msg = formatStructuredWarning(w);
      if (msg) rawWarnings.push(msg);
    });
  }

  if (!rawWarnings.length) return null;

  const wrap = document.createElement('div');
  wrap.className = 'discover-warnings';
  rawWarnings.forEach((msg) => {
    const item = document.createElement('div');
    item.className = 'discover-warning-item';
    item.appendChild(createIcon('alert-triangle', { size: 14 }));
    const span = document.createElement('span');
    span.textContent = msg;
    item.appendChild(span);
    wrap.appendChild(item);
  });
  return wrap;
}

function computeStateFingerprint(state) {
  const { draft, discovered, serverFlags, privateChats } = state;
  const arch = draft.archive;
  const ab = arch.astrbot;
  const fl = arch.folder;
  const scopeDirty = store.isSectionDirty('scope') ? '1' : '0';
  const candKey = Array.isArray(discovered.candidates) ? discovered.candidates.join('\x1f') : '';
  return [
    getLang(),
    arch.adapter,
    arch.encryption_enabled ? '1' : '0',
    serverFlags.has_archive_passphrase ? '1' : '0',
    scopeDirty,
    discovered.loading ? '1' : '0',
    String(discovered.adapter || ''),
    discovered.includePrivate ? '1' : '0',
    String(discovered.dataDir || ''),
    candKey,
    getRefId(discovered.data),
    getRefId(privateChats),
    JSON.stringify([
      ab.data_dir,
      ab.whitelist_groups,
      ab.private_chat_policy,
      ab.private_whitelist,
      ab.default_unknown_plugin_policy,
      ab.plugin_policies,
      fl.source_dir,
      fl.respect_deadmanignore,
      fl.pii_mode,
      fl.exclude_globs,
      arch.custom_denylist,
    ]),
  ].join('|');
}

/**
 * Mount the unified Scope Picker into `containerEl`.
 *
 * @param {HTMLElement} containerEl
 * @param {{
 *   mode?: 'rules' | 'wizard',
 *   onJumpToCrypto?: (opts: { enableEncryption: boolean }) => void,
 * }} [options]
 * @returns {{
 *   render: (opts?: { forceRebuild?: boolean }) => void,
 *   syncIfVisible: () => void,
 *   setSubtab: (tab: string, opts?: { instant?: boolean }) => void,
 *   destroy: () => void,
 * }}
 */
export function mountScopePicker(containerEl, options = {}) {
  if (!containerEl) {
    return { render() {}, syncIfVisible() {}, setSubtab() {}, destroy() {} };
  }

  const mode = options.mode === 'wizard' ? 'wizard' : 'rules';
  const isCompact = mode === 'wizard';
  const onJumpToCrypto = typeof options.onJumpToCrypto === 'function' ? options.onJumpToCrypto : null;

  const local = {
    subtab: 'groups', // 'groups' | 'private' | 'plugins' (used in compact wizard mode)
    pluginSearch: '',
    pluginFilter: 'all',
    selectedPlugins: new Set(),
    expandedPlugins: new Set(),
    pluginListExpanded: false,
    legendOpen: false,
    inactiveDrawerOpen: false,
    privateSearch: '',
    webchatDrawerOpen: false,
    revealedPrivateIds: new Set(),
    autoFetchedPrivateForDir: null,
  };

  let scaffold = null;
  let mountedLang = null;
  let lastStateFp = '';
  let needsSync = true;
  let needsFullRebuild = true;
  let pluginSearchTimer = null;
  let privateSearchTimer = null;

  const root = document.createElement('div');
  root.className = `scope-picker${isCompact ? ' is-compact' : ''}`;
  clearEl(containerEl);
  containerEl.appendChild(root);

  function isVisible() {
    return Boolean(containerEl.isConnected && containerEl.offsetParent !== null);
  }

  function clearSearchTimers() {
    if (pluginSearchTimer !== null) {
      window.clearTimeout(pluginSearchTimer);
      pluginSearchTimer = null;
    }
    if (privateSearchTimer !== null) {
      window.clearTimeout(privateSearchTimer);
      privateSearchTimer = null;
    }
  }

  function destroyScaffold() {
    clearSearchTimers();
    if (!scaffold) return;
    if (scaffold.rowWidgets) {
      for (const w of scaffold.rowWidgets) {
        if (w && typeof w.destroy === 'function') w.destroy();
      }
    }
    if (scaffold.persistentWidgets) {
      for (const w of scaffold.persistentWidgets) {
        if (w && typeof w.destroy === 'function') w.destroy();
      }
    }
    scaffold = null;
    mountedLang = null;
    lastStateFp = '';
    clearEl(root);
  }

  function triggerDiscovery(adapterOverride, includePrivate = false) {
    const st = store.getState();
    const adapter = adapterOverride || st.draft.archive.adapter;
    const pathVal = adapter === 'folder'
      ? st.draft.archive.folder.source_dir
      : st.draft.archive.astrbot.data_dir;

    return store.runDiscovery(adapter, { path: pathVal, includePrivate }).then((res) => {
      if (!res.ok) {
        showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
        return res;
      }
      if (includePrivate) {
        const count = (res.data?.discovery?.private_chats || []).length;
        showToast(t('toast.private_discover_ok', { n: count }), 'ok', 2600);
      } else {
        showToast(t('toast.discover_ok'), 'ok', 2400);
      }
      return res;
    });
  }

  function ensurePrivateChatsFetched() {
    const st = store.getState();
    if (st.draft.archive.adapter !== 'astrbot') return;
    if (st.draft.archive.astrbot.private_chat_policy !== 'whitelist_only') return;
    if (st.discovered.loading) return;
    const curDir = st.draft.archive.astrbot.data_dir || st.discovered.dataDir || '__default__';
    if (st.discovered.includePrivate && local.autoFetchedPrivateForDir === curDir) return;
    local.autoFetchedPrivateForDir = curDir;
    store.runDiscovery('astrbot', {
      path: st.draft.archive.astrbot.data_dir,
      includePrivate: true,
    });
  }

  function refreshVisibleSegmentedPills({ skipSubtabs = false, skipAdapter = false } = {}) {
    if (!scaffold || !isVisible()) return;
    const adapter = store.getState().draft.archive.adapter;
    if (scaffold.adapterSeg && !skipAdapter) scaffold.adapterSeg.refresh();
    if (adapter === 'folder') {
      if (scaffold.folderPiiSeg) scaffold.folderPiiSeg.refresh();
      return;
    }
    if (scaffold.subtabSeg && !skipSubtabs) scaffold.subtabSeg.refresh();
    if (!isCompact || local.subtab === 'private') {
      if (scaffold.privateModeSeg) scaffold.privateModeSeg.refresh();
    }
    if (!isCompact || local.subtab === 'plugins') {
      if (scaffold.defaultUnknownSeg) scaffold.defaultUnknownSeg.refresh();
      for (const row of scaffold.pluginRows) {
        if (!row.wrap.classList.contains('is-hidden')) {
          row.polSeg.refresh();
        }
      }
    }
  }

  /* ========================================================================
     One-Time Persistent Structural Scaffold (Rebuilt ONLY on mount / lang)
     ======================================================================== */

  function buildScaffold(initialState) {
    destroyScaffold();

    const { draft } = initialState;
    const persistentWidgets = [];

    const sc = {
      persistentWidgets,
      rowWidgets: [],

      // Top-level adapter switch & panes
      adapterSeg: null,
      astrbotContainer: null,
      folderContainer: null,
      denylistBlock: null,

      // Wizard subtabs
      subtabSeg: null,
      subtabBadges: { groups: null, private: null, plugins: null },
      paneGroups: null,
      panePrivate: null,
      panePlugins: null,

      // Groups block refs & caches
      astrbotDirInput: null,
      btnDiscAstrbot: null,
      btnDiscAstrbotSpan: null,
      candBarHost: null,
      discMetaHost: null,
      groupsDynamicHost: null,
      groupCardCtrls: [],
      whitelistChipsHost: null,
      lastCandKey: null,
      lastDiscAstrbotRef: Symbol('init'),
      lastWhitelistKey: null,

      // Private block refs & caches
      privateModeSeg: null,
      privateModeBadge: null,
      aeadBannerHost: null,
      privateWhitelistSection: null,
      privateSearchInput: null,
      scanPrivBtn: null,
      scanPrivIcon: null,
      scanPrivLbl: null,
      privateCardsHost: null,
      privateCardCtrls: [],
      privateChipsHost: null,
      lastAeadKey: null,
      lastPrivateRenderKey: null,
      lastPrivateWlKey: null,

      // Plugin Manager block refs & caches
      defaultUnknownSeg: null,
      pluginEmptyBox: null,
      pluginMainWrap: null,
      pluginSearchInput: null,
      pluginClearBtn: null,
      btnOrphan: null,
      btnOrphanTxt: null,
      filterPills: new Map(), // fKey -> { btn, countEl }
      batchBar: null,
      batchSelSpan: null,
      selAllCb: null,
      selAllTxt: null,
      pluginCountMeta: null,
      pluginExpandListBtn: null,
      pluginMoreFoot: null,
      policyLegendItems: new Map(),
      policyBarSegs: new Map(),
      pluginListEl: null,
      pluginNoMatchEl: null,
      pluginRows: [], // Array<{ pid, plugin, bucket, searchHaystack, wrap, cb, polSeg, effLine }>
      pluginRowsById: new Map(),
      currentPlugins: [],
      lastPluginsDiscRef: Symbol('init'),
      lastPluginPolicyKey: null,

      // Folder block refs & caches
      folderDirInput: null,
      btnScanFolder: null,
      btnScanFolderSpan: null,
      folderDiscMetaHost: null,
      folderDeadmanCb: null,
      folderPiiSeg: null,
      folderExcludesInput: null,
      lastDiscFolderRef: Symbol('init'),

      // Denylist refs & caches
      denylistChipsHost: null,
      lastDenylistKey: null,
    };

    // 1. Persistent Adapter Switch (glides smoothly on astrbot <-> folder!)
    const adapterRow = document.createElement('div');
    adapterRow.className = 'sub-block-head adapter-seg';
    const adapterSeg = createSegmented({
      value: draft.archive.adapter,
      ariaLabel: t('rules.adapter_title'),
      size: isCompact ? 'sm' : 'md',
      options: [
        { value: 'astrbot', label: t('rules.adapter_astrbot'), icon: 'puzzle' },
        { value: 'folder', label: t('rules.adapter_folder'), icon: 'folder' },
      ],
      onChange(nextAdapter) {
        store.setDraftPath('archive.adapter', nextAdapter);
        if (isCompact) {
          const stNow = store.getState();
          const nextPath = nextAdapter === 'folder'
            ? stNow.draft.archive.folder.source_dir
            : stNow.draft.archive.astrbot.data_dir;
          store.runDiscovery(nextAdapter, { path: nextPath });
        }
      },
    });
    persistentWidgets.push(adapterSeg);
    sc.adapterSeg = adapterSeg;
    adapterRow.appendChild(adapterSeg.element);
    root.appendChild(adapterRow);

    // 2. Persistent AstrBot Container
    const astrbotContainer = document.createElement('div');
    astrbotContainer.className = 'adapter-pane';
    sc.astrbotContainer = astrbotContainer;
    root.appendChild(astrbotContainer);

    // 3. Build Groups, Private, and Plugin Manager Persistent Blocks
    const groupsBlockEl = buildGroupsBlockScaffold(sc);
    const privateBlockEl = buildPrivateBlockScaffold(sc);
    const pluginsBlockEl = buildPluginsBlockScaffold(sc);

    if (isCompact) {
      // Wizard Step 1: Persistent 3-Subtab Bar + 3 Persistent Sub-Panes (ZERO teardown!)
      const subBar = document.createElement('div');
      subBar.className = 'scope-subtabs-bar';

      const subSeg = createSegmented({
        value: local.subtab,
        role: 'tablist',
        ariaLabel: t('rules.adapter_title'),
        size: 'sm',
        fullWidth: true,
        equalWidth: true,
        options: [
          { value: 'groups', label: t('scope.tab_groups'), icon: 'users' },
          { value: 'private', label: t('scope.tab_private'), icon: 'message-circle' },
          { value: 'plugins', label: t('scope.tab_plugins'), icon: 'puzzle' },
        ],
        onChange(nextTab) {
          local.subtab = nextTab;
          applySubtabVisibility(sc);
          if (nextTab === 'private' && store.getState().draft.archive.astrbot.private_chat_policy === 'whitelist_only') {
            ensurePrivateChatsFetched();
          }
          requestAnimationFrame(() => refreshVisibleSegmentedPills({ skipSubtabs: true, skipAdapter: true }));
        },
      });
      persistentWidgets.push(subSeg);
      sc.subtabSeg = subSeg;
      subBar.appendChild(subSeg.element);
      astrbotContainer.appendChild(subBar);

      const paneGroups = document.createElement('div');
      paneGroups.className = 'scope-subtab-panel';
      paneGroups.appendChild(groupsBlockEl);

      const panePrivate = document.createElement('div');
      panePrivate.className = 'scope-subtab-panel';
      panePrivate.appendChild(privateBlockEl);

      const panePlugins = document.createElement('div');
      panePlugins.className = 'scope-subtab-panel';
      panePlugins.appendChild(pluginsBlockEl);

      sc.paneGroups = paneGroups;
      sc.panePrivate = panePrivate;
      sc.panePlugins = panePlugins;

      astrbotContainer.appendChild(paneGroups);
      astrbotContainer.appendChild(panePrivate);
      astrbotContainer.appendChild(panePlugins);
      applySubtabVisibility(sc);
    } else {
      astrbotContainer.appendChild(groupsBlockEl);
      astrbotContainer.appendChild(privateBlockEl);
      astrbotContainer.appendChild(pluginsBlockEl);
    }

    // 4. Persistent Folder Adapter Container
    const folderContainer = buildFolderBlockScaffold(sc);
    sc.folderContainer = folderContainer;
    root.appendChild(folderContainer);

    // 5. Persistent Denylist Block (Rules mode only, shown for both adapters)
    if (!isCompact) {
      const denylistBlock = buildDenylistBlockScaffold(sc);
      sc.denylistBlock = denylistBlock;
      root.appendChild(denylistBlock);
    }

    scaffold = sc;
    mountedLang = getLang();
    return sc;
  }

  function applySubtabVisibility(sc) {
    if (!isCompact || !sc) return;
    const showG = local.subtab === 'groups';
    const showPr = local.subtab === 'private';
    const showPl = local.subtab === 'plugins';
    if (sc.paneGroups) {
      sc.paneGroups.hidden = !showG;
      sc.paneGroups.classList.toggle('is-hidden', !showG);
    }
    if (sc.panePrivate) {
      sc.panePrivate.hidden = !showPr;
      sc.panePrivate.classList.toggle('is-hidden', !showPr);
    }
    if (sc.panePlugins) {
      sc.panePlugins.hidden = !showPl;
      sc.panePlugins.classList.toggle('is-hidden', !showPl);
    }
  }

  function buildGroupsBlockScaffold(sc) {
    const container = document.createElement('div');
    container.className = 'adapter-pane';

    // 1. Data directory input + Auto Discover button (persistent!)
    const dirField = document.createElement('div');
    dirField.className = 'field-group';

    const dirInputId = `scope-${mode}-astrbot-dir`;
    const dirLabel = document.createElement('label');
    dirLabel.className = 'field-label';
    dirLabel.setAttribute('for', dirInputId);
    dirLabel.textContent = t('rules.astrbot_data_dir');
    dirField.appendChild(dirLabel);

    const dirRow = document.createElement('div');
    dirRow.className = 'inline-add-row';

    const dirInput = document.createElement('input');
    dirInput.type = 'text';
    dirInput.id = dirInputId;
    dirInput.className = 'hw-input mono';
    dirInput.spellcheck = false;
    dirInput.placeholder = t('rules.astrbot_data_placeholder');
    dirInput.addEventListener('input', () => {
      store.setDraftPath('archive.astrbot.data_dir', dirInput.value);
    });
    sc.astrbotDirInput = dirInput;

    const btnDisc = document.createElement('button');
    btnDisc.type = 'button';
    btnDisc.className = 'hw-btn hw-btn-sm';
    btnDisc.appendChild(createIcon('search', { size: 13 }));
    const btnSpan = document.createElement('span');
    btnSpan.textContent = t('rules.btn_discover');
    btnDisc.appendChild(btnSpan);
    btnDisc.addEventListener('click', () => {
      const includePriv = store.getState().draft.archive.astrbot.private_chat_policy === 'whitelist_only';
      triggerDiscovery('astrbot', includePriv);
    });
    sc.btnDiscAstrbot = btnDisc;
    sc.btnDiscAstrbotSpan = btnSpan;

    dirRow.appendChild(dirInput);
    dirRow.appendChild(btnDisc);
    dirField.appendChild(dirRow);

    const candBarHost = document.createElement('div');
    candBarHost.className = 'is-hidden';
    sc.candBarHost = candBarHost;
    dirField.appendChild(candBarHost);

    const discMetaHost = document.createElement('div');
    discMetaHost.className = 'is-hidden';
    sc.discMetaHost = discMetaHost;
    dirField.appendChild(discMetaHost);

    container.appendChild(dirField);

    // 2. Group Whitelist Block
    const grpBlock = document.createElement('div');
    grpBlock.className = 'sub-block';

    const grpHead = document.createElement('div');
    grpHead.className = 'sub-block-title';
    grpHead.appendChild(createIcon('users', { size: 14 }));
    const grpTitleTxt = document.createElement('span');
    grpTitleTxt.textContent = t('rules.whitelist_title');
    grpHead.appendChild(grpTitleTxt);
    grpBlock.appendChild(grpHead);

    const groupsDynamicHost = document.createElement('div');
    groupsDynamicHost.className = 'adapter-pane';
    sc.groupsDynamicHost = groupsDynamicHost;
    grpBlock.appendChild(groupsDynamicHost);

    const whitelistChipsHost = document.createElement('div');
    sc.whitelistChipsHost = whitelistChipsHost;
    grpBlock.appendChild(whitelistChipsHost);

    // Persistent manual add group row (NEVER torn down!)
    const addGrpRow = document.createElement('div');
    addGrpRow.className = 'inline-add-row';
    const grpInput = document.createElement('input');
    grpInput.type = 'text';
    grpInput.id = `scope-${mode}-group-add`;
    grpInput.className = 'hw-input mono';
    grpInput.maxLength = 100;
    grpInput.placeholder = t('rules.whitelist_placeholder');

    const doAddGroup = () => {
      const val = grpInput.value.trim();
      if (!val) return;
      store.addWhitelistEntry(val);
      grpInput.value = '';
    };
    grpInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        doAddGroup();
      }
    });

    const btnAddGrp = document.createElement('button');
    btnAddGrp.type = 'button';
    btnAddGrp.className = 'hw-btn hw-btn-sm';
    btnAddGrp.appendChild(createIcon('plus', { size: 13 }));
    const addGrpLbl = document.createElement('span');
    addGrpLbl.textContent = t('rules.btn_add_group');
    btnAddGrp.appendChild(addGrpLbl);
    btnAddGrp.addEventListener('click', doAddGroup);

    addGrpRow.appendChild(grpInput);
    addGrpRow.appendChild(btnAddGrp);
    grpBlock.appendChild(addGrpRow);

    container.appendChild(grpBlock);
    return container;
  }

  function buildPrivateBlockScaffold(sc) {
    const ab = store.getState().draft.archive.astrbot;
    const policy = ab.private_chat_policy || 'strip_all';

    const block = document.createElement('div');
    block.className = isCompact ? 'private-scope-block' : 'sub-block private-scope-block';

    const head = document.createElement('div');
    head.className = 'private-mode-bar';

    const titleWrap = document.createElement('div');
    const titleEl = document.createElement('div');
    titleEl.className = 'sub-block-title';
    titleEl.appendChild(createIcon('message-circle', { size: 14 }));
    const titleTxt = document.createElement('span');
    titleTxt.textContent = t('private.title');
    titleEl.appendChild(titleTxt);
    titleWrap.appendChild(titleEl);

    const descEl = document.createElement('p');
    descEl.className = 'sub-block-desc';
    descEl.textContent = t('private.desc');
    titleWrap.appendChild(descEl);
    head.appendChild(titleWrap);

    // Persistent 3-Mode Private Chat Policy Segmented Control (glides smoothly!)
    const initBadge = ab.private_whitelist.length > 0 ? ab.private_whitelist.length : null;
    sc.privateModeBadge = initBadge;
    const privSeg = createSegmented({
      value: policy,
      ariaLabel: t('private.title'),
      size: 'sm',
      options: [
        {
          value: 'strip_all',
          label: t('private.mode.strip_all_short'),
          tone: 'strip_all',
          tooltipTitle: buildPrivateTooltipConfig('strip_all').title,
          tooltipBody: buildPrivateTooltipConfig('strip_all').body,
          tooltipMeta: buildPrivateTooltipConfig('strip_all').meta,
        },
        {
          value: 'whitelist_only',
          label: t('private.mode.whitelist_only_short'),
          tone: 'whitelist_only',
          badge: initBadge,
          tooltipTitle: buildPrivateTooltipConfig('whitelist_only').title,
          tooltipBody: buildPrivateTooltipConfig('whitelist_only').body,
          tooltipMeta: buildPrivateTooltipConfig('whitelist_only').meta,
        },
        {
          value: 'keep_all',
          label: t('private.mode.keep_all_short'),
          tone: 'keep_all',
          tooltipTitle: buildPrivateTooltipConfig('keep_all').title,
          tooltipBody: buildPrivateTooltipConfig('keep_all').body,
          tooltipMeta: buildPrivateTooltipConfig('keep_all').meta,
        },
      ],
      onChange(nextPolicy) {
        store.setDraftPath('archive.astrbot.private_chat_policy', nextPolicy);
        if (nextPolicy === 'whitelist_only') {
          ensurePrivateChatsFetched();
        }
      },
    });
    sc.persistentWidgets.push(privSeg);
    sc.privateModeSeg = privSeg;
    head.appendChild(privSeg.element);
    block.appendChild(head);

    // Dynamic AEAD callout slot (updated only when policy/encryption changes)
    const aeadBannerHost = document.createElement('div');
    aeadBannerHost.className = 'is-hidden';
    sc.aeadBannerHost = aeadBannerHost;
    block.appendChild(aeadBannerHost);

    // Persistent Whitelist Private Chat Picker (toggled via .is-hidden!)
    const wlSection = document.createElement('div');
    wlSection.className = 'private-scope-block is-hidden';
    sc.privateWhitelistSection = wlSection;

    const toolbar = document.createElement('div');
    toolbar.className = 'private-picker-toolbar';

    const searchWrap = document.createElement('div');
    searchWrap.className = 'hw-input-wrap has-leading-icon plugin-search-wrap';
    const sIcon = document.createElement('span');
    sIcon.className = 'hw-input-leading';
    sIcon.appendChild(createIcon('search', { size: 13 }));
    const searchInput = document.createElement('input');
    searchInput.type = 'text';
    searchInput.id = `scope-${mode}-private-search`;
    searchInput.className = 'hw-input';
    searchInput.placeholder = t('private.search_placeholder');
    searchInput.value = local.privateSearch;
    searchInput.addEventListener('input', () => {
      local.privateSearch = searchInput.value;
      if (privateSearchTimer !== null) window.clearTimeout(privateSearchTimer);
      privateSearchTimer = window.setTimeout(() => {
        privateSearchTimer = null;
        if (scaffold) renderPrivateCards(scaffold, store.getState(), { force: true });
      }, SEARCH_DEBOUNCE_MS);
    });
    sc.privateSearchInput = searchInput;
    searchWrap.appendChild(sIcon);
    searchWrap.appendChild(searchInput);

    const scanBtn = document.createElement('button');
    scanBtn.type = 'button';
    scanBtn.className = 'hw-btn hw-btn-xs';
    const scanIcon = createIcon('refresh', { size: 12, className: 'icon-svg' });
    const scanLbl = document.createElement('span');
    scanLbl.textContent = t('private.scan_btn');
    scanBtn.appendChild(scanIcon);
    scanBtn.appendChild(scanLbl);
    scanBtn.addEventListener('click', () => {
      const stNow = store.getState();
      local.autoFetchedPrivateForDir = stNow.draft.archive.astrbot.data_dir || stNow.discovered.dataDir || '__default__';
      triggerDiscovery('astrbot', true);
    });
    sc.scanPrivBtn = scanBtn;
    sc.scanPrivIcon = scanIcon;
    sc.scanPrivLbl = scanLbl;

    toolbar.appendChild(searchWrap);
    toolbar.appendChild(scanBtn);
    wlSection.appendChild(toolbar);

    const cardsHost = document.createElement('div');
    cardsHost.className = 'private-scope-block';
    sc.privateCardsHost = cardsHost;
    wlSection.appendChild(cardsHost);

    const chipsHost = document.createElement('div');
    sc.privateChipsHost = chipsHost;
    wlSection.appendChild(chipsHost);

    // Persistent manual add private chat UMO row
    const addPrivRow = document.createElement('div');
    addPrivRow.className = 'inline-add-row';
    const privInput = document.createElement('input');
    privInput.type = 'text';
    privInput.id = `scope-${mode}-private-add`;
    privInput.className = 'hw-input mono';
    privInput.maxLength = 160;
    privInput.placeholder = t('private.add_placeholder');

    const doAddPriv = () => {
      const val = privInput.value.trim();
      if (!val) return;
      store.addPrivateWhitelistEntry(val);
      privInput.value = '';
    };
    privInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        doAddPriv();
      }
    });

    const btnAddPriv = document.createElement('button');
    btnAddPriv.type = 'button';
    btnAddPriv.className = 'hw-btn hw-btn-sm';
    btnAddPriv.appendChild(createIcon('plus', { size: 13 }));
    const addPrivLbl = document.createElement('span');
    addPrivLbl.textContent = t('private.btn_add');
    btnAddPriv.appendChild(addPrivLbl);
    btnAddPriv.addEventListener('click', doAddPriv);

    addPrivRow.appendChild(privInput);
    addPrivRow.appendChild(btnAddPriv);
    wlSection.appendChild(addPrivRow);

    block.appendChild(wlSection);
    return block;
  }

  function buildPluginsBlockScaffold(sc) {
    const ab = store.getState().draft.archive.astrbot;
    const defaultUnknown = ab.default_unknown_plugin_policy || 'holdback';

    const block = document.createElement('div');
    block.className = isCompact ? 'plugin-mgr' : 'sub-block plugin-mgr';

    if (!isCompact) {
      const titleRow = document.createElement('div');
      titleRow.className = 'sub-block-title';
      titleRow.appendChild(createIcon('puzzle', { size: 14 }));
      const span = document.createElement('span');
      span.textContent = t('rules.plugins_title');
      titleRow.appendChild(span);
      block.appendChild(titleRow);
    }

    // Persistent default unknown plugin policy bar
    const defBar = document.createElement('div');
    defBar.className = 'plugin-default-bar';
    const defLabel = document.createElement('span');
    defLabel.className = 'plugin-default-label';
    const defText = document.createElement('span');
    defText.textContent = t('rules.plugins_default_label');
    const infoIcon = createIcon('info', { size: 13 });
    setTooltip(infoIcon, {
      title: t('tip.default_unknown_policy.title'),
      body: t('tip.default_unknown_policy.body'),
      tone: 'info',
    });
    defLabel.appendChild(defText);
    defLabel.appendChild(infoIcon);
    defBar.appendChild(defLabel);

    const defSeg = createSegmented({
      value: defaultUnknown,
      ariaLabel: t('rules.plugins_default_label'),
      size: 'xs',
      options: ['holdback', 'generic_scrub', 'exclude'].map((pol) => {
        const tip = buildPolicyTooltipConfig(pol);
        return {
          value: pol,
          label: t(`policy.${pol}_short`),
          tone: pol,
          tooltipTitle: tip.title,
          tooltipBody: tip.body,
          tooltipMeta: tip.meta,
        };
      }),
      onChange(val) {
        store.setDraftPath('archive.astrbot.default_unknown_plugin_policy', val);
      },
    });
    sc.persistentWidgets.push(defSeg);
    sc.defaultUnknownSeg = defSeg;
    defBar.appendChild(defSeg.element);
    block.appendChild(defBar);

    // Empty placeholder (shown when no plugins discovered)
    const emptyBox = document.createElement('div');
    emptyBox.className = 'panel-inset';
    emptyBox.style.padding = '14px';
    const emptyLine = document.createElement('div');
    emptyLine.className = 'empty-line mono';
    emptyLine.textContent = t('rules.plugins_empty');
    emptyBox.appendChild(emptyLine);
    sc.pluginEmptyBox = emptyBox;
    block.appendChild(emptyBox);

    // Persistent main plugin manager shell (hidden when 0 plugins)
    const mainWrap = document.createElement('div');
    mainWrap.className = 'plugin-mgr is-hidden';
    sc.pluginMainWrap = mainWrap;

    // Toolbar: Search + 1-Click Presets + Policy Legend toggle
    const toolbar = document.createElement('div');
    toolbar.className = 'plugin-toolbar';

    const row1 = document.createElement('div');
    row1.className = 'plugin-toolbar-row';

    // Persistent search box w/ 120ms debounce & stable ID
    const searchWrap = document.createElement('div');
    searchWrap.className = 'hw-input-wrap has-leading-icon plugin-search-wrap';
    const leadIcon = document.createElement('span');
    leadIcon.className = 'hw-input-leading';
    leadIcon.appendChild(createIcon('search', { size: 13 }));
    const searchInput = document.createElement('input');
    searchInput.type = 'text';
    searchInput.id = `scope-${mode}-plugin-search`;
    searchInput.className = 'hw-input';
    searchInput.placeholder = t('plugins.search_placeholder');
    searchInput.value = local.pluginSearch;

    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = `hw-input-clear${local.pluginSearch ? '' : ' is-hidden'}`;
    clearBtn.setAttribute('aria-label', t('plugins.search_clear'));
    clearBtn.appendChild(createIcon('x', { size: 13 }));
    clearBtn.addEventListener('click', () => {
      if (pluginSearchTimer !== null) {
        window.clearTimeout(pluginSearchTimer);
        pluginSearchTimer = null;
      }
      local.pluginSearch = '';
      searchInput.value = '';
      clearBtn.classList.add('is-hidden');
      applyPluginFilterVisibility(sc);
      searchInput.focus();
    });

    searchInput.addEventListener('input', () => {
      local.pluginSearch = searchInput.value;
      clearBtn.classList.toggle('is-hidden', !local.pluginSearch);
      if (pluginSearchTimer !== null) window.clearTimeout(pluginSearchTimer);
      pluginSearchTimer = window.setTimeout(() => {
        pluginSearchTimer = null;
        if (scaffold === sc) applyPluginFilterVisibility(sc);
      }, SEARCH_DEBOUNCE_MS);
    });

    sc.pluginSearchInput = searchInput;
    sc.pluginClearBtn = clearBtn;
    searchWrap.appendChild(leadIcon);
    searchWrap.appendChild(searchInput);
    searchWrap.appendChild(clearBtn);
    row1.appendChild(searchWrap);

    // Persistent 1-Click Presets
    const presets = document.createElement('div');
    presets.className = 'plugin-presets';

    const btnRec = document.createElement('button');
    btnRec.type = 'button';
    btnRec.className = 'hw-btn hw-btn-xs hw-btn-ok-outline';
    btnRec.appendChild(createIcon('sparkles', { size: 12 }));
    const recTxt = document.createElement('span');
    recTxt.textContent = t('plugins.preset.recommended');
    btnRec.appendChild(recTxt);
    btnRec.addEventListener('click', () => {
      const updates = {};
      for (const p of sc.currentPlugins) {
        if (p.matched_rule) updates[p.plugin_id] = 'rule';
        else if (p.is_orphan_data) updates[p.plugin_id] = 'exclude';
        else updates[p.plugin_id] = 'holdback';
      }
      const n = store.setPluginPoliciesBulk(updates);
      showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
    });
    presets.appendChild(btnRec);

    const btnOrphan = document.createElement('button');
    btnOrphan.type = 'button';
    btnOrphan.className = 'hw-btn hw-btn-xs hw-btn-danger-outline is-hidden';
    btnOrphan.appendChild(createIcon('trash', { size: 12 }));
    const orphTxt = document.createElement('span');
    orphTxt.textContent = t('plugins.preset.exclude_orphans', { n: 0 });
    btnOrphan.appendChild(orphTxt);
    setTooltip(btnOrphan, {
      title: t('tip.orphan_plugin.title'),
      body: t('tip.orphan_plugin.body'),
      tone: 'danger',
    });
    btnOrphan.addEventListener('click', () => {
      const updates = {};
      for (const p of sc.currentPlugins) {
        if (p.is_orphan_data) updates[p.plugin_id] = 'exclude';
      }
      const n = store.setPluginPoliciesBulk(updates);
      showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
    });
    sc.btnOrphan = btnOrphan;
    sc.btnOrphanTxt = orphTxt;
    presets.appendChild(btnOrphan);

    const btnHoldUnknown = document.createElement('button');
    btnHoldUnknown.type = 'button';
    btnHoldUnknown.className = 'hw-btn hw-btn-xs';
    btnHoldUnknown.textContent = t('plugins.preset.holdback_unknown');
    btnHoldUnknown.addEventListener('click', () => {
      const updates = {};
      for (const p of sc.currentPlugins) {
        if (!p.matched_rule && !p.is_orphan_data) updates[p.plugin_id] = 'holdback';
      }
      const n = store.setPluginPoliciesBulk(updates);
      showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
    });
    presets.appendChild(btnHoldUnknown);

    const btnLegend = document.createElement('button');
    btnLegend.type = 'button';
    btnLegend.className = 'hw-btn hw-btn-xs hw-btn-ghost';
    btnLegend.setAttribute('aria-expanded', local.legendOpen ? 'true' : 'false');
    btnLegend.appendChild(createIcon('info', { size: 13 }));
    presets.appendChild(btnLegend);

    row1.appendChild(presets);
    toolbar.appendChild(row1);

    // Smooth 0fr->1fr Policy Legend Drawer
    const legendDrawer = document.createElement('div');
    legendDrawer.className = 'hw-drawer';
    const legendInner = document.createElement('div');
    legendInner.className = 'hw-drawer-inner';
    const legendCard = document.createElement('div');
    legendCard.className = 'panel-inset';
    legendCard.style.padding = '10px 12px';
    legendCard.style.display = 'grid';
    legendCard.style.gap = '6px';
    ['rule', 'holdback', 'generic_scrub', 'exclude'].forEach((pol) => {
      const tip = buildPolicyTooltipConfig(pol);
      const line = document.createElement('div');
      line.className = 'plugin-effect-line';
      const badge = document.createElement('span');
      const toneMap = {
        rule: 'tag-policy-rule',
        holdback: 'tag-policy-holdback',
        generic_scrub: 'tag-policy-scrub',
        exclude: 'tag-policy-exclude',
      };
      badge.className = `tag ${toneMap[pol]}`;
      badge.textContent = t(`policy.${pol}`);
      const meta = document.createElement('span');
      meta.className = 'mono';
      meta.textContent = tip.meta;
      line.appendChild(badge);
      line.appendChild(meta);
      legendCard.appendChild(line);
    });
    legendInner.appendChild(legendCard);
    legendDrawer.appendChild(legendInner);
    setDrawerOpen(legendDrawer, local.legendOpen, btnLegend);
    btnLegend.addEventListener('click', () => {
      local.legendOpen = !local.legendOpen;
      setDrawerOpen(legendDrawer, local.legendOpen, btnLegend);
    });
    toolbar.appendChild(legendDrawer);

    // Persistent Filter Pills Row
    const filterRow = document.createElement('div');
    filterRow.className = 'plugin-filters';
    PLUGIN_FILTERS.forEach((fKey) => {
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = `filter-pill${local.pluginFilter === fKey ? ' is-active' : ''}`;
      const lbl = document.createElement('span');
      lbl.textContent = t(`plugins.filter.${fKey}`);
      const cnt = document.createElement('span');
      cnt.className = 'filter-pill-count';
      cnt.textContent = '0';
      pill.appendChild(lbl);
      pill.appendChild(cnt);
      pill.addEventListener('click', () => {
        if (pluginSearchTimer !== null) {
          window.clearTimeout(pluginSearchTimer);
          pluginSearchTimer = null;
        }
        local.pluginFilter = fKey;
        sc.filterPills.forEach((entry, k) => {
          entry.btn.classList.toggle('is-active', k === fKey);
        });
        applyPluginFilterVisibility(sc);
      });
      sc.filterPills.set(fKey, { btn: pill, countEl: cnt });
      filterRow.appendChild(pill);
    });
    toolbar.appendChild(filterRow);
    mainWrap.appendChild(toolbar);

    // Persistent Sticky Multi-Select Batch Action Bar
    const batchBar = document.createElement('div');
    batchBar.className = 'plugin-batch-bar is-hidden';
    const batchLeft = document.createElement('div');
    batchLeft.className = 'plugin-batch-left';
    batchLeft.appendChild(createIcon('check-circle', { size: 14 }));
    const batchSelSpan = document.createElement('span');
    batchLeft.appendChild(batchSelSpan);

    const batchActs = document.createElement('div');
    batchActs.className = 'plugin-batch-actions';

    const applyBulk = (targetPol) => {
      const selectedIds = Array.from(local.selectedPlugins);
      const updates = {};
      let skipped = 0;
      let applied = 0;
      for (const pid of selectedIds) {
        const rowCtrl = sc.pluginRowsById.get(pid);
        const pObj = rowCtrl ? rowCtrl.plugin : null;
        if (!pObj) continue;
        if (targetPol === 'rule' && !pObj.matched_rule) {
          skipped += 1;
          continue;
        }
        updates[pid] = targetPol;
        applied += 1;
      }
      local.selectedPlugins.clear();
      syncPluginSelectionUI(sc);
      store.setPluginPoliciesBulk(updates);
      if (targetPol === 'rule' && skipped > 0) {
        showToast(t('plugins.batch.rule_partial', { applied, skipped }), 'info', 3400);
      } else if (applied > 0) {
        showToast(t('plugins.batch.applied', { n: applied, policy: t(`policy.${targetPol}`) }), 'ok', 2600);
      }
    };

    [
      { pol: 'holdback', label: t('policy.holdback_short'), cls: '' },
      { pol: 'generic_scrub', label: t('policy.generic_scrub_short'), cls: 'hw-btn-warn-outline' },
      { pol: 'exclude', label: t('policy.exclude_short'), cls: 'hw-btn-danger-outline' },
      { pol: 'rule', label: t('plugins.batch.restore_rule'), cls: 'hw-btn-ok-outline' },
    ].forEach(({ pol, label, cls }) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `hw-btn hw-btn-micro ${cls}`.trim();
      b.textContent = label;
      setTooltip(b, buildPolicyTooltipConfig(pol));
      b.addEventListener('click', () => applyBulk(pol));
      batchActs.appendChild(b);
    });

    const clearSelBtn = document.createElement('button');
    clearSelBtn.type = 'button';
    clearSelBtn.className = 'hw-btn hw-btn-micro hw-btn-ghost';
    clearSelBtn.textContent = t('plugins.batch.clear');
    clearSelBtn.addEventListener('click', () => {
      local.selectedPlugins.clear();
      syncPluginSelectionUI(sc);
    });
    batchActs.appendChild(clearSelBtn);

    batchBar.appendChild(batchLeft);
    batchBar.appendChild(batchActs);
    sc.batchBar = batchBar;
    sc.batchSelSpan = batchSelSpan;
    mainWrap.appendChild(batchBar);

    // Persistent Plugin List Shell
    const shell = document.createElement('div');
    shell.className = 'plugin-list-shell';

    const listHead = document.createElement('div');
    listHead.className = 'plugin-list-head';

    const selAllLabel = document.createElement('label');
    selAllLabel.className = 'hw-check';
    const selAllCb = document.createElement('input');
    selAllCb.type = 'checkbox';
    selAllCb.addEventListener('change', () => {
      for (const row of sc.pluginRows) {
        if (row.wrap.classList.contains('is-hidden')) continue;
        if (selAllCb.checked) local.selectedPlugins.add(row.pid);
        else local.selectedPlugins.delete(row.pid);
      }
      syncPluginSelectionUI(sc);
    });
    const selAllTxt = document.createElement('span');
    selAllLabel.appendChild(selAllCb);
    selAllLabel.appendChild(selAllTxt);

    const headRight = document.createElement('div');
    headRight.className = 'plugin-list-head-right';

    const countMeta = document.createElement('span');
    countMeta.className = 'mono';
    headRight.appendChild(countMeta);

    if (!isCompact) {
      const expandListBtn = document.createElement('button');
      expandListBtn.type = 'button';
      expandListBtn.className = 'hw-btn hw-btn-micro plugin-expand-list-btn is-hidden';
      expandListBtn.setAttribute('aria-expanded', local.pluginListExpanded ? 'true' : 'false');
      expandListBtn.addEventListener('click', () => {
        local.pluginListExpanded = !local.pluginListExpanded;
        syncPluginViewportUI(sc);
      });
      sc.pluginExpandListBtn = expandListBtn;
      headRight.appendChild(expandListBtn);
    }

    sc.selAllCb = selAllCb;
    sc.selAllTxt = selAllTxt;
    sc.pluginCountMeta = countMeta;

    listHead.appendChild(selAllLabel);
    listHead.appendChild(headRight);
    shell.appendChild(listHead);

    // Live 4-Color Policy Summary Bar + Inline Micro-Legend (updated in-place!)
    const policySummary = document.createElement('div');
    policySummary.className = 'plugin-policy-summary';

    const policyLegend = document.createElement('div');
    policyLegend.className = 'policy-legend';

    const policyBarTrack = document.createElement('div');
    policyBarTrack.className = 'policy-bar-track';
    policyBarTrack.setAttribute('aria-hidden', 'true');

    [
      { key: 'rule', cls: 'is-rule' },
      { key: 'holdback', cls: 'is-holdback' },
      { key: 'generic_scrub', cls: 'is-scrub' },
      { key: 'exclude', cls: 'is-exclude' },
    ].forEach(({ key, cls }) => {
      const item = document.createElement('span');
      item.className = `policy-legend-item ${cls}`;
      item.dataset.policy = key;

      const dot = document.createElement('span');
      dot.className = `policy-dot ${cls}`;
      dot.dataset.policy = key;
      dot.setAttribute('aria-hidden', 'true');

      const cnt = document.createElement('span');
      cnt.className = 'mono';
      cnt.textContent = '0';

      const lbl = document.createElement('span');
      lbl.textContent = t(`policy.${key}_short`);

      item.appendChild(dot);
      item.appendChild(cnt);
      item.appendChild(lbl);
      policyLegend.appendChild(item);
      sc.policyLegendItems.set(key, { item, cnt });

      const seg = document.createElement('span');
      seg.className = `policy-bar-seg ${cls} is-empty`;
      seg.dataset.policy = key;
      seg.style.display = 'none';
      policyBarTrack.appendChild(seg);
      sc.policyBarSegs.set(key, seg);
    });

    policySummary.appendChild(policyLegend);
    policySummary.appendChild(policyBarTrack);
    shell.appendChild(policySummary);

    const listEl = document.createElement('div');
    listEl.className = `plugin-list${!isCompact && local.pluginListExpanded ? ' is-expanded' : ''}`;
    const noMatchEl = document.createElement('div');
    noMatchEl.className = 'empty-line is-hidden';
    noMatchEl.style.padding = '16px 14px';
    noMatchEl.textContent = t('plugins.no_match');
    listEl.appendChild(noMatchEl);

    sc.pluginListEl = listEl;
    sc.pluginNoMatchEl = noMatchEl;
    shell.appendChild(listEl);

    if (!isCompact) {
      const moreFoot = document.createElement('button');
      moreFoot.type = 'button';
      moreFoot.className = 'plugin-list-more-foot is-hidden';
      moreFoot.addEventListener('click', () => {
        local.pluginListExpanded = true;
        syncPluginViewportUI(sc);
      });
      sc.pluginMoreFoot = moreFoot;
      shell.appendChild(moreFoot);
    }

    mainWrap.appendChild(shell);
    block.appendChild(mainWrap);
    return block;
  }

  function buildFolderBlockScaffold(sc) {
    const fl = store.getState().draft.archive.folder;
    const pane = document.createElement('div');
    pane.className = 'adapter-pane is-hidden';

    // Source dir
    const srcField = document.createElement('div');
    srcField.className = 'field-group';
    const srcId = `scope-${mode}-folder-dir`;
    const srcLbl = document.createElement('label');
    srcLbl.className = 'field-label';
    srcLbl.setAttribute('for', srcId);
    srcLbl.textContent = t('rules.folder_source_dir');
    srcField.appendChild(srcLbl);

    const srcRow = document.createElement('div');
    srcRow.className = 'inline-add-row';
    const srcInput = document.createElement('input');
    srcInput.type = 'text';
    srcInput.id = srcId;
    srcInput.className = 'hw-input mono';
    srcInput.spellcheck = false;
    srcInput.placeholder = t('rules.folder_source_placeholder');
    srcInput.addEventListener('input', () => {
      store.setDraftPath('archive.folder.source_dir', srcInput.value);
    });
    sc.folderDirInput = srcInput;

    const btnScan = document.createElement('button');
    btnScan.type = 'button';
    btnScan.className = 'hw-btn hw-btn-sm';
    btnScan.appendChild(createIcon('search', { size: 13 }));
    const scanTxt = document.createElement('span');
    scanTxt.textContent = t('rules.btn_discover');
    btnScan.appendChild(scanTxt);
    btnScan.addEventListener('click', () => triggerDiscovery('folder', false));
    sc.btnScanFolder = btnScan;
    sc.btnScanFolderSpan = scanTxt;

    srcRow.appendChild(srcInput);
    srcRow.appendChild(btnScan);
    srcField.appendChild(srcRow);

    const discMetaHost = document.createElement('div');
    discMetaHost.className = 'is-hidden';
    sc.folderDiscMetaHost = discMetaHost;
    srcField.appendChild(discMetaHost);
    pane.appendChild(srcField);

    // .deadmanignore switch
    const swList = document.createElement('div');
    swList.className = 'switch-list';
    const swRow = document.createElement('label');
    swRow.className = 'switch-row is-flat';
    const swId = `scope-${mode}-deadmanignore`;
    swRow.setAttribute('for', swId);

    const swCopy = document.createElement('div');
    swCopy.className = 'switch-copy';
    const swTitle = document.createElement('span');
    swTitle.className = 'switch-title';
    swTitle.textContent = t('rules.folder_deadmanignore');
    const swDesc = document.createElement('span');
    swDesc.className = 'switch-desc';
    swDesc.textContent = t('rules.folder_deadmanignore_desc');
    swCopy.appendChild(swTitle);
    swCopy.appendChild(swDesc);

    const swWrap = document.createElement('span');
    swWrap.className = 'hw-switch';
    const swCb = document.createElement('input');
    swCb.type = 'checkbox';
    swCb.id = swId;
    swCb.setAttribute('role', 'switch');
    swCb.addEventListener('change', () => {
      store.setDraftPath('archive.folder.respect_deadmanignore', swCb.checked);
    });
    sc.folderDeadmanCb = swCb;
    const swTrack = document.createElement('span');
    swTrack.className = 'hw-switch-track';
    swWrap.appendChild(swCb);
    swWrap.appendChild(swTrack);
    swRow.appendChild(swCopy);
    swRow.appendChild(swWrap);
    swList.appendChild(swRow);
    pane.appendChild(swList);

    // PII mode segmented + Exclude globs
    const grid2 = document.createElement('div');
    grid2.className = 'form-grid-2';

    const piiField = document.createElement('div');
    piiField.className = 'field-group';
    const piiLbl = document.createElement('div');
    piiLbl.className = 'field-label';
    piiLbl.textContent = t('rules.folder_pii_mode');
    piiField.appendChild(piiLbl);

    const piiSeg = createSegmented({
      value: fl.pii_mode || 'scan_only',
      ariaLabel: t('rules.folder_pii_mode'),
      size: 'sm',
      options: [
        { value: 'scan_only', label: t('rules.folder_pii_scan') },
        { value: 'scrub_and_audit', label: t('rules.folder_pii_scrub') },
      ],
      onChange(val) {
        store.setDraftPath('archive.folder.pii_mode', val);
      },
    });
    sc.persistentWidgets.push(piiSeg);
    sc.folderPiiSeg = piiSeg;
    piiField.appendChild(piiSeg.element);
    grid2.appendChild(piiField);

    const excField = document.createElement('div');
    excField.className = 'field-group';
    const excId = `scope-${mode}-folder-excludes`;
    const excLbl = document.createElement('label');
    excLbl.className = 'field-label';
    excLbl.setAttribute('for', excId);
    excLbl.textContent = t('rules.folder_excludes');
    const excInput = document.createElement('input');
    excInput.type = 'text';
    excInput.id = excId;
    excInput.className = 'hw-input mono';
    excInput.placeholder = t('rules.folder_excludes_placeholder');
    excInput.addEventListener('change', () => {
      store.setDraftPath('archive.folder.exclude_globs', parseCsvList(excInput.value));
    });
    sc.folderExcludesInput = excInput;
    excField.appendChild(excLbl);
    excField.appendChild(excInput);
    grid2.appendChild(excField);

    pane.appendChild(grid2);
    return pane;
  }

  function buildDenylistBlockScaffold(sc) {
    const block = document.createElement('div');
    block.className = 'sub-block';

    const title = document.createElement('div');
    title.className = 'sub-block-title';
    title.appendChild(createIcon('shield-alert', { size: 14 }));
    const txt = document.createElement('span');
    txt.textContent = t('rules.denylist_title');
    title.appendChild(txt);
    block.appendChild(title);

    const chipsHost = document.createElement('div');
    sc.denylistChipsHost = chipsHost;
    block.appendChild(chipsHost);

    const addRow = document.createElement('div');
    addRow.className = 'inline-add-row';
    const input = document.createElement('input');
    input.type = 'text';
    input.id = `scope-${mode}-denylist-add`;
    input.className = 'hw-input';
    input.maxLength = 80;
    input.placeholder = t('rules.denylist_placeholder');

    const doAdd = () => {
      const val = input.value.trim();
      if (!val) return;
      store.updateDraft((d) => {
        if (!d.archive.custom_denylist.includes(val)) {
          d.archive.custom_denylist.push(val);
        }
      });
      input.value = '';
    };
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        doAdd();
      }
    });

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'hw-btn hw-btn-sm';
    btn.appendChild(createIcon('plus', { size: 13 }));
    const lbl = document.createElement('span');
    lbl.textContent = t('rules.btn_add_denylist');
    btn.appendChild(lbl);
    btn.addEventListener('click', doAdd);

    addRow.appendChild(input);
    addRow.appendChild(btn);
    block.appendChild(addRow);
    return block;
  }

  /* ========================================================================
     Surgical In-Place Updaters (Zero DOM Teardown on Clicks & Polls!)
     ======================================================================== */

  function syncGroupsSection(sc, state) {
    const { draft, discovered } = state;
    const ab = draft.archive.astrbot;
    const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
    const candidates = discovered.adapter === 'astrbot' ? (discovered.candidates || []) : [];
    const trustBackend = !store.isSectionDirty('scope');

    syncInputIfNotFocused(sc.astrbotDirInput, ab.data_dir || '');
    sc.btnDiscAstrbot.disabled = Boolean(discovered.loading);
    sc.btnDiscAstrbot.classList.toggle('is-loading', Boolean(discovered.loading));
    sc.btnDiscAstrbotSpan.textContent = discovered.loading ? t('rules.discovering') : t('rules.btn_discover');

    // Candidate chips (rebuild only when candidate list changes)
    const candKey = candidates.join('\x1f');
    if (candKey !== sc.lastCandKey) {
      sc.lastCandKey = candKey;
      clearEl(sc.candBarHost);
      if (candidates.length > 0) {
        sc.candBarHost.className = 'candidate-bar';
        const lbl = document.createElement('span');
        lbl.textContent = t('rules.detected_candidates');
        sc.candBarHost.appendChild(lbl);
        candidates.forEach((p) => {
          const chipBtn = document.createElement('button');
          chipBtn.type = 'button';
          chipBtn.className = 'hw-btn hw-btn-micro mono';
          chipBtn.textContent = p;
          chipBtn.addEventListener('click', () => {
            store.setDraftPath('archive.astrbot.data_dir', p);
            const includePriv = store.getState().draft.archive.astrbot.private_chat_policy === 'whitelist_only';
            triggerDiscovery('astrbot', includePriv);
          });
          sc.candBarHost.appendChild(chipBtn);
        });
      } else {
        sc.candBarHost.className = 'is-hidden';
      }
    }

    // Discovery meta + group cards (rebuild ONLY when `disc` reference changes)
    if (disc !== sc.lastDiscAstrbotRef) {
      sc.lastDiscAstrbotRef = disc;
      clearEl(sc.discMetaHost);
      if (disc) {
        sc.discMetaHost.className = '';
        const meta = document.createElement('div');
        meta.className = 'discover-meta mono';
        const rawVer = String(disc.detected_version || '').trim();
        const displayVer = (!rawVer || rawVer.toLowerCase() === 'unknown') ? t('common.unknown') : rawVer;
        meta.textContent = t('rules.detected_ver', {
          ver: displayVer,
          groups: (disc.groups || []).length,
          plugins: (disc.plugins || []).length,
        });
        sc.discMetaHost.appendChild(meta);
        const warnEl = buildDiscoveryWarnings(disc);
        if (warnEl) sc.discMetaHost.appendChild(warnEl);
      } else {
        sc.discMetaHost.className = 'is-hidden';
      }

      clearEl(sc.groupsDynamicHost);
      sc.groupCardCtrls = [];
      const groups = disc && Array.isArray(disc.groups) ? disc.groups : [];
      const activeGroups = groups.filter((g) => !g.is_inactive);
      const inactiveGroups = groups.filter((g) => g.is_inactive);

      const createGroupCard = (g) => {
        const card = document.createElement('label');
        card.className = `group-check-card${g.is_inactive ? ' is-inactive' : ''}`;

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.addEventListener('change', () => {
          store.toggleGroupWhitelist(g, cb.checked);
        });

        const meta = document.createElement('div');
        meta.className = 'group-check-meta';

        const topLine = document.createElement('div');
        topLine.className = 'group-check-top';
        const nameSpan = document.createElement('span');
        nameSpan.className = 'group-check-name';
        nameSpan.textContent = g.display_name || g.group_id;
        topLine.appendChild(nameSpan);

        if (g.is_inactive) {
          const badge = document.createElement('span');
          badge.className = 'tag tag-neutral';
          badge.textContent = g.platform_enabled === false
            ? t('groups.disabled_platform_badge')
            : t('groups.inactive_badge');
          setTooltip(badge, {
            title: t('tip.inactive_group.title'),
            body: t('tip.inactive_group.body'),
          });
          topLine.appendChild(badge);
        }

        const subLine = document.createElement('div');
        subLine.className = 'group-check-sub mono';
        const subParts = [];
        if (g.platform_id) subParts.push(g.platform_id);
        if (g.group_id) subParts.push(g.group_id);
        if (typeof g.message_count === 'number') {
          subParts.push(t('groups.msgs_count', { n: formatNumber(g.message_count) }));
        }
        subLine.textContent = subParts.join(' · ');

        meta.appendChild(topLine);
        meta.appendChild(subLine);
        card.appendChild(cb);
        card.appendChild(meta);
        sc.groupCardCtrls.push({ group: g, card, cb });
        return card;
      };

      if (activeGroups.length > 0) {
        const grid = document.createElement('div');
        grid.className = 'discovered-group-grid';
        activeGroups.forEach((g) => grid.appendChild(createGroupCard(g)));
        sc.groupsDynamicHost.appendChild(grid);
      } else if (disc) {
        const emptyActive = document.createElement('div');
        emptyActive.className = 'empty-line';
        emptyActive.textContent = t('groups.no_active_groups');
        sc.groupsDynamicHost.appendChild(emptyActive);
      }

      if (inactiveGroups.length > 0) {
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'inactive-drawer-toggle';
        toggleBtn.setAttribute('aria-expanded', local.inactiveDrawerOpen ? 'true' : 'false');
        toggleBtn.appendChild(createIcon('chevron-right', { size: 13, className: 'icon-svg chevron-svg' }));
        const toggleTxt = document.createElement('span');
        toggleTxt.textContent = t('groups.inactive_toggle', { n: inactiveGroups.length });
        toggleBtn.appendChild(toggleTxt);
        setTooltip(toggleBtn, {
          title: t('tip.inactive_group.title'),
          body: t('tip.inactive_group.body'),
        });

        const drawer = document.createElement('div');
        drawer.className = 'hw-drawer';
        const inner = document.createElement('div');
        inner.className = 'hw-drawer-inner';
        const pad = document.createElement('div');
        pad.className = 'inactive-groups-body';
        const inGrid = document.createElement('div');
        inGrid.className = 'discovered-group-grid';
        inactiveGroups.forEach((g) => inGrid.appendChild(createGroupCard(g)));
        pad.appendChild(inGrid);
        inner.appendChild(pad);
        drawer.appendChild(inner);
        setDrawerOpen(drawer, local.inactiveDrawerOpen, toggleBtn);

        toggleBtn.addEventListener('click', () => {
          local.inactiveDrawerOpen = !local.inactiveDrawerOpen;
          setDrawerOpen(drawer, local.inactiveDrawerOpen, toggleBtn);
        });

        sc.groupsDynamicHost.appendChild(toggleBtn);
        sc.groupsDynamicHost.appendChild(drawer);
      }
      // Force whitelist checkmarks to sync against newly built cards
      sc.lastWhitelistKey = null;
    }

    // In-place whitelist selection & chips sync (zero card teardown!)
    const wlKey = `${trustBackend ? '1' : '0'}|${JSON.stringify(ab.whitelist_groups)}`;
    if (wlKey !== sc.lastWhitelistKey) {
      sc.lastWhitelistKey = wlKey;
      for (const ctrl of sc.groupCardCtrls) {
        const match = store.canonicalizeGroupMatch(ctrl.group, ab.whitelist_groups, {
          trustBackendFlag: trustBackend,
        });
        ctrl.cb.checked = match.matched;
        ctrl.card.classList.toggle('is-selected', match.matched);
      }
      clearEl(sc.whitelistChipsHost);
      sc.whitelistChipsHost.appendChild(
        createChipRack(ab.whitelist_groups, 'rules.whitelist_empty', (idx) => {
          store.removeWhitelistEntry(idx);
        })
      );
    }
  }

  function renderPrivateCards(sc, state, { force = false } = {}) {
    const { draft, privateChats, discovered } = state;
    const ab = draft.archive.astrbot;
    const trustBackend = !store.isSectionDirty('scope');
    const renderKey = `${getRefId(privateChats)}|${discovered.loading ? '1' : '0'}|${local.privateSearch.trim().toLowerCase()}|${Array.from(local.revealedPrivateIds).sort().join(',')}`;

    if (!force && renderKey === sc.lastPrivateRenderKey) {
      return;
    }
    sc.lastPrivateRenderKey = renderKey;
    sc.privateCardCtrls = [];
    clearEl(sc.privateCardsHost);

    const q = local.privateSearch.trim().toLowerCase();
    const allChats = Array.isArray(privateChats) ? privateChats : [];
    const filtered = allChats.filter((c) => {
      if (!q) return true;
      return [c.display_name, c.masked_id, c.platform_id, c.session_id, c.umo]
        .some((field) => String(field || '').toLowerCase().includes(q));
    });

    const sortChats = (arr) => [...arr].sort((a, b) => {
      if (Boolean(a.is_owner) !== Boolean(b.is_owner)) return a.is_owner ? -1 : 1;
      return (b.message_count || 0) - (a.message_count || 0);
    });

    const imChats = sortChats(filtered.filter((c) => !c.is_webchat));
    const webChats = sortChats(filtered.filter((c) => c.is_webchat));

    const buildPrivateCard = (chat) => {
      const match = store.canonicalizePrivateMatch(chat, ab.private_whitelist, {
        trustBackendFlag: trustBackend,
      });
      const key = chat.umo || `${chat.platform_id}:${chat.session_id}`;
      const revealed = local.revealedPrivateIds.has(key);

      const card = document.createElement('label');
      card.className = `private-chat-card${match.matched ? ' is-selected' : ''}`;

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = match.matched;
      cb.addEventListener('change', () => {
        store.togglePrivateWhitelist(chat, cb.checked);
      });

      const body = document.createElement('div');
      body.className = 'private-chat-body';

      const cardHead = document.createElement('div');
      cardHead.className = 'private-chat-head';
      const nameEl = document.createElement('span');
      nameEl.className = 'private-chat-name';
      nameEl.textContent = chat.display_name || chat.masked_id || chat.session_id || chat.umo;
      cardHead.appendChild(nameEl);

      const badges = document.createElement('span');
      badges.className = 'badge-cluster';
      if (chat.is_owner) {
        const ob = document.createElement('span');
        ob.className = 'tag tag-info';
        ob.textContent = t('private.owner_badge');
        badges.appendChild(ob);
      }
      if (chat.is_webchat) {
        const wb = document.createElement('span');
        wb.className = 'tag tag-neutral mono';
        wb.textContent = t('private.webchat_badge');
        badges.appendChild(wb);
      }
      cardHead.appendChild(badges);

      const idRow = document.createElement('div');
      idRow.className = 'private-chat-id-row mono';
      const idTxt = document.createElement('span');
      idTxt.className = 'private-chat-id';
      const shownId = revealed
        ? (chat.session_id || chat.umo)
        : (chat.masked_id || chat.session_id || chat.umo);
      const countMeta = chat.message_count > 0
        ? t('groups.msgs_count', { n: formatNumber(chat.message_count) })
        : chat.conversation_count > 0
          ? t('groups.convs_count', { n: formatNumber(chat.conversation_count) })
          : '';
      idTxt.textContent = [chat.platform_id, shownId, countMeta].filter(Boolean).join(' · ');
      idRow.appendChild(idTxt);

      if (chat.session_id && chat.masked_id && chat.session_id !== chat.masked_id) {
        const revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'private-reveal-btn';
        const tipTxt = t(revealed ? 'private.hide_id' : 'private.reveal_id');
        revBtn.setAttribute('aria-label', tipTxt);
        setTooltip(revBtn, { body: tipTxt });
        revBtn.appendChild(createIcon(revealed ? 'eye-off' : 'eye', { size: 12 }));
        revBtn.addEventListener('click', (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (local.revealedPrivateIds.has(key)) local.revealedPrivateIds.delete(key);
          else local.revealedPrivateIds.add(key);
          renderPrivateCards(sc, store.getState(), { force: true });
        });
        idRow.appendChild(revBtn);
      }

      body.appendChild(cardHead);
      body.appendChild(idRow);
      card.appendChild(cb);
      card.appendChild(body);
      sc.privateCardCtrls.push({ chat, card, cb });
      return card;
    };

    if (!allChats.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-line';
      empty.textContent = discovered.loading ? t('private.scanning') : t('private.empty');
      sc.privateCardsHost.appendChild(empty);
    } else if (!filtered.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-line';
      empty.textContent = t('plugins.no_match');
      sc.privateCardsHost.appendChild(empty);
    } else {
      if (imChats.length > 0) {
        const grid = document.createElement('div');
        grid.className = 'private-chat-grid';
        imChats.forEach((c) => grid.appendChild(buildPrivateCard(c)));
        sc.privateCardsHost.appendChild(grid);
      }

      if (webChats.length > 0) {
        const wcToggle = document.createElement('button');
        wcToggle.type = 'button';
        wcToggle.className = 'inactive-drawer-toggle';
        wcToggle.setAttribute('aria-expanded', local.webchatDrawerOpen ? 'true' : 'false');
        wcToggle.appendChild(createIcon('chevron-right', { size: 13, className: 'icon-svg chevron-svg' }));
        const wcLbl = document.createElement('span');
        wcLbl.textContent = t('private.webchat_toggle', { n: webChats.length });
        wcToggle.appendChild(wcLbl);

        const wcDrawer = document.createElement('div');
        wcDrawer.className = 'hw-drawer';
        const wcInner = document.createElement('div');
        wcInner.className = 'hw-drawer-inner';
        const wcPad = document.createElement('div');
        wcPad.className = 'inactive-groups-body';
        const wcGrid = document.createElement('div');
        wcGrid.className = 'private-chat-grid';
        webChats.forEach((c) => wcGrid.appendChild(buildPrivateCard(c)));
        wcPad.appendChild(wcGrid);
        wcInner.appendChild(wcPad);
        wcDrawer.appendChild(wcInner);
        setDrawerOpen(wcDrawer, local.webchatDrawerOpen, wcToggle);

        wcToggle.addEventListener('click', () => {
          local.webchatDrawerOpen = !local.webchatDrawerOpen;
          setDrawerOpen(wcDrawer, local.webchatDrawerOpen, wcToggle);
        });

        sc.privateCardsHost.appendChild(wcToggle);
        sc.privateCardsHost.appendChild(wcDrawer);
      }
    }
  }

  function syncPrivateSection(sc, state) {
    const { draft, serverFlags, discovered } = state;
    const ab = draft.archive.astrbot;
    const policy = ab.private_chat_policy || 'strip_all';
    const encrypted = Boolean(draft.archive.encryption_enabled);
    const hasPass = Boolean(serverFlags.has_archive_passphrase);
    const trustBackend = !store.isSectionDirty('scope');

    // Sync persistent 3-mode segmented control smoothly (only if changed externally!)
    if (sc.privateModeSeg.getValue() !== policy) {
      sc.privateModeSeg.setValue(policy, { silent: true });
    }
    const nextBadge = ab.private_whitelist.length > 0 ? ab.private_whitelist.length : null;
    if (nextBadge !== sc.privateModeBadge) {
      sc.privateModeBadge = nextBadge;
      sc.privateModeSeg.setBadge('whitelist_only', nextBadge);
    }

    // Update AEAD callout banner in-place ONLY when state actually changes
    const aeadKey = `${policy === 'strip_all' ? '0' : '1'}|${encrypted ? '1' : '0'}|${hasPass ? '1' : '0'}`;
    if (aeadKey !== sc.lastAeadKey) {
      sc.lastAeadKey = aeadKey;
      clearEl(sc.aeadBannerHost);
      if (policy === 'strip_all') {
        sc.aeadBannerHost.className = 'is-hidden';
      } else {
        sc.aeadBannerHost.className = '';
        const callout = document.createElement('div');
        if (encrypted && hasPass) {
          callout.className = 'aead-callout is-encrypted';
          const copy = document.createElement('div');
          copy.className = 'aead-callout-copy';
          copy.appendChild(createIcon('lock', { size: 15 }));
          const span = document.createElement('span');
          span.textContent = t('private.aead_on');
          copy.appendChild(span);
          callout.appendChild(copy);
        } else if (encrypted && !hasPass) {
          callout.className = 'aead-callout is-plaintext';
          const copy = document.createElement('div');
          copy.className = 'aead-callout-copy';
          copy.appendChild(createIcon('alert-triangle', { size: 15 }));
          const span = document.createElement('span');
          span.textContent = t('private.aead_no_pass');
          copy.appendChild(span);
          callout.appendChild(copy);

          if (onJumpToCrypto) {
            const btnSet = document.createElement('button');
            btnSet.type = 'button';
            btnSet.className = 'hw-btn hw-btn-xs hw-btn-warn-outline';
            btnSet.appendChild(createIcon('key', { size: 12 }));
            const lbl = document.createElement('span');
            lbl.textContent = t('private.aead_set_pass_btn');
            btnSet.appendChild(lbl);
            btnSet.addEventListener('click', () => onJumpToCrypto({ enableEncryption: false }));
            callout.appendChild(btnSet);
          }
        } else {
          callout.className = 'aead-callout is-plaintext';
          const copy = document.createElement('div');
          copy.className = 'aead-callout-copy';
          copy.appendChild(createIcon('info', { size: 15 }));
          const span = document.createElement('span');
          span.textContent = t('private.aead_off');
          copy.appendChild(span);
          callout.appendChild(copy);

          if (onJumpToCrypto) {
            const btnEnable = document.createElement('button');
            btnEnable.type = 'button';
            btnEnable.className = 'hw-btn hw-btn-xs hw-btn-warn-outline';
            btnEnable.appendChild(createIcon('lock', { size: 12 }));
            const lbl = document.createElement('span');
            lbl.textContent = t('private.aead_enable_btn');
            btnEnable.appendChild(lbl);
            btnEnable.addEventListener('click', () => onJumpToCrypto({ enableEncryption: true }));
            callout.appendChild(btnEnable);
          }
        }
        sc.aeadBannerHost.appendChild(callout);
      }
    }

    // Toggle whitelist section visibility in-place
    const showWl = policy === 'whitelist_only';
    sc.privateWhitelistSection.classList.toggle('is-hidden', !showWl);
    if (!showWl) return;

    sc.scanPrivBtn.disabled = Boolean(discovered.loading);
    sc.scanPrivBtn.classList.toggle('is-loading', Boolean(discovered.loading));
    sc.scanPrivIcon.classList.toggle('icon-spin', Boolean(discovered.loading));
    sc.scanPrivLbl.textContent = discovered.loading ? t('private.scanning') : t('private.scan_btn');

    renderPrivateCards(sc, state);

    const privWlKey = `${trustBackend ? '1' : '0'}|${JSON.stringify(ab.private_whitelist)}`;
    if (privWlKey !== sc.lastPrivateWlKey) {
      sc.lastPrivateWlKey = privWlKey;
      for (const ctrl of sc.privateCardCtrls) {
        const match = store.canonicalizePrivateMatch(ctrl.chat, ab.private_whitelist, {
          trustBackendFlag: trustBackend,
        });
        ctrl.cb.checked = match.matched;
        ctrl.card.classList.toggle('is-selected', match.matched);
      }
      clearEl(sc.privateChipsHost);
      sc.privateChipsHost.appendChild(
        createChipRack(ab.private_whitelist, 'private.whitelist_empty_hint', (idx) => {
          store.removePrivateWhitelistEntry(idx);
        })
      );
    }
  }

  function syncPluginSelectionUI(sc) {
    const selectedCount = local.selectedPlugins.size;
    sc.batchBar.classList.toggle('is-hidden', selectedCount === 0);
    if (selectedCount > 0) {
      sc.batchSelSpan.textContent = `${t('plugins.batch.selected', { n: selectedCount })} · ${t('plugins.batch.apply_prefix')}`;
    }

    let visibleCount = 0;
    let visibleSelected = 0;
    for (const row of sc.pluginRows) {
      const sel = local.selectedPlugins.has(row.pid);
      if (row.cb.checked !== sel) row.cb.checked = sel;
      row.wrap.classList.toggle('is-selected', sel);
      if (!row.wrap.classList.contains('is-hidden')) {
        visibleCount += 1;
        if (sel) visibleSelected += 1;
      }
    }

    const allVisSel = visibleCount > 0 && visibleSelected === visibleCount;
    const someVisSel = visibleSelected > 0 && visibleSelected < visibleCount;
    sc.selAllCb.checked = allVisSel;
    sc.selAllCb.indeterminate = someVisSel;
    sc.selAllCb.disabled = visibleCount === 0;
    sc.selAllTxt.textContent = t('plugins.batch.select_all', { n: visibleCount });
    sc.pluginCountMeta.textContent = `${visibleCount} / ${sc.currentPlugins.length}`;
  }

  function syncPluginViewportUI(sc, visibleCountArg) {
    if (isCompact || !sc.pluginListEl) return;
    let visibleCount = visibleCountArg;
    if (typeof visibleCount !== 'number') {
      visibleCount = 0;
      for (const row of sc.pluginRows) {
        if (!row.wrap.classList.contains('is-hidden')) visibleCount += 1;
      }
    }
    const expandable = visibleCount > 7;
    const expanded = local.pluginListExpanded || !expandable;
    sc.pluginListEl.classList.toggle('is-expanded', expanded);

    if (sc.pluginExpandListBtn) {
      sc.pluginExpandListBtn.classList.toggle('is-hidden', !expandable);
      if (expandable) {
        sc.pluginExpandListBtn.setAttribute('aria-expanded', local.pluginListExpanded ? 'true' : 'false');
        sc.pluginExpandListBtn.textContent = local.pluginListExpanded
          ? t('plugins.list.collapse')
          : t('plugins.list.expand_all', { n: visibleCount });
      }
    }
    if (sc.pluginMoreFoot) {
      const showFoot = expandable && !local.pluginListExpanded;
      sc.pluginMoreFoot.classList.toggle('is-hidden', !showFoot);
      if (showFoot) {
        sc.pluginMoreFoot.textContent = t('plugins.list.more_foot', { n: visibleCount });
      }
    }
  }

  function applyPluginFilterVisibility(sc) {
    const ab = store.getState().draft.archive.astrbot;
    const policyMap = ab.plugin_policies || {};
    const defaultUnknown = ab.default_unknown_plugin_policy || 'holdback';
    const q = local.pluginSearch.trim().toLowerCase();

    let visibleCount = 0;
    const newlyRevealedSegs = [];

    for (const row of sc.pluginRows) {
      const eff = getEffectivePluginPolicy(row.plugin, policyMap, defaultUnknown);
      let match = true;
      if (local.pluginFilter === 'excluded') {
        match = eff === 'exclude';
      } else if (local.pluginFilter !== 'all' && row.bucket !== local.pluginFilter) {
        match = false;
      }
      if (match && q && !row.searchHaystack.includes(q)) {
        match = false;
      }

      const wasHidden = row.wrap.classList.contains('is-hidden');
      row.wrap.classList.toggle('is-hidden', !match);
      if (match) {
        visibleCount += 1;
        if (wasHidden) newlyRevealedSegs.push(row.polSeg);
      }
    }

    sc.pluginNoMatchEl.classList.toggle('is-hidden', visibleCount > 0);
    syncPluginSelectionUI(sc);
    syncPluginViewportUI(sc, visibleCount);

    if (newlyRevealedSegs.length > 0) {
      requestAnimationFrame(() => {
        for (const seg of newlyRevealedSegs) seg.refresh();
      });
    }
  }

  function rebuildPluginRows(sc, plugins, policyMap, defaultUnknown) {
    // Destroy old row widgets cleanly
    for (const w of sc.rowWidgets) {
      if (w && typeof w.destroy === 'function') w.destroy();
    }
    sc.rowWidgets = [];
    sc.pluginRows = [];
    sc.pluginRowsById.clear();

    // Remove all previous row nodes while preserving persistent `pluginNoMatchEl`
    while (sc.pluginListEl.firstChild) {
      sc.pluginListEl.removeChild(sc.pluginListEl.firstChild);
    }
    sc.pluginListEl.appendChild(sc.pluginNoMatchEl);

    const sortedAll = sortPluginsByActionability(plugins);
    sc.currentPlugins = sortedAll;

    // Prune stale selections
    const validIds = new Set(sortedAll.map((p) => String(p.plugin_id)));
    for (const id of Array.from(local.selectedPlugins)) {
      if (!validIds.has(id)) local.selectedPlugins.delete(id);
    }

    const frag = document.createDocumentFragment();
    sortedAll.forEach((p) => {
      const pid = String(p.plugin_id);
      const effPolicy = getEffectivePluginPolicy(p, policyMap, defaultUnknown);
      const bucket = classifyPluginBucket(p);
      const meta = resolvePluginMeta(p);
      const dataInfo = formatDataPillSummary(p);
      const canExpand = !dataInfo.empty;
      const isExpanded = canExpand && local.expandedPlugins.has(pid);
      const isSelected = local.selectedPlugins.has(pid);

      const haystackParts = [
        p.plugin_id,
        p.display_name,
        p.display_name_en,
        p.description,
        meta.name,
        meta.desc,
        p.matched_rule,
      ];
      if (p.i18n && typeof p.i18n === 'object') {
        Object.values(p.i18n).forEach((entry) => {
          if (entry && typeof entry === 'object') {
            Object.values(entry).forEach((v) => haystackParts.push(v));
          }
        });
      }
      const searchHaystack = haystackParts.filter(Boolean).join('\x1f').toLowerCase();

      const wrap = document.createElement('div');
      wrap.className = `plugin-row-wrap${p.is_orphan_data ? ' is-orphan' : ''}${isSelected ? ' is-selected' : ''}`;
      wrap.dataset.policy = effPolicy;

      const row = document.createElement('div');
      row.className = 'plugin-row';

      // Col 1: Checkbox + Expand chevron
      const lead = document.createElement('div');
      lead.className = 'plugin-row-lead';
      const rowCb = document.createElement('input');
      rowCb.type = 'checkbox';
      rowCb.checked = isSelected;
      rowCb.setAttribute('aria-label', meta.name);
      rowCb.addEventListener('change', () => {
        if (rowCb.checked) local.selectedPlugins.add(pid);
        else local.selectedPlugins.delete(pid);
        syncPluginSelectionUI(sc);
      });
      lead.appendChild(rowCb);

      let expandBtn = null;
      if (canExpand) {
        expandBtn = document.createElement('button');
        expandBtn.type = 'button';
        expandBtn.className = 'plugin-expand-btn';
        expandBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
        expandBtn.setAttribute('aria-label', t('plugins.data_files_btn', { n: getPluginFileCount(p), size: formatBytes(p.data_size_bytes) }));
        expandBtn.appendChild(createIcon('chevron-right', { size: 13, className: 'icon-svg chevron-svg' }));
        lead.appendChild(expandBtn);
      } else {
        const spacer = document.createElement('span');
        spacer.className = 'plugin-expand-spacer';
        spacer.setAttribute('aria-hidden', 'true');
        lead.appendChild(spacer);
      }
      row.appendChild(lead);

      // Col 2: 2-line Localized Identity Block
      const ident = document.createElement('div');
      ident.className = 'plugin-identity';

      const nameLine = document.createElement('div');
      nameLine.className = 'plugin-name-line';
      const dispEl = document.createElement('span');
      dispEl.className = 'plugin-display-name';
      dispEl.textContent = meta.name;
      nameLine.appendChild(dispEl);

      const statusBadge = document.createElement('span');
      if (p.is_orphan_data) {
        statusBadge.className = 'tag tag-danger';
        statusBadge.textContent = t('plugins.badge.orphan');
        setTooltip(statusBadge, {
          title: t('tip.orphan_plugin.title'),
          body: t('tip.orphan_plugin.body'),
          tone: 'danger',
        });
      } else if (p.matched_rule) {
        statusBadge.className = 'tag tag-policy-rule';
        statusBadge.textContent = t('plugins.badge.builtin');
      } else if (bucket === 'needs_review') {
        statusBadge.className = 'tag tag-warn';
        statusBadge.textContent = t('plugins.badge.needs_review');
        setTooltip(statusBadge, {
          title: t('tip.needs_review.title'),
          body: t('tip.needs_review.body'),
          tone: 'warn',
        });
      } else {
        statusBadge.className = 'tag tag-neutral';
        statusBadge.textContent = t('plugins.badge.no_data');
      }
      nameLine.appendChild(statusBadge);
      ident.appendChild(nameLine);

      const subLine = document.createElement('div');
      subLine.className = 'plugin-sub-line';
      if (meta.desc) {
        const descSpan = document.createElement('span');
        descSpan.className = 'plugin-desc';
        descSpan.textContent = meta.desc;
        subLine.appendChild(descSpan);
      }
      const idCode = document.createElement('span');
      idCode.className = 'plugin-id-code mono';
      const cleanVer = p.version ? String(p.version).trim().replace(/^v/i, '') : '';
      idCode.textContent = cleanVer ? `${pid} · v${cleanVer}` : pid;
      subLine.appendChild(idCode);
      ident.appendChild(subLine);
      row.appendChild(ident);

      // Col 3: Data Footprint Pill
      let dataPill;
      if (canExpand) {
        dataPill = document.createElement('button');
        dataPill.type = 'button';
        dataPill.className = 'plugin-data-pill';
        dataPill.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
        dataPill.appendChild(createIcon('database', { size: 11 }));
        const txt = document.createElement('span');
        txt.textContent = dataInfo.text;
        dataPill.appendChild(txt);
        dataPill.appendChild(createIcon('chevron-down', { size: 11, className: 'icon-svg plugin-pill-chevron' }));
      } else {
        dataPill = document.createElement('span');
        dataPill.className = 'plugin-data-pill is-empty';
        dataPill.textContent = dataInfo.text;
      }
      row.appendChild(dataPill);

      // Col 4: Persistent 4-Tier Tactile Segmented Pill (glides smoothly!)
      const polCell = document.createElement('div');
      polCell.className = 'plugin-policy-cell';

      const polSeg = createSegmented({
        value: effPolicy,
        ariaLabel: `${meta.name} ${t('rules.plugin_col_policy')}`,
        size: 'xs',
        options: ['rule', 'holdback', 'generic_scrub', 'exclude'].map((pol) => {
          const tip = buildPolicyTooltipConfig(pol);
          return {
            value: pol,
            label: t(`policy.${pol}_short`),
            tone: pol,
            disabled: pol === 'rule' && !p.matched_rule,
            tooltipTitle: tip.title,
            tooltipBody: tip.body,
            tooltipMeta: tip.meta,
          };
        }),
        onChange(nextPol) {
          store.setPluginPolicy(pid, nextPol);
        },
      });
      sc.rowWidgets.push(polSeg);
      polCell.appendChild(polSeg.element);
      row.appendChild(polCell);

      wrap.appendChild(row);

      // Smooth 0fr -> 1fr Expandable plugin_data File-List Drawer
      let effLine = null;
      if (canExpand) {
        const drawer = document.createElement('div');
        drawer.className = 'plugin-data-drawer';
        const inner = document.createElement('div');
        inner.className = 'plugin-data-drawer-inner';
        const panel = document.createElement('div');
        panel.className = 'plugin-data-panel';

        effLine = document.createElement('div');
        effLine.className = 'plugin-effect-line';
        effLine.textContent = t(`plugins.drawer.effect_${effPolicy}`, {
          size: formatBytes(p.data_size_bytes),
        });
        panel.appendChild(effLine);

        const ds = p.data_summary || {};
        const topFiles = Array.isArray(ds.top_files) ? ds.top_files : [];
        if (topFiles.length > 0) {
          const fGrid = document.createElement('div');
          fGrid.className = 'plugin-files-grid';
          topFiles.forEach((f) => {
            const fItem = document.createElement('div');
            fItem.className = 'plugin-file-item mono';

            const fLeft = document.createElement('span');
            fLeft.className = 'plugin-file-left';
            const kindTag = document.createElement('span');
            kindTag.className = 'plugin-file-kind';
            const kindKey = `plugins.kind.${f.kind || 'other'}`;
            kindTag.textContent = t(kindKey);
            const fname = document.createElement('span');
            fname.className = 'plugin-file-name';
            fname.textContent = String(f.name || '');
            fLeft.appendChild(kindTag);
            fLeft.appendChild(fname);

            const fSize = document.createElement('span');
            fSize.className = 'plugin-file-size';
            fSize.textContent = formatBytes(f.size_bytes);

            fItem.appendChild(fLeft);
            fItem.appendChild(fSize);
            fGrid.appendChild(fItem);
          });
          panel.appendChild(fGrid);

          if (ds.truncated_count > 0) {
            const more = document.createElement('div');
            more.className = 'plugin-files-more mono';
            more.textContent = t('plugins.drawer.truncated', { n: ds.truncated_count });
            panel.appendChild(more);
          }
        } else {
          const noFiles = document.createElement('div');
          noFiles.className = 'plugin-files-more';
          noFiles.textContent = t('plugins.drawer.no_files');
          panel.appendChild(noFiles);
        }

        inner.appendChild(panel);
        drawer.appendChild(inner);
        setDrawerOpen(drawer, isExpanded, expandBtn);

        const toggleExpand = () => {
          const next = !local.expandedPlugins.has(pid);
          if (next) local.expandedPlugins.add(pid);
          else local.expandedPlugins.delete(pid);
          setDrawerOpen(drawer, next, expandBtn);
          if (dataPill instanceof HTMLButtonElement) {
            dataPill.setAttribute('aria-expanded', next ? 'true' : 'false');
          }
        };
        if (expandBtn) expandBtn.addEventListener('click', toggleExpand);
        if (dataPill instanceof HTMLButtonElement) dataPill.addEventListener('click', toggleExpand);

        wrap.appendChild(drawer);
      }

      const rowCtrl = {
        pid,
        plugin: p,
        bucket,
        searchHaystack,
        wrap,
        cb: rowCb,
        polSeg,
        effLine,
        lastEffPolicy: effPolicy,
      };
      sc.pluginRows.push(rowCtrl);
      sc.pluginRowsById.set(pid, rowCtrl);
      frag.appendChild(wrap);
    });

    sc.pluginListEl.appendChild(frag);
  }

  function syncPluginsSection(sc, state) {
    const { draft, discovered } = state;
    const ab = draft.archive.astrbot;
    const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
    const plugins = disc && Array.isArray(disc.plugins) ? disc.plugins : [];
    const policyMap = ab.plugin_policies || {};
    const defaultUnknown = ab.default_unknown_plugin_policy || 'holdback';

    if (sc.defaultUnknownSeg.getValue() !== defaultUnknown) {
      sc.defaultUnknownSeg.setValue(defaultUnknown, { silent: true });
    }

    const hasPlugins = plugins.length > 0;
    sc.pluginEmptyBox.classList.toggle('is-hidden', hasPlugins);
    sc.pluginMainWrap.classList.toggle('is-hidden', !hasPlugins);
    if (!hasPlugins) {
      if (sc.pluginRows.length > 0 || sc.lastPluginsDiscRef !== disc) {
        for (const w of sc.rowWidgets) {
          if (w && typeof w.destroy === 'function') w.destroy();
        }
        sc.rowWidgets = [];
        sc.pluginRows = [];
        sc.pluginRowsById.clear();
        while (sc.pluginListEl.firstChild) {
          sc.pluginListEl.removeChild(sc.pluginListEl.firstChild);
        }
        sc.pluginListEl.appendChild(sc.pluginNoMatchEl);
        sc.lastPluginsDiscRef = disc;
        sc.lastPluginPolicyKey = null;
      }
      sc.currentPlugins = [];
      return;
    }

    const discChanged = disc !== sc.lastPluginsDiscRef;
    if (discChanged) {
      sc.lastPluginsDiscRef = disc;
      rebuildPluginRows(sc, plugins, policyMap, defaultUnknown);
      sc.lastPluginPolicyKey = null;
    }

    const policyKey = `${defaultUnknown}|${JSON.stringify(policyMap)}`;
    if (discChanged || policyKey !== sc.lastPluginPolicyKey) {
      sc.lastPluginPolicyKey = policyKey;

      const counts = { all: sc.pluginRows.length, needs_review: 0, builtin: 0, no_data: 0, orphan: 0, excluded: 0 };
      const policyCounts = { rule: 0, holdback: 0, generic_scrub: 0, exclude: 0 };
      for (const row of sc.pluginRows) {
        const eff = getEffectivePluginPolicy(row.plugin, policyMap, defaultUnknown);
        counts[row.bucket] += 1;
        if (eff === 'exclude') counts.excluded += 1;
        if (policyCounts[eff] !== undefined) policyCounts[eff] += 1;

        // Smooth in-place update without tearing down row or ResizeObserver!
        if (row.lastEffPolicy !== eff) {
          row.lastEffPolicy = eff;
          row.wrap.dataset.policy = eff;
          if (row.polSeg.getValue() !== eff) {
            row.polSeg.setValue(eff, { silent: true });
          }
          if (row.effLine) {
            row.effLine.textContent = t(`plugins.drawer.effect_${eff}`, {
              size: formatBytes(row.plugin.data_size_bytes),
            });
          }
        }
      }

      // In-place 4-color policy summary bar & micro-legend update (ZERO DOM teardown!)
      ['rule', 'holdback', 'generic_scrub', 'exclude'].forEach((pol) => {
        const n = policyCounts[pol] || 0;
        const leg = sc.policyLegendItems.get(pol);
        if (leg) {
          leg.cnt.textContent = String(n);
          leg.item.classList.toggle('is-zero', n === 0);
        }
        const seg = sc.policyBarSegs.get(pol);
        if (seg) {
          seg.classList.toggle('is-empty', n === 0);
          if (n > 0) {
            seg.style.display = '';
            seg.style.flexGrow = String(n);
            seg.style.flexBasis = '0';
          } else {
            seg.style.display = 'none';
            seg.style.flexGrow = '0';
          }
        }
      });

      // Update orphan preset button & filter counts in-place
      sc.btnOrphan.classList.toggle('is-hidden', counts.orphan === 0);
      if (counts.orphan > 0) {
        sc.btnOrphanTxt.textContent = t('plugins.preset.exclude_orphans', { n: counts.orphan });
      }
      sc.filterPills.forEach((entry, fKey) => {
        entry.countEl.textContent = String(counts[fKey] || 0);
        if (fKey === 'orphan') {
          entry.btn.classList.toggle('is-hidden', counts.orphan === 0 && local.pluginFilter !== 'orphan');
        }
      });

      applyPluginFilterVisibility(sc);
    }
  }

  function syncWizardSubtabBadges(sc, state) {
    if (!isCompact || !sc.subtabSeg) return;
    const { draft, discovered } = state;
    const ab = draft.archive.astrbot;
    const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
    const pluginCount = disc && Array.isArray(disc.plugins) ? disc.plugins.length : 0;

    const nextBadges = {
      groups: ab.whitelist_groups.length > 0 ? ab.whitelist_groups.length : null,
      private: ab.private_chat_policy === 'whitelist_only'
        ? ab.private_whitelist.length
        : ab.private_chat_policy === 'keep_all'
          ? t('plugins.filter.all')
          : null,
      plugins: pluginCount || null,
    };

    for (const key of ['groups', 'private', 'plugins']) {
      if (nextBadges[key] !== sc.subtabBadges[key]) {
        sc.subtabBadges[key] = nextBadges[key];
        sc.subtabSeg.setBadge(key, nextBadges[key]);
      }
    }
  }

  function syncFolderSection(sc, state) {
    const { draft, discovered } = state;
    const fl = draft.archive.folder;
    const disc = discovered.adapter === 'folder' ? discovered.data : null;

    syncInputIfNotFocused(sc.folderDirInput, fl.source_dir || '');
    sc.btnScanFolder.disabled = Boolean(discovered.loading);
    sc.btnScanFolder.classList.toggle('is-loading', Boolean(discovered.loading));
    sc.btnScanFolderSpan.textContent = discovered.loading ? t('rules.discovering') : t('rules.btn_discover');

    sc.folderDeadmanCb.checked = fl.respect_deadmanignore !== false;
    const piiMode = fl.pii_mode || 'scan_only';
    if (sc.folderPiiSeg.getValue() !== piiMode) {
      sc.folderPiiSeg.setValue(piiMode, { silent: true });
    }
    syncInputIfNotFocused(sc.folderExcludesInput, (fl.exclude_globs || []).join(', '));

    if (disc !== sc.lastDiscFolderRef) {
      sc.lastDiscFolderRef = disc;
      clearEl(sc.folderDiscMetaHost);
      if (disc) {
        sc.folderDiscMetaHost.className = '';
        const meta = document.createElement('div');
        meta.className = 'discover-meta mono';
        meta.textContent = `${disc.source_dir || '--'} · ${formatBytes(disc.estimated_size_bytes)}`;
        sc.folderDiscMetaHost.appendChild(meta);
        const warnEl = buildDiscoveryWarnings(disc);
        if (warnEl) sc.folderDiscMetaHost.appendChild(warnEl);
      } else {
        sc.folderDiscMetaHost.className = 'is-hidden';
      }
    }
  }

  function syncDenylistSection(sc, state) {
    if (isCompact || !sc.denylistChipsHost) return;
    const denylist = state.draft.archive.custom_denylist || [];
    const key = JSON.stringify(denylist);
    if (key === sc.lastDenylistKey) return;
    sc.lastDenylistKey = key;
    clearEl(sc.denylistChipsHost);
    sc.denylistChipsHost.appendChild(
      createChipRack(denylist, 'rules.denylist_empty', (idx) => {
        store.updateDraft((d) => {
          d.archive.custom_denylist.splice(idx, 1);
        });
      })
    );
  }

  /* ========================================================================
     Master Reactive Sync (Zero-Teardown + Visibility & Fingerprint Guarded)
     ======================================================================== */

  function sync({ forceRebuild = false } = {}) {
    if (!isVisible()) {
      needsSync = true;
      if (forceRebuild) needsFullRebuild = true;
      return;
    }

    const state = store.getState();
    const curLang = getLang();
    const mustRebuild = !scaffold || forceRebuild || needsFullRebuild || mountedLang !== curLang;

    if (!mustRebuild) {
      const fp = computeStateFingerprint(state);
      if (fp === lastStateFp) {
        needsSync = false;
        return;
      }
    }

    const sc = mustRebuild ? buildScaffold(state) : scaffold;
    needsFullRebuild = false;
    needsSync = false;

    const adapter = state.draft.archive.adapter;
    if (sc.adapterSeg.getValue() !== adapter) {
      sc.adapterSeg.setValue(adapter, { silent: true });
    }

    const isFolder = adapter === 'folder';
    const wasFolder = sc.folderContainer && !sc.folderContainer.classList.contains('is-hidden');
    sc.astrbotContainer.classList.toggle('is-hidden', isFolder);
    sc.folderContainer.classList.toggle('is-hidden', !isFolder);

    if (isFolder) {
      syncFolderSection(sc, state);
    } else {
      syncWizardSubtabBadges(sc, state);
      syncGroupsSection(sc, state);
      syncPrivateSection(sc, state);
      syncPluginsSection(sc, state);
    }

    syncDenylistSection(sc, state);
    lastStateFp = computeStateFingerprint(state);

    if (mustRebuild || isFolder !== wasFolder) {
      requestAnimationFrame(() => refreshVisibleSegmentedPills({ skipAdapter: !mustRebuild }));
    }
  }

  function render(opts = {}) {
    sync({ forceRebuild: Boolean(opts && opts.forceRebuild) });
  }

  function syncIfVisible() {
    if (!isVisible()) return;
    const hadPending = needsSync || needsFullRebuild || !scaffold;
    sync({ forceRebuild: needsFullRebuild });
    if (!hadPending) {
      requestAnimationFrame(() => refreshVisibleSegmentedPills());
    }
  }

  function setSubtab(tab, { instant = false } = {}) {
    if (!['groups', 'private', 'plugins'].includes(tab)) return;
    local.subtab = tab;
    if (scaffold && isCompact) {
      if (scaffold.subtabSeg && scaffold.subtabSeg.getValue() !== tab) {
        scaffold.subtabSeg.setValue(tab, { silent: true });
      }
      if (instant && scaffold.subtabSeg) {
        scaffold.subtabSeg.refresh();
      }
      applySubtabVisibility(scaffold);
      if (tab === 'private' && store.getState().draft.archive.astrbot.private_chat_policy === 'whitelist_only') {
        ensurePrivateChatsFetched();
      }
      if (isVisible()) {
        requestAnimationFrame(() => refreshVisibleSegmentedPills({ skipSubtabs: !instant, skipAdapter: true }));
      }
    }
  }

  // Subscribe to shared store updates (zero desync between Rules & Wizard!)
  const unsub = store.subscribe(() => {
    sync({ forceRebuild: false });
  }, ['bootstrap', 'draft', 'discovery']);

  // Initial mount sync (skips automatically if container is currently hidden!)
  sync({ forceRebuild: false });

  return {
    render,
    syncIfVisible,
    setSubtab,
    destroy() {
      unsub();
      destroyScaffold();
    },
  };
}
