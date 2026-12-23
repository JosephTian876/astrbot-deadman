/**
 * AstrBot Deadman · Unified Scope Picker Component
 *
 * Mounted in BOTH Rules Tab (`mode: 'rules'`) AND Wizard Step 1 (`mode: 'wizard'`).
 * Backed directly by the single reactive `store.js` draft — zero state desync!
 *
 * Features:
 * - Compact 3-subtab mode in Wizard Step 1 (`数据源与群聊` · `私聊策略` · `插件策略 (N)`)
 * - 3-mode Private Chat Policy (`strip_all` | `whitelist_only` | `keep_all`) w/ rich hover tooltips
 * - Calm non-blocking AEAD callout + 1-click `[开启 AEAD 加密]` jump (zero over-defensive blocking)
 * - Auto-discovery for private chats on selecting `whitelist_only`, searchable Private Chat cards
 * - Canonical group matching (handles display-name & UMO aliases seamlessly) + collapsed inactive drawer
 * - World-class 4-tier Plugin Manager: search, 1-click presets, filter pills, sticky multi-select
 *   batch bar, 2-line localized Chinese rows, 4-tier tooltip segmented pills, smooth 0fr->1fr file drawer
 * - Folder adapter pane + Custom denylist chips
 * - 100% pure DOM APIs (no raw HTML injection), ZERO native <select>, ZERO raw English in zh mode
 */

import * as store from '../store.js';
import { t, translateWarning } from '../i18n.js';
import { createIcon, mountIcon } from '../icons.js';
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

function classifyPluginBucket(p, effectivePolicy) {
  if (p.is_orphan_data) return 'orphan';
  if (p.matched_rule) return 'builtin';
  const hasRealData = Boolean(p.has_data && ((p.data_size_bytes || 0) > 0 || getPluginFileCount(p) > 0));
  if (hasRealData) return 'needs_review';
  return 'no_data';
}

function sortPluginsByActionability(plugins, policyMap, defaultUnknown) {
  const rank = { needs_review: 0, builtin: 1, no_data: 2, orphan: 3 };
  return [...plugins].sort((a, b) => {
    const ba = classifyPluginBucket(a, getEffectivePluginPolicy(a, policyMap, defaultUnknown));
    const bb = classifyPluginBucket(b, getEffectivePluginPolicy(b, policyMap, defaultUnknown));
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

/**
 * Mount the unified Scope Picker into `containerEl`.
 *
 * @param {HTMLElement} containerEl
 * @param {{
 *   mode?: 'rules' | 'wizard',
 *   onJumpToCrypto?: (opts: { enableEncryption: boolean }) => void,
 * }} [options]
 * @returns {{ render: () => void, setSubtab: (tab: string) => void, destroy: () => void }}
 */
export function mountScopePicker(containerEl, options = {}) {
  if (!containerEl) {
    return { render() {}, setSubtab() {}, destroy() {} };
  }

  const mode = options.mode === 'wizard' ? 'wizard' : 'rules';
  const isCompact = mode === 'wizard';
  const onJumpToCrypto = typeof options.onJumpToCrypto === 'function' ? options.onJumpToCrypto : null;

  // Component-local UI state (filters, search, expanded drawers, multi-select)
  const local = {
    subtab: 'groups', // 'groups' | 'private' | 'plugins' (used in compact wizard mode)
    pluginSearch: '',
    pluginFilter: 'all',
    selectedPlugins: new Set(),
    expandedPlugins: new Set(),
    legendOpen: false,
    inactiveDrawerOpen: false,
    privateSearch: '',
    webchatDrawerOpen: false,
    revealedPrivateIds: new Set(),
    autoFetchedPrivateForDir: null,
  };

  /** @type {Array<{ destroy?: () => void }>} */
  let activeWidgets = [];

  function cleanupWidgets() {
    for (const w of activeWidgets) {
      if (w && typeof w.destroy === 'function') w.destroy();
    }
    activeWidgets = [];
  }

  // Create stable top-level wrapper
  const root = document.createElement('div');
  root.className = `scope-picker${isCompact ? ' is-compact' : ''}`;
  clearEl(containerEl);
  containerEl.appendChild(root);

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

  /* ------------------------------------------------------------------------
     Sub-builders
     ------------------------------------------------------------------------ */

  function buildAdapterSwitch(draft) {
    const row = document.createElement('div');
    row.className = 'sub-block-head';

    const seg = createSegmented({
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
    activeWidgets.push(seg);
    row.appendChild(seg.element);
    return row;
  }

  function buildDiscoveryWarnings(disc) {
    const rawWarnings = [];
    const structured = disc && disc.raw_metadata && Array.isArray(disc.raw_metadata.structured_warnings)
      ? disc.raw_metadata.structured_warnings
      : null;

    if (structured && structured.length > 0) {
      structured.forEach((w) => {
        const msg = translateWarning(w);
        if (msg) rawWarnings.push(msg);
      });
    } else if (disc && Array.isArray(disc.warnings) && disc.warnings.length > 0) {
      disc.warnings.forEach((w) => {
        const msg = translateWarning(w);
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

  function buildAstrBotPathAndGroupsBlock(state) {
    const { draft, discovered } = state;
    const ab = draft.archive.astrbot;
    const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
    const candidates = discovered.adapter === 'astrbot' ? (discovered.candidates || []) : [];

    const container = document.createElement('div');
    container.className = 'adapter-pane';

    // 1. Data directory input + Auto Discover button
    const dirField = document.createElement('div');
    dirField.className = 'field-group';

    const dirLabel = document.createElement('label');
    dirLabel.className = 'field-label';
    const dirInputId = `scope-${mode}-astrbot-dir`;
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
    dirInput.value = ab.data_dir || '';
    dirInput.addEventListener('input', () => {
      store.setDraftPath('archive.astrbot.data_dir', dirInput.value);
    });

    const btnDisc = document.createElement('button');
    btnDisc.type = 'button';
    btnDisc.className = 'hw-btn hw-btn-sm';
    btnDisc.disabled = discovered.loading;
    btnDisc.appendChild(createIcon('search', { size: 13 }));
    const btnSpan = document.createElement('span');
    btnSpan.textContent = discovered.loading ? t('rules.discovering') : t('rules.btn_discover');
    btnDisc.appendChild(btnSpan);
    btnDisc.addEventListener('click', () => {
      const includePriv = ab.private_chat_policy === 'whitelist_only';
      triggerDiscovery('astrbot', includePriv);
    });

    dirRow.appendChild(dirInput);
    dirRow.appendChild(btnDisc);
    dirField.appendChild(dirRow);

    // Candidate directory chips
    if (candidates.length > 0) {
      const candBar = document.createElement('div');
      candBar.className = 'candidate-bar';
      const lbl = document.createElement('span');
      lbl.textContent = t('rules.detected_candidates');
      candBar.appendChild(lbl);
      candidates.forEach((p) => {
        const chipBtn = document.createElement('button');
        chipBtn.type = 'button';
        chipBtn.className = 'hw-btn hw-btn-micro mono';
        chipBtn.textContent = p;
        chipBtn.addEventListener('click', () => {
          store.setDraftPath('archive.astrbot.data_dir', p);
          triggerDiscovery('astrbot', ab.private_chat_policy === 'whitelist_only');
        });
        candBar.appendChild(chipBtn);
      });
      dirField.appendChild(candBar);
    }

    // Discovery summary line (localized!)
    if (disc) {
      const meta = document.createElement('div');
      meta.className = 'discover-meta mono';
      const rawVer = String(disc.detected_version || '').trim();
      const displayVer = (!rawVer || rawVer.toLowerCase() === 'unknown') ? t('common.unknown') : rawVer;
      meta.textContent = t('rules.detected_ver', {
        ver: displayVer,
        groups: (disc.groups || []).length,
        plugins: (disc.plugins || []).length,
      });
      dirField.appendChild(meta);

      const warnEl = buildDiscoveryWarnings(disc);
      if (warnEl) dirField.appendChild(warnEl);
    }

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

    const groups = disc && Array.isArray(disc.groups) ? disc.groups : [];
    const activeGroups = groups.filter((g) => !g.is_inactive);
    const inactiveGroups = groups.filter((g) => g.is_inactive);
    const trustBackend = !store.isSectionDirty('scope');

    const renderGroupCard = (g) => {
      const match = store.canonicalizeGroupMatch(g, ab.whitelist_groups, { trustBackendFlag: trustBackend });
      const card = document.createElement('label');
      card.className = `group-check-card${match.matched ? ' is-selected' : ''}${g.is_inactive ? ' is-inactive' : ''}`;

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = match.matched;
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
      return card;
    };

    if (activeGroups.length > 0) {
      const grid = document.createElement('div');
      grid.className = 'discovered-group-grid';
      activeGroups.forEach((g) => grid.appendChild(renderGroupCard(g)));
      grpBlock.appendChild(grid);
    } else if (disc) {
      const emptyActive = document.createElement('div');
      emptyActive.className = 'empty-line';
      emptyActive.textContent = t('groups.no_active_groups');
      grpBlock.appendChild(emptyActive);
    }

    // Collapsed inactive / disabled-platform groups drawer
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
      inactiveGroups.forEach((g) => inGrid.appendChild(renderGroupCard(g)));
      pad.appendChild(inGrid);
      inner.appendChild(pad);
      drawer.appendChild(inner);
      setDrawerOpen(drawer, local.inactiveDrawerOpen, toggleBtn);

      toggleBtn.addEventListener('click', () => {
        local.inactiveDrawerOpen = !local.inactiveDrawerOpen;
        setDrawerOpen(drawer, local.inactiveDrawerOpen, toggleBtn);
      });

      grpBlock.appendChild(toggleBtn);
      grpBlock.appendChild(drawer);
    }

    // Whitelist chips (shown in BOTH Rules and Wizard!)
    grpBlock.appendChild(
      createChipRack(ab.whitelist_groups, 'rules.whitelist_empty', (idx) => {
        store.removeWhitelistEntry(idx);
      })
    );

    // Manual add group row (available in BOTH Rules and Wizard!)
    const addGrpRow = document.createElement('div');
    addGrpRow.className = 'inline-add-row';
    const grpInput = document.createElement('input');
    grpInput.type = 'text';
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

  function buildPrivateChatBlock(state) {
    const { draft, serverFlags, privateChats, discovered } = state;
    const ab = draft.archive.astrbot;
    const policy = ab.private_chat_policy || 'strip_all';
    const encrypted = Boolean(draft.archive.encryption_enabled);
    const hasPass = Boolean(serverFlags.has_archive_passphrase);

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

    // 3-Mode Private Chat Policy Segmented Control w/ rich hover tooltips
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
          badge: ab.private_whitelist.length > 0 ? ab.private_whitelist.length : null,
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
    activeWidgets.push(privSeg);
    head.appendChild(privSeg.element);
    block.appendChild(head);

    // Calm, non-blocking AEAD status callout when retaining private chats
    if (policy !== 'strip_all') {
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
        // Calm amber info banner + 1-click Enable AEAD Encryption jump button (NEVER blocks saving!)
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
      block.appendChild(callout);
    }

    // Whitelist Private Chat Picker
    if (policy === 'whitelist_only') {
      const toolbar = document.createElement('div');
      toolbar.className = 'private-picker-toolbar';

      const searchWrap = document.createElement('div');
      searchWrap.className = 'hw-input-wrap has-leading-icon plugin-search-wrap';
      const sIcon = document.createElement('span');
      sIcon.className = 'hw-input-leading';
      sIcon.appendChild(createIcon('search', { size: 13 }));
      const searchInput = document.createElement('input');
      searchInput.type = 'text';
      searchInput.className = 'hw-input';
      searchInput.placeholder = t('private.search_placeholder');
      searchInput.value = local.privateSearch;
      searchInput.addEventListener('input', () => {
        local.privateSearch = searchInput.value;
        renderPrivateCardsOnly();
      });
      searchWrap.appendChild(sIcon);
      searchWrap.appendChild(searchInput);

      const scanBtn = document.createElement('button');
      scanBtn.type = 'button';
      scanBtn.className = 'hw-btn hw-btn-xs';
      scanBtn.disabled = discovered.loading;
      scanBtn.appendChild(createIcon('refresh', { size: 12, className: discovered.loading ? 'icon-svg icon-spin' : 'icon-svg' }));
      const scanLbl = document.createElement('span');
      scanLbl.textContent = discovered.loading ? t('private.scanning') : t('private.scan_btn');
      scanBtn.appendChild(scanLbl);
      scanBtn.addEventListener('click', () => {
        local.autoFetchedPrivateForDir = ab.data_dir || discovered.dataDir || '__default__';
        triggerDiscovery('astrbot', true);
      });

      toolbar.appendChild(searchWrap);
      toolbar.appendChild(scanBtn);
      block.appendChild(toolbar);

      const cardsHost = document.createElement('div');
      cardsHost.className = 'private-scope-block';
      block.appendChild(cardsHost);

      const trustBackend = !store.isSectionDirty('scope');

      const buildPrivateCard = (chat) => {
        const match = store.canonicalizePrivateMatch(chat, ab.private_whitelist, { trustBackendFlag: trustBackend });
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
            renderPrivateCardsOnly();
          });
          idRow.appendChild(revBtn);
        }

        body.appendChild(cardHead);
        body.appendChild(idRow);
        card.appendChild(cb);
        card.appendChild(body);
        return card;
      };

      const renderPrivateCardsOnly = () => {
        clearEl(cardsHost);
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

        if (!allChats.length) {
          const empty = document.createElement('div');
          empty.className = 'empty-line';
          empty.textContent = discovered.loading ? t('private.scanning') : t('private.empty');
          cardsHost.appendChild(empty);
        } else if (!filtered.length) {
          const empty = document.createElement('div');
          empty.className = 'empty-line';
          empty.textContent = t('plugins.no_match');
          cardsHost.appendChild(empty);
        } else {
          if (imChats.length > 0) {
            const grid = document.createElement('div');
            grid.className = 'private-chat-grid';
            imChats.forEach((c) => grid.appendChild(buildPrivateCard(c)));
            cardsHost.appendChild(grid);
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

            cardsHost.appendChild(wcToggle);
            cardsHost.appendChild(wcDrawer);
          }
        }
      };

      renderPrivateCardsOnly();

      // Selected private whitelist chips
      block.appendChild(
        createChipRack(ab.private_whitelist, 'private.whitelist_empty_hint', (idx) => {
          store.removePrivateWhitelistEntry(idx);
        })
      );

      // Manual add private chat UMO row
      const addPrivRow = document.createElement('div');
      addPrivRow.className = 'inline-add-row';
      const privInput = document.createElement('input');
      privInput.type = 'text';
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
      block.appendChild(addPrivRow);
    }

    return block;
  }

  function buildPluginManagerBlock(state) {
    const { draft, discovered } = state;
    const ab = draft.archive.astrbot;
    const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
    const plugins = disc && Array.isArray(disc.plugins) ? disc.plugins : [];
    const policyMap = ab.plugin_policies || {};
    const defaultUnknown = ab.default_unknown_plugin_policy || 'holdback';

    // Prune stale selections that aren't in current plugin list
    const validIds = new Set(plugins.map((p) => String(p.plugin_id)));
    for (const id of Array.from(local.selectedPlugins)) {
      if (!validIds.has(id)) local.selectedPlugins.delete(id);
    }

    const block = document.createElement('div');
    block.className = isCompact ? 'plugin-mgr' : 'sub-block plugin-mgr';

    // Section title (shown in Rules mode; Wizard already shows it in subtab)
    if (!isCompact) {
      const titleRow = document.createElement('div');
      titleRow.className = 'sub-block-title';
      titleRow.appendChild(createIcon('puzzle', { size: 14 }));
      const span = document.createElement('span');
      span.textContent = t('rules.plugins_title');
      titleRow.appendChild(span);
      block.appendChild(titleRow);
    }

    // Default unknown plugin policy bar (segmented — ZERO native <select>!)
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
    activeWidgets.push(defSeg);
    defBar.appendChild(defSeg.element);
    block.appendChild(defBar);

    if (!plugins.length) {
      const emptyBox = document.createElement('div');
      emptyBox.className = 'panel-inset';
      emptyBox.style.padding = '14px';
      const emptyLine = document.createElement('div');
      emptyLine.className = 'empty-line mono';
      emptyLine.textContent = t('rules.plugins_empty');
      emptyBox.appendChild(emptyLine);
      block.appendChild(emptyBox);
      return block;
    }

    // Compute counts per filter bucket
    const sortedAll = sortPluginsByActionability(plugins, policyMap, defaultUnknown);
    const counts = { all: sortedAll.length, needs_review: 0, builtin: 0, no_data: 0, orphan: 0, excluded: 0 };
    for (const p of sortedAll) {
      const eff = getEffectivePluginPolicy(p, policyMap, defaultUnknown);
      const bucket = classifyPluginBucket(p, eff);
      counts[bucket] += 1;
      if (eff === 'exclude') counts.excluded += 1;
    }

    // Toolbar: Search + 1-Click Presets + Policy Legend toggle
    const toolbar = document.createElement('div');
    toolbar.className = 'plugin-toolbar';

    const row1 = document.createElement('div');
    row1.className = 'plugin-toolbar-row';

    // Search box
    const searchWrap = document.createElement('div');
    searchWrap.className = 'hw-input-wrap has-leading-icon plugin-search-wrap';
    const leadIcon = document.createElement('span');
    leadIcon.className = 'hw-input-leading';
    leadIcon.appendChild(createIcon('search', { size: 13 }));
    const searchInput = document.createElement('input');
    searchInput.type = 'text';
    searchInput.className = 'hw-input';
    searchInput.placeholder = t('plugins.search_placeholder');
    searchInput.value = local.pluginSearch;

    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = `hw-input-clear${local.pluginSearch ? '' : ' is-hidden'}`;
    clearBtn.setAttribute('aria-label', t('plugins.search_clear'));
    clearBtn.appendChild(createIcon('x', { size: 13 }));
    clearBtn.addEventListener('click', () => {
      local.pluginSearch = '';
      searchInput.value = '';
      clearBtn.classList.add('is-hidden');
      renderPluginListOnly();
      searchInput.focus();
    });

    searchInput.addEventListener('input', () => {
      local.pluginSearch = searchInput.value;
      clearBtn.classList.toggle('is-hidden', !local.pluginSearch);
      renderPluginListOnly();
    });

    searchWrap.appendChild(leadIcon);
    searchWrap.appendChild(searchInput);
    searchWrap.appendChild(clearBtn);
    row1.appendChild(searchWrap);

    // 1-Click Presets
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
      for (const p of plugins) {
        if (p.matched_rule) updates[p.plugin_id] = 'rule';
        else if (p.is_orphan_data) updates[p.plugin_id] = 'exclude';
        else updates[p.plugin_id] = 'holdback';
      }
      const n = store.setPluginPoliciesBulk(updates);
      showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
    });
    presets.appendChild(btnRec);

    if (counts.orphan > 0) {
      const btnOrphan = document.createElement('button');
      btnOrphan.type = 'button';
      btnOrphan.className = 'hw-btn hw-btn-xs hw-btn-danger-outline';
      btnOrphan.appendChild(createIcon('trash', { size: 12 }));
      const orphTxt = document.createElement('span');
      orphTxt.textContent = t('plugins.preset.exclude_orphans', { n: counts.orphan });
      btnOrphan.appendChild(orphTxt);
      setTooltip(btnOrphan, {
        title: t('tip.orphan_plugin.title'),
        body: t('tip.orphan_plugin.body'),
        tone: 'danger',
      });
      btnOrphan.addEventListener('click', () => {
        const updates = {};
        for (const p of plugins) {
          if (p.is_orphan_data) updates[p.plugin_id] = 'exclude';
        }
        const n = store.setPluginPoliciesBulk(updates);
        showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
      });
      presets.appendChild(btnOrphan);
    }

    const btnHoldUnknown = document.createElement('button');
    btnHoldUnknown.type = 'button';
    btnHoldUnknown.className = 'hw-btn hw-btn-xs';
    btnHoldUnknown.textContent = t('plugins.preset.holdback_unknown');
    btnHoldUnknown.addEventListener('click', () => {
      const updates = {};
      for (const p of plugins) {
        if (!p.matched_rule && !p.is_orphan_data) updates[p.plugin_id] = 'holdback';
      }
      const n = store.setPluginPoliciesBulk(updates);
      showToast(n > 0 ? t('plugins.preset.applied', { n }) : t('plugins.preset.noop'), n > 0 ? 'ok' : 'info', 2600);
    });
    presets.appendChild(btnHoldUnknown);

    // Compact policy legend toggle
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
      const toneMap = { rule: 'tag-policy-rule', holdback: 'tag-policy-holdback', generic_scrub: 'tag-policy-scrub', exclude: 'tag-policy-exclude' };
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

    // Filter Pills Row
    const filterRow = document.createElement('div');
    filterRow.className = 'plugin-filters';
    PLUGIN_FILTERS.forEach((fKey) => {
      if (fKey === 'orphan' && counts.orphan === 0 && local.pluginFilter !== 'orphan') return;
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = `filter-pill${local.pluginFilter === fKey ? ' is-active' : ''}`;
      const lbl = document.createElement('span');
      lbl.textContent = t(`plugins.filter.${fKey}`);
      const cnt = document.createElement('span');
      cnt.className = 'filter-pill-count';
      cnt.textContent = String(counts[fKey] || 0);
      pill.appendChild(lbl);
      pill.appendChild(cnt);
      pill.addEventListener('click', () => {
        local.pluginFilter = fKey;
        filterRow.querySelectorAll('.filter-pill').forEach((b) => b.classList.remove('is-active'));
        pill.classList.add('is-active');
        renderPluginListOnly();
      });
      filterRow.appendChild(pill);
    });
    toolbar.appendChild(filterRow);
    block.appendChild(toolbar);

    // Dynamic host for Batch Action Bar + Plugin List Shell (re-rendered fast on search/filter/select)
    const listArea = document.createElement('div');
    listArea.className = 'plugin-mgr';
    block.appendChild(listArea);

    /** @type {Array<{ destroy?: () => void }>} */
    let rowWidgets = [];
    const cleanupRowWidgets = () => {
      for (const w of rowWidgets) {
        if (w && typeof w.destroy === 'function') w.destroy();
      }
      rowWidgets = [];
    };

    const getVisiblePlugins = () => {
      const q = local.pluginSearch.trim().toLowerCase();
      return sortedAll.filter((p) => {
        const eff = getEffectivePluginPolicy(p, policyMap, defaultUnknown);
        const bucket = classifyPluginBucket(p, eff);
        if (local.pluginFilter === 'excluded') {
          if (eff !== 'exclude') return false;
        } else if (local.pluginFilter !== 'all' && bucket !== local.pluginFilter) {
          return false;
        }
        if (!q) return true;
        const meta = resolvePluginMeta(p);
        const haystack = [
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
              Object.values(entry).forEach((v) => haystack.push(v));
            }
          });
        }
        return haystack.some((x) => String(x || '').toLowerCase().includes(q));
      });
    };

    const renderPluginListOnly = () => {
      cleanupRowWidgets();
      clearEl(listArea);

      const visible = getVisiblePlugins();
      const selectedCount = local.selectedPlugins.size;

      // Sticky Contextual Multi-Select Batch Action Bar
      if (selectedCount > 0) {
        const batchBar = document.createElement('div');
        batchBar.className = 'plugin-batch-bar';

        const left = document.createElement('div');
        left.className = 'plugin-batch-left';
        left.appendChild(createIcon('check-circle', { size: 14 }));
        const selSpan = document.createElement('span');
        selSpan.textContent = `${t('plugins.batch.selected', { n: selectedCount })} · ${t('plugins.batch.apply_prefix')}`;
        left.appendChild(selSpan);

        const acts = document.createElement('div');
        acts.className = 'plugin-batch-actions';

        const applyBulk = (targetPol) => {
          const selectedIds = Array.from(local.selectedPlugins);
          const updates = {};
          let skipped = 0;
          let applied = 0;
          for (const pid of selectedIds) {
            const pObj = plugins.find((x) => x.plugin_id === pid);
            if (!pObj) continue;
            if (targetPol === 'rule' && !pObj.matched_rule) {
              skipped += 1;
              continue;
            }
            updates[pid] = targetPol;
            applied += 1;
          }
          local.selectedPlugins.clear();
          const changed = store.setPluginPoliciesBulk(updates);
          if (changed === 0 && listArea.isConnected) {
            renderPluginListOnly();
          }
          if (targetPol === 'rule' && skipped > 0) {
            showToast(t('plugins.batch.rule_partial', { applied, skipped }), 'info', 3400);
          } else if (applied > 0) {
            showToast(t('plugins.batch.applied', { n: applied, policy: t(`policy.${targetPol}`) }), 'ok', 2600);
          }
        };

        const batchButtons = [
          { pol: 'holdback', label: t('policy.holdback_short'), cls: '' },
          { pol: 'generic_scrub', label: t('policy.generic_scrub_short'), cls: 'hw-btn-warn-outline' },
          { pol: 'exclude', label: t('policy.exclude_short'), cls: 'hw-btn-danger-outline' },
          { pol: 'rule', label: t('plugins.batch.restore_rule'), cls: 'hw-btn-ok-outline' },
        ];

        batchButtons.forEach(({ pol, label, cls }) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = `hw-btn hw-btn-micro ${cls}`.trim();
          b.textContent = label;
          setTooltip(b, buildPolicyTooltipConfig(pol));
          b.addEventListener('click', () => applyBulk(pol));
          acts.appendChild(b);
        });

        const clearSelBtn = document.createElement('button');
        clearSelBtn.type = 'button';
        clearSelBtn.className = 'hw-btn hw-btn-micro hw-btn-ghost';
        clearSelBtn.textContent = t('plugins.batch.clear');
        clearSelBtn.addEventListener('click', () => {
          local.selectedPlugins.clear();
          renderPluginListOnly();
        });
        acts.appendChild(clearSelBtn);

        batchBar.appendChild(left);
        batchBar.appendChild(acts);
        listArea.appendChild(batchBar);
      }

      // List Shell
      const shell = document.createElement('div');
      shell.className = 'plugin-list-shell';

      // Header with Select All Visible checkbox
      const listHead = document.createElement('div');
      listHead.className = 'plugin-list-head';

      const selAllLabel = document.createElement('label');
      selAllLabel.className = 'hw-check';
      const selAllCb = document.createElement('input');
      selAllCb.type = 'checkbox';
      const allVisSelected = visible.length > 0 && visible.every((p) => local.selectedPlugins.has(p.plugin_id));
      const someVisSelected = visible.some((p) => local.selectedPlugins.has(p.plugin_id));
      selAllCb.checked = allVisSelected;
      selAllCb.indeterminate = !allVisSelected && someVisSelected;
      selAllCb.disabled = visible.length === 0;
      selAllCb.addEventListener('change', () => {
        if (selAllCb.checked) {
          visible.forEach((p) => local.selectedPlugins.add(p.plugin_id));
        } else {
          visible.forEach((p) => local.selectedPlugins.delete(p.plugin_id));
        }
        renderPluginListOnly();
      });
      const selAllTxt = document.createElement('span');
      selAllTxt.textContent = t('plugins.batch.select_all', { n: visible.length });
      selAllLabel.appendChild(selAllCb);
      selAllLabel.appendChild(selAllTxt);

      const countMeta = document.createElement('span');
      countMeta.className = 'mono';
      countMeta.textContent = `${visible.length} / ${plugins.length}`;

      listHead.appendChild(selAllLabel);
      listHead.appendChild(countMeta);
      shell.appendChild(listHead);

      const listEl = document.createElement('div');
      listEl.className = 'plugin-list';

      if (!visible.length) {
        const empty = document.createElement('div');
        empty.className = 'empty-line';
        empty.style.padding = '16px 14px';
        empty.textContent = t('plugins.no_match');
        listEl.appendChild(empty);
      } else {
        visible.forEach((p) => {
          const pid = String(p.plugin_id);
          const effPolicy = getEffectivePluginPolicy(p, policyMap, defaultUnknown);
          const bucket = classifyPluginBucket(p, effPolicy);
          const meta = resolvePluginMeta(p);
          const dataInfo = formatDataPillSummary(p);
          const canExpand = !dataInfo.empty;
          const isExpanded = canExpand && local.expandedPlugins.has(pid);
          const isSelected = local.selectedPlugins.has(pid);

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
            renderPluginListOnly();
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
            dataPill.appendChild(createIcon('chevron-down', { size: 11 }));
          } else {
            dataPill = document.createElement('span');
            dataPill.className = 'plugin-data-pill is-empty';
            dataPill.textContent = dataInfo.text;
          }
          row.appendChild(dataPill);

          // Col 4: 4-Tier Tactile Segmented Pill (ZERO native <select>, rich hover tooltips!)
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
          rowWidgets.push(polSeg);
          polCell.appendChild(polSeg.element);
          row.appendChild(polCell);

          wrap.appendChild(row);

          // Smooth 0fr -> 1fr Expandable plugin_data File-List Drawer
          if (canExpand) {
            const drawer = document.createElement('div');
            drawer.className = 'plugin-data-drawer';
            const inner = document.createElement('div');
            inner.className = 'plugin-data-drawer-inner';
            const panel = document.createElement('div');
            panel.className = 'plugin-data-panel';

            const effLine = document.createElement('div');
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

          listEl.appendChild(wrap);
        });
      }

      shell.appendChild(listEl);
      listArea.appendChild(shell);
    };

    renderPluginListOnly();
    // Register cleanup hook for nested row widgets
    activeWidgets.push({ destroy: cleanupRowWidgets });

    return block;
  }

  function buildFolderAdapterPane(state) {
    const { draft, discovered } = state;
    const fl = draft.archive.folder;
    const disc = discovered.adapter === 'folder' ? discovered.data : null;

    const pane = document.createElement('div');
    pane.className = 'adapter-pane';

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
    srcInput.value = fl.source_dir || '';
    srcInput.addEventListener('input', () => {
      store.setDraftPath('archive.folder.source_dir', srcInput.value);
    });

    const btnScan = document.createElement('button');
    btnScan.type = 'button';
    btnScan.className = 'hw-btn hw-btn-sm';
    btnScan.disabled = discovered.loading;
    btnScan.appendChild(createIcon('search', { size: 13 }));
    const scanTxt = document.createElement('span');
    scanTxt.textContent = discovered.loading ? t('rules.discovering') : t('rules.btn_discover');
    btnScan.appendChild(scanTxt);
    btnScan.addEventListener('click', () => triggerDiscovery('folder', false));

    srcRow.appendChild(srcInput);
    srcRow.appendChild(btnScan);
    srcField.appendChild(srcRow);

    if (disc) {
      const meta = document.createElement('div');
      meta.className = 'discover-meta mono';
      meta.textContent = `${disc.source_dir || '--'} · ${formatBytes(disc.estimated_size_bytes)}`;
      srcField.appendChild(meta);
      const warnEl = buildDiscoveryWarnings(disc);
      if (warnEl) srcField.appendChild(warnEl);
    }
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
    swCb.checked = fl.respect_deadmanignore !== false;
    swCb.addEventListener('change', () => {
      store.setDraftPath('archive.folder.respect_deadmanignore', swCb.checked);
    });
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
    activeWidgets.push(piiSeg);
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
    excInput.value = (fl.exclude_globs || []).join(', ');
    excInput.addEventListener('change', () => {
      store.setDraftPath('archive.folder.exclude_globs', parseCsvList(excInput.value));
    });
    excField.appendChild(excLbl);
    excField.appendChild(excInput);
    grid2.appendChild(excField);

    pane.appendChild(grid2);
    return pane;
  }

  function buildDenylistBlock(state) {
    const denylist = state.draft.archive.custom_denylist || [];
    const block = document.createElement('div');
    block.className = 'sub-block';

    const title = document.createElement('div');
    title.className = 'sub-block-title';
    title.appendChild(createIcon('shield-alert', { size: 14 }));
    const txt = document.createElement('span');
    txt.textContent = t('rules.denylist_title');
    title.appendChild(txt);
    block.appendChild(title);

    block.appendChild(
      createChipRack(denylist, 'rules.denylist_empty', (idx) => {
        store.updateDraft((d) => {
          d.archive.custom_denylist.splice(idx, 1);
        });
      })
    );

    const addRow = document.createElement('div');
    addRow.className = 'inline-add-row';
    const input = document.createElement('input');
    input.type = 'text';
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

  /* ------------------------------------------------------------------------
     Master Render
     ------------------------------------------------------------------------ */

  function render() {
    // Preserve focus if user is actively typing inside a text input in this picker
    const activeEl = document.activeElement;
    const focusedInputId = (activeEl instanceof HTMLInputElement && root.contains(activeEl) && activeEl.id)
      ? activeEl.id
      : '';
    const selStart = focusedInputId && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;
    const selEnd = focusedInputId && typeof activeEl.selectionEnd === 'number' ? activeEl.selectionEnd : null;

    cleanupWidgets();
    clearEl(root);

    const state = store.getState();
    const { draft, discovered } = state;
    const adapter = draft.archive.adapter;

    root.appendChild(buildAdapterSwitch(draft));

    if (adapter === 'folder') {
      root.appendChild(buildFolderAdapterPane(state));
      if (!isCompact) root.appendChild(buildDenylistBlock(state));
    } else if (isCompact) {
      // Wizard Step 1: Compact 3-Subtab Bar (Groups | Private Chat | Plugins)
      const ab = draft.archive.astrbot;
      const disc = discovered.adapter === 'astrbot' ? discovered.data : null;
      const pluginCount = disc && Array.isArray(disc.plugins) ? disc.plugins.length : 0;
      const groupBadge = ab.whitelist_groups.length > 0 ? ab.whitelist_groups.length : null;
      const privBadge = ab.private_chat_policy === 'whitelist_only'
        ? ab.private_whitelist.length
        : ab.private_chat_policy === 'keep_all'
          ? t('plugins.filter.all')
          : null;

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
          { value: 'groups', label: t('scope.tab_groups'), icon: 'users', badge: groupBadge },
          { value: 'private', label: t('scope.tab_private'), icon: 'message-circle', badge: privBadge },
          { value: 'plugins', label: t('scope.tab_plugins'), icon: 'puzzle', badge: pluginCount || null },
        ],
        onChange(nextTab) {
          local.subtab = nextTab;
          if (nextTab === 'private' && ab.private_chat_policy === 'whitelist_only') {
            ensurePrivateChatsFetched();
          }
          render();
        },
      });
      activeWidgets.push(subSeg);
      subBar.appendChild(subSeg.element);
      root.appendChild(subBar);

      const panel = document.createElement('div');
      panel.className = 'scope-subtab-panel';
      if (local.subtab === 'groups') {
        panel.appendChild(buildAstrBotPathAndGroupsBlock(state));
      } else if (local.subtab === 'private') {
        panel.appendChild(buildPrivateChatBlock(state));
      } else {
        panel.appendChild(buildPluginManagerBlock(state));
      }
      root.appendChild(panel);
    } else {
      // Rules Tab: Full vertical composition (Data Dir & Groups -> Private Chat -> 4-Tier Plugins -> Denylist)
      root.appendChild(buildAstrBotPathAndGroupsBlock(state));
      root.appendChild(buildPrivateChatBlock(state));
      root.appendChild(buildPluginManagerBlock(state));
      root.appendChild(buildDenylistBlock(state));
    }

    // Restore focus seamlessly if an input inside was being typed into
    if (focusedInputId) {
      const nextInput = document.getElementById(focusedInputId);
      if (nextInput instanceof HTMLInputElement) {
        nextInput.focus();
        if (selStart !== null && selEnd !== null) {
          try {
            nextInput.setSelectionRange(selStart, selEnd);
          } catch (_err) {
            // ignore non-selectable input types
          }
        }
      }
    }
  }

  // Subscribe to shared store updates (zero desync between Rules & Wizard!)
  const unsub = store.subscribe(() => {
    render();
  }, ['bootstrap', 'draft', 'discovery']);

  render();

  return {
    render,
    setSubtab(tab) {
      if (['groups', 'private', 'plugins'].includes(tab)) {
        local.subtab = tab;
        render();
      }
    },
    destroy() {
      unsub();
      cleanupWidgets();
      clearEl(root);
    },
  };
}
