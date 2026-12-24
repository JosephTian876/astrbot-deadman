/**
 * AstrBot Deadman · Post-Release IM Target Modal Component (`#modal-im-target`)
 *
 * Dual-engine (AstrBot OpenAPI 18-platform + OneBot v11 HTTP native QQ @mentions),
 * Group / Private DM zero-typing Quick-Pick with lazy private discovery & ID masking,
 * OneBot live `/get_login_info` probe & group/friend/member fetchers,
 * single-pass allowlist template preview with active @mention pills, and
 * 100% pure DOM APIs (no raw HTML injection, custom sliding segmented controls).
 */

import * as api from '../api.js';
import * as store from '../store.js';
import { t, getLang, onLangChange } from '../i18n.js';
import { createIcon, mountIcon } from '../icons.js';
import { createSegmented } from '../ui/segmented.js';
import { setDrawerOpen } from '../ui/drawer.js';
import { setTooltip } from '../ui/tooltip.js';
import { openModal, closeModal, isModalOpen } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import {
  clearEl,
  maskUrlDisplay,
  wirePasswordToggle,
  refreshPasswordToggles,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const DEFAULT_MAX_CUSTOM_MSG_LEN = 2000;

function getCustomMsgMaxLen() {
  const ta = $('im-custom-message');
  const attrMax = ta && Number.isFinite(Number(ta.maxLength)) && Number(ta.maxLength) > 0
    ? Number(ta.maxLength)
    : DEFAULT_MAX_CUSTOM_MSG_LEN;
  return attrMax;
}
const NATIVE_TEXT_MENTION_PLATFORMS = new Set(['discord', 'slack', 'telegram']);
const PLACEHOLDER_CHIPS = [
  { token: '{repo_url}', labelKey: 'im_farewell.ph_repo_url' },
  { token: '{restore_guide_url}', labelKey: 'im_farewell.ph_restore_guide_url' },
  { token: '{sealed_note}', labelKey: 'im_farewell.ph_sealed_note' },
  { token: '{bot_name}', labelKey: 'im_farewell.ph_bot_name' },
];

const _callbacks = {
  onSave: null,
  onTest: null,
};

const _state = {
  initialized: false,
  editIndex: -1,
  editId: '',
  existingTokenSecretKey: '',
  existingHasToken: false,
  existingTimeoutSeconds: 20,
  existingBypassProxy: true,

  kind: 'group', // 'group' | 'private'
  engine: 'astrbot_openapi', // 'astrbot_openapi' | 'onebot_v11'

  rememberedUmo: '',
  rememberedTargetId: '',
  rememberedPlatformId: '',
  rememberedPlatformType: '',
  autoLabelValue: '',

  mentionUsers: [],
  revealPrivateIds: false,
  showInactiveGroups: false,
  quickPickQuery: '',
  loadingPrivateDiscovery: false,

  onebotGroups: [],
  onebotFriends: [],
  fetchedMembers: [],

  kindSeg: null,
  engineSeg: null,
};

/* ==========================================================================
   Pure Helpers (ID Masking, UMO Parsing, Single-Pass Template Preview)
   ========================================================================== */

function maskNumericId(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (s.length <= 2) return '*'.repeat(s.length);
  if (s.length <= 4) return `${s[0]}***${s.slice(-1)}`;
  return `${s.slice(0, 2)}***${s.slice(-2)}`;
}

function parseUmoParts(umo) {
  const clean = String(umo || '').trim();
  if (!clean) return { platformId: '', msgType: '', sessionId: '' };
  const parts = clean.split(':');
  if (parts.length < 3) return { platformId: '', msgType: '', sessionId: clean };
  return {
    platformId: parts[0].trim(),
    msgType: parts[1].trim(),
    sessionId: parts.slice(2).join(':').trim(),
  };
}

function inferPlatformType(platformId, umo) {
  const pid = String(platformId || '').trim().toLowerCase();
  const disc = store.getState().discovered.data;
  if (disc && Array.isArray(disc.groups)) {
    const match = disc.groups.find((g) => {
      if (umo && g.umo && String(g.umo).toLowerCase() === String(umo).toLowerCase()) return true;
      if (pid && String(g.platform_id || '').toLowerCase() === pid && g.platform_type) return true;
      return false;
    });
    if (match && match.platform_type) return String(match.platform_type).trim().toLowerCase();
  }
  const probe = `${pid} ${String(umo || '').toLowerCase()}`;
  if (probe.includes('discord')) return 'discord';
  if (probe.includes('slack')) return 'slack';
  if (probe.includes('telegram')) return 'telegram';
  if (probe.includes('wecom')) return 'wecom';
  if (probe.includes('feishu') || probe.includes('lark')) return 'lark';
  if (probe.includes('dingtalk')) return 'dingtalk';
  if (probe.includes('aiocqhttp') || probe.includes('onebot') || probe.includes('qq')) return 'aiocqhttp';
  return '';
}

function makeImTokenSecretKey(label, targetId) {
  const rawSlug = `${label || 'onebot'}_${targetId || 'target'}`.toLowerCase();
  const slug = rawSlug.replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 28) || 'target';
  const rand = Math.random().toString(36).slice(2, 8);
  return `im_token_pr_${slug}_${Date.now().toString(36)}${rand}`;
}

function isValidImTokenKey(key) {
  return typeof key === 'string' && key.startsWith('im_token_') && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(key);
}

function getEffectiveEndpointUrl() {
  if (_state.engine === 'onebot_v11') {
    return ($('im-onebot-url')?.value || '').trim();
  }
  const overrideUrl = ($('im-astrbot-override-url')?.value || '').trim();
  if (overrideUrl) return overrideUrl;
  return String(store.getState().draft?.notifications?.astrbot_im?.api_url || '').trim();
}

function renderSinglePassTemplate(template, vars) {
  return String(template || '').replace(/\{([a-z_]+)\}/g, (match, key) => (
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match
  ));
}

function buildPreviewVars() {
  const st = store.getState();
  const slug = String(st.repo?.slug || st.draft?.github?.repo || '').trim();
  const repoUrl = slug ? `https://github.com/${slug}` : 'https://github.com/owner/private-vault';
  const releaseUrl = `${repoUrl}/releases`;
  const restoreGuideUrl = `${repoUrl}/blob/main/RESTORE-GUIDE.md`;
  const botName = String(st.draft?.profile?.bot_name || st.bootstrap?.profile?.bot_name || 'My Companion').trim();

  const rawNote = String(st.messageDraft || st.message?.text || '').trim();
  let sealedNote = rawNote;
  if (!sealedNote) {
    sealedNote = t('im_farewell.preview_empty_note');
  } else if (sealedNote.length > 120) {
    sealedNote = `${sealedNote.slice(0, 120).trimEnd()}…`;
  }

  const now = new Date();
  const releasedAt = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}-${String(now.getUTCDate()).padStart(2, '0')} ${String(now.getUTCHours()).padStart(2, '0')}:${String(now.getUTCMinutes()).padStart(2, '0')} UTC`;

  return {
    repo_url: repoUrl,
    release_url: releaseUrl,
    restore_guide_url: restoreGuideUrl,
    sealed_note: sealedNote,
    bot_name: botName,
    released_at: releasedAt,
  };
}

function parseMentionTokens(raw) {
  const parts = String(raw || '')
    .split(/[\s,，;；\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  for (const part of parts) {
    const normalized = _state.engine === 'onebot_v11' ? part.replace(/^@+/, '') : part;
    if (normalized) out.push(normalized);
  }
  return out;
}

/* ==========================================================================
   Reachability Pill Renderer
   ========================================================================== */

function updateReachabilityPill(pillEl, url, { allowBlankAsLocal = false } = {}) {
  if (!pillEl) return;
  clearEl(pillEl);

  const cleaned = String(url || '').trim();
  let cls;
  if (!cleaned) {
    cls = allowBlankAsLocal ? 'local_only' : 'invalid';
  } else {
    cls = store.classifyEndpointReachability(cleaned);
  }

  let iconName = 'laptop';
  let tagClass = 'tag-warn';
  let textKey = 'im_farewell.reach_local';
  let tipPrefix = 'tip.reachability_local';
  let tone = 'warn';

  if (cls === 'public_https') {
    iconName = 'cloud';
    tagClass = 'tag-ok';
    textKey = 'im_farewell.reach_cloud';
    tipPrefix = 'tip.reachability_cloud';
    tone = 'ok';
  } else if (cls === 'public_http') {
    iconName = 'alert-triangle';
    tagClass = 'tag-warn';
    textKey = 'im_farewell.reach_http';
    tipPrefix = 'tip.reachability_http';
    tone = 'warn';
  } else if (cls === 'invalid') {
    iconName = 'alert-triangle';
    tagClass = 'tag-danger';
    textKey = 'im_farewell.reach_invalid';
    tipPrefix = 'tip.reachability_local';
    tone = 'danger';
  }

  pillEl.className = `tag ${tagClass} reach-pill mono`;
  pillEl.appendChild(createIcon(iconName, { size: 11 }));
  const lbl = document.createElement('span');
  lbl.textContent = t(textKey);
  pillEl.appendChild(lbl);

  setTooltip(pillEl, {
    title: t(`${tipPrefix}.title`),
    body: t(`${tipPrefix}.body`),
    tone,
  });
}

function syncReachabilityPills() {
  const inheritedUrl = String(store.getState().draft?.notifications?.astrbot_im?.api_url || '').trim();
  const astrbotOverride = ($('im-astrbot-override-url')?.value || '').trim();
  const astrbotEffective = astrbotOverride || inheritedUrl;

  const inheritedEl = $('im-astrbot-inherited');
  if (inheritedEl) {
    inheritedEl.textContent = inheritedUrl
      ? t('im_farewell.astrbot_inherited', { url: maskUrlDisplay(inheritedUrl) })
      : t('im_farewell.astrbot_inherited_unset');
  }

  updateReachabilityPill($('im-astrbot-reach-pill'), astrbotEffective, { allowBlankAsLocal: true });

  const onebotUrl = ($('im-onebot-url')?.value || '').trim();
  updateReachabilityPill($('im-onebot-reach-pill'), onebotUrl, { allowBlankAsLocal: !onebotUrl });
}

/* ==========================================================================
   Segmented Controls (Kind & Engine)
   ========================================================================== */

function mountSegmentedControls() {
  const kindMount = $('im-kind-seg');
  if (kindMount) {
    if (_state.kindSeg) {
      _state.kindSeg.destroy();
      _state.kindSeg = null;
    }
    clearEl(kindMount);
    _state.kindSeg = createSegmented({
      value: _state.kind,
      ariaLabel: t('im_farewell.field_kind'),
      size: 'sm',
      fullWidth: true,
      equalWidth: true,
      options: [
        { value: 'group', label: t('im_farewell.kind_group_full'), icon: 'users' },
        { value: 'private', label: t('im_farewell.kind_private_full'), icon: 'message-circle' },
      ],
      onChange(val) {
        _state.kind = val === 'private' ? 'private' : 'group';
        _state.quickPickQuery = '';
        const searchEl = $('im-quickpick-search');
        if (searchEl) searchEl.value = '';
        _state.fetchedMembers = [];
        syncKindAndEngineUI();
        if (_state.kind === 'private') {
          ensurePrivateDiscoveryLoaded();
        }
      },
    });
    kindMount.appendChild(_state.kindSeg.element);
  }

  const engineMount = $('im-engine-seg');
  if (engineMount) {
    if (_state.engineSeg) {
      _state.engineSeg.destroy();
      _state.engineSeg = null;
    }
    clearEl(engineMount);
    _state.engineSeg = createSegmented({
      value: _state.engine,
      ariaLabel: t('im_farewell.field_engine'),
      size: 'sm',
      fullWidth: true,
      equalWidth: true,
      options: [
        {
          value: 'astrbot_openapi',
          label: t('im_farewell.engine_astrbot_full'),
          badge: t('im_farewell.engine_astrbot_badge'),
        },
        {
          value: 'onebot_v11',
          label: t('im_farewell.engine_onebot_full'),
          badge: t('im_farewell.engine_onebot_badge'),
          tooltipTitle: t('tip.onebot_http.title'),
          tooltipBody: t('tip.onebot_http.body'),
        },
      ],
      onChange(val) {
        _state.engine = val === 'onebot_v11' ? 'onebot_v11' : 'astrbot_openapi';
        syncKindAndEngineUI();
      },
    });
    engineMount.appendChild(_state.engineSeg.element);
  }
}

/* ==========================================================================
   Lazy Private Chat Discovery & Quick-Pick Selector
   ========================================================================== */

async function ensurePrivateDiscoveryLoaded() {
  const st = store.getState();
  if (!st.online || _state.loadingPrivateDiscovery) return;
  if (st.discovered.includePrivate || (Array.isArray(st.privateChats) && st.privateChats.length > 0)) {
    return;
  }
  _state.loadingPrivateDiscovery = true;
  renderQuickPick();
  try {
    const dataDir = st.draft?.archive?.astrbot?.data_dir || '';
    await store.runDiscovery('astrbot', { path: dataDir, includePrivate: true });
  } catch (_err) {
    // non-fatal; user can still type ID/UMO manually or fetch from OneBot
  } finally {
    _state.loadingPrivateDiscovery = false;
    if (isModalOpen('modal-im-target')) {
      renderQuickPick();
    }
  }
}

function getQuickPickItems() {
  const st = store.getState();
  const items = [];
  const seenKey = new Set();

  if (_state.kind === 'group') {
    // Prefer OneBot fetched groups first when in OneBot engine and fetched
    if (_state.engine === 'onebot_v11' && Array.isArray(_state.onebotGroups) && _state.onebotGroups.length > 0) {
      for (const g of _state.onebotGroups) {
        const gid = String(g.group_id ?? '').trim();
        if (!gid) continue;
        const key = `ob:${gid}`;
        if (seenKey.has(key)) continue;
        seenKey.add(key);
        items.push({
          key,
          source: 'onebot',
          label: String(g.group_name || g.display_name || gid).trim(),
          groupId: gid,
          umo: `aiocqhttp:GroupMessage:${gid}`,
          platformId: 'aiocqhttp',
          platformType: 'aiocqhttp',
          memberCount: Number(g.member_count || 0),
          active: true,
          isOwner: false,
        });
      }
    }

    const discGroups = Array.isArray(st.discovered?.data?.groups) ? st.discovered.data.groups : [];
    for (const g of discGroups) {
      const gid = String(g.group_id || '').trim();
      const pid = String(g.platform_id || '').trim();
      const umo = String(g.umo || (pid && gid ? `${pid}:GroupMessage:${gid}` : '')).trim();
      if (!gid && !umo) continue;
      // Avoid duplicating a group already listed from OneBot when IDs match
      if (_state.engine === 'onebot_v11' && gid && seenKey.has(`ob:${gid}`)) continue;
      const key = `ab:${umo || gid}`;
      if (seenKey.has(key)) continue;
      seenKey.add(key);

      const isActive = g.platform_enabled !== false && (Number(g.message_count || 0) > 0 || Number(g.conversation_count || 0) > 0 || g.whitelisted === true);
      items.push({
        key,
        source: 'astrbot',
        label: String(g.display_name || gid || umo).trim(),
        groupId: gid,
        umo,
        platformId: pid,
        platformType: String(g.platform_type || '').trim().toLowerCase(),
        msgCount: Number(g.message_count || 0),
        active: isActive,
        isOwner: false,
      });
    }
  } else {
    // Private DM targets
    if (_state.engine === 'onebot_v11' && Array.isArray(_state.onebotFriends) && _state.onebotFriends.length > 0) {
      for (const f of _state.onebotFriends) {
        const uid = String(f.user_id ?? '').trim();
        if (!uid) continue;
        const key = `ob:${uid}`;
        if (seenKey.has(key)) continue;
        seenKey.add(key);
        const name = String(f.remark || f.nickname || uid).trim();
        items.push({
          key,
          source: 'onebot',
          label: name,
          sessionId: uid,
          maskedId: String(f.masked_user_id || f.masked_id || maskNumericId(uid)),
          umo: `aiocqhttp:FriendMessage:${uid}`,
          platformId: 'aiocqhttp',
          platformType: 'aiocqhttp',
          active: true,
          isOwner: false,
        });
      }
    }

    const privChats = Array.isArray(st.privateChats) && st.privateChats.length > 0
      ? st.privateChats
      : (Array.isArray(st.discovered?.data?.private_chats) ? st.discovered.data.private_chats : []);

    for (const c of privChats) {
      // Strictly filter out webchat rows (cannot receive proactive IM pushes!)
      if (c.is_webchat === true) continue;
      const pid = String(c.platform_id || '').trim();
      if (pid.toLowerCase() === 'webchat') continue;
      const sid = String(c.session_id || '').trim();
      const umo = String(c.umo || (pid && sid ? `${pid}:FriendMessage:${sid}` : '')).trim();
      if (!sid && !umo) continue;
      if (_state.engine === 'onebot_v11' && sid && seenKey.has(`ob:${sid}`)) continue;
      const key = `ab:${umo || sid}`;
      if (seenKey.has(key)) continue;
      seenKey.add(key);

      items.push({
        key,
        source: 'astrbot',
        label: String(c.display_name || c.masked_id || sid).trim(),
        sessionId: sid,
        maskedId: String(c.masked_id || maskNumericId(sid)),
        umo,
        platformId: pid,
        platformType: inferPlatformType(pid, umo),
        active: true,
        isOwner: Boolean(c.is_owner),
      });
    }
  }

  return items;
}

function isQuickPickSelected(item) {
  const curUmo = ($('im-target-umo')?.value || _state.rememberedUmo || '').trim().toLowerCase();
  const curId = ($('im-target-id')?.value || _state.rememberedTargetId || '').trim().toLowerCase();
  const itemId = String(item.groupId || item.sessionId || '').trim().toLowerCase();
  const itemUmo = String(item.umo || '').trim().toLowerCase();

  if (_state.engine === 'onebot_v11') {
    return Boolean(curId && itemId && curId === itemId);
  }
  if (curUmo && itemUmo && curUmo === itemUmo) return true;
  if (curId && itemId && curId === itemId) return true;
  return false;
}

function applyQuickPickSelection(item) {
  const itemId = String(item.groupId || item.sessionId || '').trim();
  const itemUmo = String(item.umo || '').trim();
  _state.rememberedTargetId = itemId;
  _state.rememberedUmo = itemUmo;
  _state.rememberedPlatformId = item.platformId || '';
  _state.rememberedPlatformType = item.platformType || inferPlatformType(item.platformId, itemUmo);

  const umoInput = $('im-target-umo');
  if (umoInput) umoInput.value = itemUmo;
  const idInput = $('im-target-id');
  if (idInput) idInput.value = itemId;

  const labelInput = $('im-label');
  if (labelInput) {
    const curLabel = labelInput.value.trim();
    if (!curLabel || curLabel === _state.autoLabelValue) {
      labelInput.value = item.label || itemId;
      _state.autoLabelValue = labelInput.value;
    }
  }

  _state.fetchedMembers = [];
  renderMemberSuggestions();
  renderQuickPick();
  syncMentionsUI();
  renderLivePreview();
}

function syncMaskToggleBtn() {
  const btn = $('btn-im-mask-toggle');
  if (!btn) return;
  const isPrivate = _state.kind === 'private';
  btn.classList.toggle('is-hidden', !isPrivate);
  if (!isPrivate) return;
  const revealed = _state.revealPrivateIds;
  const lbl = t(revealed ? 'private.hide_id' : 'private.reveal_id');
  btn.setAttribute('aria-label', lbl);
  btn.setAttribute('aria-pressed', revealed ? 'true' : 'false');
  setTooltip(btn, { body: lbl });
  const iconSlot = btn.querySelector('[data-icon]');
  const labelSlot = btn.querySelector('[data-i18n]') || btn.querySelector('span:not([data-icon])');
  if (iconSlot) {
    mountIcon(iconSlot, revealed ? 'eye-off' : 'eye', { size: 11 });
    if (labelSlot) labelSlot.textContent = lbl;
  } else {
    mountIcon(btn, revealed ? 'eye-off' : 'eye', { size: 13 });
  }
}

function renderQuickPick() {
  const listEl = $('im-quickpick-list');
  const searchEl = $('im-quickpick-search');
  const searchWrap = searchEl ? (searchEl.closest('.hw-input-wrap') || searchEl) : null;
  if (!listEl) return;

  syncMaskToggleBtn();

  if (searchEl) {
    searchEl.placeholder = t(
      _state.kind === 'group' ? 'im_farewell.quickpick_search_group' : 'im_farewell.quickpick_search_private'
    );
  }

  clearEl(listEl);

  const st = store.getState();
  if (_state.loadingPrivateDiscovery || (st.discovered.loading && _state.kind === 'private' && !st.privateChats.length)) {
    const loading = document.createElement('div');
    loading.className = 'empty-line mono im-quickpick-empty';
    loading.textContent = t('im_farewell.quickpick_loading');
    listEl.appendChild(loading);
    if (searchWrap) searchWrap.classList.add('is-hidden');
    return;
  }

  const allItems = getQuickPickItems();
  if (searchWrap) {
    searchWrap.classList.toggle('is-hidden', allItems.length <= 4);
  }

  const q = _state.quickPickQuery.trim().toLowerCase();
  const filtered = q
    ? allItems.filter((it) => {
      const idStr = String(it.groupId || it.sessionId || '').toLowerCase();
      const maskStr = String(it.maskedId || '').toLowerCase();
      return (
        it.label.toLowerCase().includes(q)
        || idStr.includes(q)
        || maskStr.includes(q)
        || String(it.platformId || '').toLowerCase().includes(q)
      );
    })
    : allItems;

  if (!filtered.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-line mono im-quickpick-empty';
    empty.textContent = t(
      _state.kind === 'group' ? 'im_farewell.quickpick_empty_group' : 'im_farewell.quickpick_empty_private'
    );
    listEl.appendChild(empty);
    return;
  }

  const activeItems = _state.kind === 'group' ? filtered.filter((it) => it.active) : filtered;
  const inactiveItems = _state.kind === 'group' ? filtered.filter((it) => !it.active) : [];

  const renderCard = (item) => {
    const selected = isQuickPickSelected(item);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `im-quickpick-item${selected ? ' is-selected' : ''}${!item.active ? ' is-inactive' : ''}`;
    btn.setAttribute('role', 'radio');
    btn.setAttribute('aria-checked', selected ? 'true' : 'false');

    const dot = document.createElement('span');
    dot.className = `led ${selected ? 'led-ok' : 'led-idle'}`;
    dot.setAttribute('aria-hidden', 'true');
    btn.appendChild(dot);

    const main = document.createElement('div');
    main.className = 'im-quickpick-main';

    const topRow = document.createElement('div');
    topRow.className = 'im-quickpick-top';

    const nameEl = document.createElement('span');
    nameEl.className = 'im-quickpick-name';
    nameEl.textContent = item.label || item.groupId || item.sessionId || '--';
    topRow.appendChild(nameEl);

    if (item.isOwner) {
      const ownerTag = document.createElement('span');
      ownerTag.className = 'tag tag-ok mono';
      ownerTag.textContent = t('im_farewell.quickpick_owner_badge');
      topRow.appendChild(ownerTag);
    }

    if (item.source === 'onebot') {
      const obTag = document.createElement('span');
      obTag.className = 'tag tag-info mono';
      obTag.textContent = 'OneBot';
      topRow.appendChild(obTag);
    }

    const subRow = document.createElement('div');
    subRow.className = 'im-quickpick-sub mono';
    const rawId = item.groupId || item.sessionId || '';
    const displayId = _state.kind === 'private' && !_state.revealPrivateIds
      ? (item.maskedId || maskNumericId(rawId))
      : rawId;
    const parts = [];
    if (item.platformId) parts.push(item.platformId);
    if (displayId) parts.push(displayId);
    if (item.memberCount > 0) parts.push(`${item.memberCount}`);
    subRow.textContent = parts.join(' · ');

    main.appendChild(topRow);
    main.appendChild(subRow);
    btn.appendChild(main);

    btn.addEventListener('click', () => applyQuickPickSelection(item));
    return btn;
  };

  activeItems.forEach((it) => listEl.appendChild(renderCard(it)));

  if (inactiveItems.length > 0) {
    if (_state.showInactiveGroups || activeItems.length === 0 || q) {
      inactiveItems.forEach((it) => listEl.appendChild(renderCard(it)));
    } else {
      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = 'inactive-drawer-toggle mt-6';
      toggleBtn.appendChild(createIcon('chevron-right', { size: 12 }));
      const lbl = document.createElement('span');
      lbl.textContent = t('im_farewell.quickpick_inactive_toggle', { n: inactiveItems.length });
      toggleBtn.appendChild(lbl);
      toggleBtn.addEventListener('click', () => {
        _state.showInactiveGroups = true;
        renderQuickPick();
      });
      listEl.appendChild(toggleBtn);
    }
  }
}

/* ==========================================================================
   Group @Mentions Chips & Member Suggestions
   ========================================================================== */

function renderMentionChips() {
  const host = $('im-mention-chips');
  if (!host) return;
  clearEl(host);

  if (!_state.mentionUsers.length) {
    const empty = document.createElement('span');
    empty.className = 'empty-line mono';
    empty.textContent = t('im_farewell.mention_users_empty');
    host.appendChild(empty);
    return;
  }

  _state.mentionUsers.forEach((uid, idx) => {
    const chip = document.createElement('span');
    chip.className = 'group-chip mono';
    const lbl = document.createElement('span');
    lbl.textContent = uid.startsWith('@') ? uid : `@${uid}`;
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'chip-del';
    del.setAttribute('aria-label', `${t('common.delete')} ${uid}`);
    del.appendChild(createIcon('x', { size: 12 }));
    del.addEventListener('click', () => {
      _state.mentionUsers.splice(idx, 1);
      renderMentionChips();
      renderMemberSuggestions();
      renderLivePreview();
    });
    chip.appendChild(lbl);
    chip.appendChild(del);
    host.appendChild(chip);
  });
}

function addMentionUsersFromInput() {
  const inp = $('im-mention-user-input');
  if (!inp) return;
  const tokens = parseMentionTokens(inp.value);
  if (!tokens.length) return;
  let changed = false;
  for (const tk of tokens) {
    if (!_state.mentionUsers.includes(tk)) {
      _state.mentionUsers.push(tk);
      changed = true;
    }
  }
  inp.value = '';
  if (changed) {
    renderMentionChips();
    renderMemberSuggestions();
    renderLivePreview();
  }
}

function renderMemberSuggestions() {
  const host = $('im-member-suggestions');
  if (!host) return;
  clearEl(host);

  if (!Array.isArray(_state.fetchedMembers) || !_state.fetchedMembers.length) {
    host.classList.add('is-hidden');
    return;
  }
  host.classList.remove('is-hidden');

  const caption = document.createElement('div');
  caption.className = 'field-help im-member-caption';
  caption.textContent = t('im_farewell.members_loaded');
  host.appendChild(caption);

  const rack = document.createElement('div');
  rack.className = 'im-member-chip-list';

  _state.fetchedMembers.slice(0, 40).forEach((m) => {
    const uid = String(m.user_id || m.sender_id || '').trim();
    if (!uid) return;
    const displayName = String(m.card || m.nickname || m.sender_name || uid).trim();
    const masked = String(m.masked_user_id || m.masked_id || maskNumericId(uid));
    const selected = _state.mentionUsers.includes(uid);

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `hw-btn hw-btn-micro im-member-chip${selected ? ' is-selected' : ''}`;
    btn.setAttribute('aria-pressed', selected ? 'true' : 'false');

    const nameSpan = document.createElement('span');
    nameSpan.textContent = displayName;
    const idSpan = document.createElement('span');
    idSpan.className = 'mono im-member-id';
    idSpan.textContent = `(${masked})`;

    btn.appendChild(nameSpan);
    btn.appendChild(idSpan);
    btn.addEventListener('click', () => {
      const pos = _state.mentionUsers.indexOf(uid);
      if (pos >= 0) _state.mentionUsers.splice(pos, 1);
      else _state.mentionUsers.push(uid);
      renderMentionChips();
      renderMemberSuggestions();
      renderLivePreview();
    });
    rack.appendChild(btn);
  });

  host.appendChild(rack);
}

function syncMentionsUI() {
  const drawer = $('im-mentions-drawer');
  const isGroup = _state.kind === 'group';
  setDrawerOpen(drawer, isGroup);

  const astrbotNote = $('im-mentions-astrbot-note');
  const switchBtn = $('btn-switch-to-onebot');
  const onebotControls = $('im-mentions-onebot-controls');

  const curUmo = ($('im-target-umo')?.value || _state.rememberedUmo || '').trim();
  const umoParts = parseUmoParts(curUmo);
  const platformType = _state.rememberedPlatformType || inferPlatformType(umoParts.platformId, curUmo);
  const isNativeTextPlatform = NATIVE_TEXT_MENTION_PLATFORMS.has(platformType);
  const isOneBot = _state.engine === 'onebot_v11';

  if (astrbotNote) {
    astrbotNote.classList.toggle('is-hidden', isOneBot);
    const noteTextEl = astrbotNote.querySelector('[data-i18n="im_farewell.astrbot_at_note"]')
      || astrbotNote.querySelector('.aead-callout-copy span:not([data-icon])')
      || astrbotNote.querySelector('.im-mentions-note-text')
      || astrbotNote.querySelector('p');
    if (noteTextEl) {
      noteTextEl.textContent = isNativeTextPlatform
        ? t('im_farewell.mentions_astrbot_native_note', { platform: platformType.toUpperCase() })
        : t('im_farewell.astrbot_at_note');
    }
  }

  if (switchBtn) {
    switchBtn.classList.toggle('is-hidden', isOneBot || isNativeTextPlatform);
  }

  if (onebotControls) {
    onebotControls.classList.toggle('is-hidden', !isOneBot && !isNativeTextPlatform);
  }

  // Subtle WeCom proactive push note when UMO targets WeCom
  const umoWrap = $('im-target-umo-wrap');
  if (umoWrap) {
    let wecomHint = umoWrap.querySelector('.im-wecom-note');
    const isWecom = _state.engine === 'astrbot_openapi' && platformType === 'wecom';
    if (isWecom) {
      if (!wecomHint) {
        wecomHint = document.createElement('p');
        wecomHint.className = 'field-help im-wecom-note';
        umoWrap.appendChild(wecomHint);
      }
      wecomHint.textContent = t('im_farewell.wecom_hint');
      wecomHint.classList.remove('is-hidden');
    } else if (wecomHint) {
      wecomHint.classList.add('is-hidden');
    }
  }
}

/* ==========================================================================
   Placeholder Chips & Live Rendered Preview
   ========================================================================== */

function insertTextAtCursor(textareaEl, snippet) {
  if (!textareaEl) return;
  const maxLen = getCustomMsgMaxLen();
  const val = textareaEl.value || '';
  const start = typeof textareaEl.selectionStart === 'number' ? textareaEl.selectionStart : val.length;
  const end = typeof textareaEl.selectionEnd === 'number' ? textareaEl.selectionEnd : val.length;
  const next = `${val.slice(0, start)}${snippet}${val.slice(end)}`;
  if (next.length > maxLen) {
    textareaEl.value = next.slice(0, maxLen);
  } else {
    textareaEl.value = next;
  }
  const cursor = Math.min(textareaEl.value.length, start + snippet.length);
  textareaEl.focus();
  try {
    textareaEl.setSelectionRange(cursor, cursor);
  } catch (_err) {
    // ignore selection range errors on unfocused element
  }
  syncMsgCounter();
  renderLivePreview();
}

function renderPlaceholderChips() {
  const host = $('im-placeholder-chips');
  if (!host) return;
  clearEl(host);

  PLACEHOLDER_CHIPS.forEach((ph) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'hw-btn hw-btn-micro mono placeholder-chip';
    const codeSpan = document.createElement('span');
    codeSpan.className = 'placeholder-chip-var';
    codeSpan.textContent = ph.token;
    const lblSpan = document.createElement('span');
    lblSpan.className = 'placeholder-chip-lbl';
    lblSpan.textContent = t(ph.labelKey);
    btn.appendChild(codeSpan);
    btn.appendChild(lblSpan);
    btn.addEventListener('click', () => {
      insertTextAtCursor($('im-custom-message'), ph.token);
    });
    host.appendChild(btn);
  });
}

function syncMsgCounter() {
  const ta = $('im-custom-message');
  const counter = $('im-msg-counter');
  if (!counter) return;
  const len = ta ? ta.value.length : 0;
  counter.textContent = `${len} / ${getCustomMsgMaxLen()}`;
}

function renderLivePreview() {
  const box = $('im-live-preview');
  if (!box) return;
  clearEl(box);

  const bar = document.createElement('div');
  bar.className = 'im-preview-bar mono';
  const barTitle = document.createElement('span');
  barTitle.textContent = t('im_farewell.preview_bar');
  const barTag = document.createElement('span');
  barTag.className = 'tag tag-neutral mono';
  const kindLbl = t(_state.kind === 'group' ? 'im_farewell.kind_group' : 'im_farewell.kind_private');
  const engLbl = t(_state.engine === 'onebot_v11' ? 'im_farewell.engine_onebot' : 'im_farewell.engine_astrbot');
  barTag.textContent = `${kindLbl} · ${engLbl}`;
  bar.appendChild(barTitle);
  bar.appendChild(barTag);
  box.appendChild(bar);

  const inner = document.createElement('div');
  inner.className = 'im-preview-content';

  const curUmo = ($('im-target-umo')?.value || _state.rememberedUmo || '').trim();
  const platformType = _state.rememberedPlatformType || inferPlatformType(parseUmoParts(curUmo).platformId, curUmo);
  const mentionsSupported = _state.kind === 'group' && (
    _state.engine === 'onebot_v11' || NATIVE_TEXT_MENTION_PLATFORMS.has(platformType)
  );
  const mentionAll = mentionsSupported && Boolean($('im-mention-all')?.checked);
  const mentionUsers = mentionsSupported ? _state.mentionUsers : [];

  if (mentionAll || mentionUsers.length > 0) {
    const pillRow = document.createElement('div');
    pillRow.className = 'im-preview-mentions';
    if (mentionAll) {
      const allPill = document.createElement('span');
      allPill.className = 'im-mention-pill is-all mono';
      allPill.appendChild(createIcon('at-sign', { size: 11 }));
      const txt = document.createElement('span');
      txt.textContent = t('im_farewell.badge_mention_all').replace(/^@/, '');
      allPill.appendChild(txt);
      pillRow.appendChild(allPill);
    }
    mentionUsers.forEach((uid) => {
      const uPill = document.createElement('span');
      uPill.className = 'im-mention-pill is-user mono';
      uPill.textContent = uid.startsWith('@') ? uid : `@${uid}`;
      pillRow.appendChild(uPill);
    });
    inner.appendChild(pillRow);
  }

  const customMsg = ($('im-custom-message')?.value || '').trim();
  const tpl = customMsg || t('im_farewell.default_template');
  const rendered = renderSinglePassTemplate(tpl, buildPreviewVars());

  const bodyEl = document.createElement('div');
  bodyEl.className = 'im-preview-body';
  bodyEl.textContent = rendered;
  inner.appendChild(bodyEl);

  const footEl = document.createElement('div');
  footEl.className = 'im-preview-foot';
  footEl.appendChild(createIcon('shield-check', { size: 12 }));
  const footText = document.createElement('span');
  footText.textContent = t('im_farewell.preview_foot');
  footEl.appendChild(footText);
  inner.appendChild(footEl);

  box.appendChild(inner);
}

/* ==========================================================================
   Kind & Engine Synchronizer
   ========================================================================== */

function syncKindAndEngineUI() {
  const isOneBot = _state.engine === 'onebot_v11';
  const isGroup = _state.kind === 'group';

  setDrawerOpen($('im-astrbot-drawer'), !isOneBot);
  setDrawerOpen($('im-onebot-drawer'), isOneBot);

  const umoWrap = $('im-target-umo-wrap');
  const idWrap = $('im-target-id-wrap');
  if (umoWrap) umoWrap.classList.toggle('is-hidden', isOneBot);
  if (idWrap) idWrap.classList.toggle('is-hidden', !isOneBot);

  const umoInp = $('im-target-umo');
  if (umoInp) {
    umoInp.placeholder = t(
      isGroup ? 'im_farewell.field_umo_placeholder_group' : 'im_farewell.field_umo_placeholder_private'
    );
    if (!umoInp.value.trim() && _state.rememberedUmo) {
      umoInp.value = _state.rememberedUmo;
    }
  }

  const idInp = $('im-target-id');
  if (idInp) {
    idInp.placeholder = t(
      isGroup ? 'im_farewell.field_target_id_placeholder_group' : 'im_farewell.field_target_id_placeholder_private'
    );
    if (!idInp.value.trim() && _state.rememberedTargetId) {
      idInp.value = _state.rememberedTargetId;
    }
    const idLabel = idWrap ? idWrap.querySelector('label[for="im-target-id"]') : null;
    if (idLabel) {
      const span = idLabel.querySelector('[data-i18n]') || idLabel;
      span.textContent = t(
        isGroup ? 'im_farewell.field_target_id_group' : 'im_farewell.field_target_id_private'
      );
    }
  }

  const fetchBtn = $('btn-onebot-fetch');
  if (fetchBtn) {
    const lblSpan = fetchBtn.querySelector('span:not([data-icon])') || fetchBtn;
    lblSpan.textContent = t(
      isGroup ? 'im_farewell.onebot_btn_fetch_groups' : 'im_farewell.onebot_btn_fetch_friends'
    );
  }

  const qpTitle = $('im-quickpick-wrap')?.querySelector('.im-quickpick-title');
  if (qpTitle) {
    qpTitle.textContent = t(
      isGroup ? 'im_farewell.quickpick_title_group' : 'im_farewell.quickpick_title_private'
    );
  }

  syncReachabilityPills();
  renderQuickPick();
  syncMentionsUI();
  renderLivePreview();
}

/* ==========================================================================
   OneBot Probe, Group/Friend Fetch & Group Member Fetch
   ========================================================================== */

function setProbeResult(text, tone = 'info') {
  const el = $('im-onebot-probe-result');
  if (!el) return;
  if (!text) {
    el.textContent = '';
    el.className = 'proxy-test-result mono is-hidden';
    return;
  }
  const cls = tone === 'ok' ? 'is-ok' : tone === 'danger' ? 'is-danger' : tone === 'warn' ? 'is-warn' : '';
  el.className = `proxy-test-result mono mt-8 ${cls}`.trim();
  el.textContent = text;
}

function clearOneBotCaches() {
  _state.onebotGroups = [];
  _state.onebotFriends = [];
  _state.fetchedMembers = [];
  setProbeResult('');
}

function getStagedOneBotToken() {
  const typed = ($('im-onebot-token')?.value || '').trim();
  if (typed) return typed;
  if (_state.existingTokenSecretKey) {
    const pending = store.getState().draft?.pendingSecrets || {};
    if (typeof pending[_state.existingTokenSecretKey] === 'string' && pending[_state.existingTokenSecretKey].trim()) {
      return pending[_state.existingTokenSecretKey].trim();
    }
  }
  return '';
}

async function handleOneBotTestConnection() {
  const url = ($('im-onebot-url')?.value || '').trim();
  if (!url || store.classifyEndpointReachability(url) === 'invalid') {
    showToast(t('im_farewell.err_empty_onebot_url'), 'warn');
    $('im-onebot-url')?.focus();
    return;
  }

  const btn = $('btn-onebot-test');
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }
  setProbeResult(t('im_farewell.onebot_probe_testing'), 'info');

  const t0 = performance.now();
  try {
    const payload = {
      endpoint_url: url,
      action: 'get_login_info',
      bypass_proxy: _state.existingBypassProxy !== false,
    };
    const token = getStagedOneBotToken();
    if (token) payload.token = token;
    else if (_state.existingTokenSecretKey) payload.token_secret_key = _state.existingTokenSecretKey;

    const res = await api.apiProbeOneBot(payload);
    const d = res.data || {};
    if (res.ok) {
      const info = (d.data && typeof d.data === 'object') ? d.data : d;
      const nickname = String(info.nickname || d.nickname || 'OneBot').trim();
      const rawUid = info.user_id ?? d.user_id ?? '';
      const maskedId = String(info.masked_user_id || d.masked_user_id || maskNumericId(rawUid) || '--');
      const ms = Number.isFinite(Number(d.latency_ms))
        ? Math.round(Number(d.latency_ms))
        : Math.max(1, Math.round(performance.now() - t0));
      setProbeResult(t('im_farewell.onebot_probe_ok', { nickname, masked_id: maskedId, ms }), 'ok');
    } else {
      const detail = String(d.detail || d.error || `HTTP ${res.status}`);
      setProbeResult(t('im_farewell.onebot_probe_fail', { detail }), 'danger');
    }
  } catch (err) {
    setProbeResult(t('im_farewell.onebot_probe_fail', { detail: String(err) }), 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }
}

async function handleOneBotFetchTargets() {
  const url = ($('im-onebot-url')?.value || '').trim();
  if (!url || store.classifyEndpointReachability(url) === 'invalid') {
    showToast(t('im_farewell.err_empty_onebot_url'), 'warn');
    $('im-onebot-url')?.focus();
    return;
  }

  const action = _state.kind === 'group' ? 'get_group_list' : 'get_friend_list';
  const btn = $('btn-onebot-fetch');
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }

  try {
    const payload = {
      endpoint_url: url,
      action,
      bypass_proxy: _state.existingBypassProxy !== false,
    };
    const token = getStagedOneBotToken();
    if (token) payload.token = token;
    else if (_state.existingTokenSecretKey) payload.token_secret_key = _state.existingTokenSecretKey;

    const res = await api.apiProbeOneBot(payload);
    const d = res.data || {};
    if (!res.ok) {
      const detail = String(d.detail || d.error || `HTTP ${res.status}`);
      setProbeResult(t('im_farewell.onebot_probe_fail', { detail }), 'danger');
      return;
    }
    const rawList = Array.isArray(d.items)
      ? d.items
      : Array.isArray(d.data)
        ? d.data
        : Array.isArray(d.groups)
          ? d.groups
          : Array.isArray(d.friends)
            ? d.friends
            : [];

    if (_state.kind === 'group') _state.onebotGroups = rawList;
    else _state.onebotFriends = rawList;

    if (rawList.length > 0) {
      setProbeResult(t('im_farewell.onebot_fetch_ok', { n: rawList.length }), 'ok');
    } else {
      setProbeResult(t('im_farewell.onebot_fetch_empty'), 'warn');
    }
    renderQuickPick();
  } catch (err) {
    setProbeResult(t('im_farewell.onebot_probe_fail', { detail: String(err) }), 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }
}

async function handleFetchGroupMembers() {
  const btn = $('btn-im-fetch-members');
  const groupId = _state.engine === 'onebot_v11'
    ? ($('im-target-id')?.value || _state.rememberedTargetId || '').trim()
    : (parseUmoParts($('im-target-umo')?.value || _state.rememberedUmo).sessionId || _state.rememberedTargetId || '').trim();

  if (!groupId) {
    showToast(t('im_farewell.err_empty_target'), 'warn');
    return;
  }

  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }

  try {
    let members = [];

    if (_state.engine === 'onebot_v11') {
      const url = ($('im-onebot-url')?.value || '').trim();
      if (url && store.classifyEndpointReachability(url) !== 'invalid' && /^\d+$/.test(groupId)) {
        const payload = {
          endpoint_url: url,
          action: 'get_group_member_list',
          group_id: Number(groupId),
          bypass_proxy: _state.existingBypassProxy !== false,
        };
        const token = getStagedOneBotToken();
        if (token) payload.token = token;
        else if (_state.existingTokenSecretKey) payload.token_secret_key = _state.existingTokenSecretKey;

        const res = await api.apiProbeOneBot(payload);
        const d = res.data || {};
        if (res.ok) {
          members = Array.isArray(d.items)
            ? d.items
            : Array.isArray(d.data)
              ? d.data
              : Array.isArray(d.members)
                ? d.members
                : [];
        }
      }
    }

    // Fallback to local read-only AstrBot recent group member discovery when available
    if (!members.length) {
      const umoParts = parseUmoParts($('im-target-umo')?.value || _state.rememberedUmo);
      const pid = _state.rememberedPlatformId || umoParts.platformId;
      if (pid) {
        const res = await api.apiDiscoverGroupMembers(pid, groupId);
        const d = res.data || {};
        if (res.ok && Array.isArray(d.members)) {
          members = d.members;
        }
      }
    }

    _state.fetchedMembers = members;
    renderMemberSuggestions();
    if (!members.length) {
      showToast(t('im_farewell.members_empty'), 'info', 2600);
    }
  } catch (err) {
    showToast(String(err || t('log.failed')), 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }
}

/* ==========================================================================
   Build & Validate Target Payload
   ========================================================================== */

function buildTargetFromModal({ strict = true } = {}) {
  const engine = _state.engine === 'onebot_v11' ? 'onebot_v11' : 'astrbot_openapi';
  const kind = _state.kind === 'private' ? 'private' : 'group';

  const targetId = engine === 'onebot_v11'
    ? ($('im-target-id')?.value || '').trim()
    : ($('im-target-umo')?.value || '').trim();

  if (strict && !targetId) {
    showToast(t('im_farewell.err_empty_target'), 'warn');
    (engine === 'onebot_v11' ? $('im-target-id') : $('im-target-umo'))?.focus();
    return null;
  }

  if (strict && engine === 'onebot_v11' && !/^\d+$/.test(targetId)) {
    showToast(t('im_farewell.err_invalid_qq'), 'warn');
    $('im-target-id')?.focus();
    return null;
  }

  const endpointUrl = engine === 'onebot_v11'
    ? ($('im-onebot-url')?.value || '').trim()
    : ($('im-astrbot-override-url')?.value || '').trim();

  if (strict && engine === 'onebot_v11') {
    if (!endpointUrl || store.classifyEndpointReachability(endpointUrl) === 'invalid') {
      showToast(t('im_farewell.err_empty_onebot_url'), 'warn');
      $('im-onebot-url')?.focus();
      return null;
    }
  } else if (strict && engine === 'astrbot_openapi') {
    const inheritedUrl = String(store.getState().draft?.notifications?.astrbot_im?.api_url || '').trim();
    const effective = endpointUrl || inheritedUrl;
    if (endpointUrl && store.classifyEndpointReachability(endpointUrl) === 'invalid') {
      showToast(t('im_farewell.err_empty_astrbot_url'), 'warn');
      $('im-astrbot-override-url')?.focus();
      return null;
    }
    if (!effective) {
      showToast(t('im_farewell.err_empty_astrbot_url'), 'warn');
      $('im-astrbot-override-url')?.focus();
      return null;
    }
  }

  // Capture any unsubmitted mention text in input before saving/testing
  addMentionUsersFromInput();

  const label = ($('im-label')?.value || '').trim() || targetId;
  const rawToken = engine === 'onebot_v11' ? ($('im-onebot-token')?.value || '').trim() : '';
  const customMessage = ($('im-custom-message')?.value || '').slice(0, getCustomMsgMaxLen());
  const enabled = Boolean($('im-enabled')?.checked ?? true);
  const mentionAll = kind === 'group' ? Boolean($('im-mention-all')?.checked) : false;
  const mentionUsers = kind === 'group' ? [..._state.mentionUsers] : [];
  const fallbackNoMention = Boolean($('im-fallback-no-mention')?.checked ?? true);

  let tokenSecretKey = engine === 'onebot_v11' ? (_state.existingTokenSecretKey || '') : '';
  if (engine === 'onebot_v11' && rawToken && !isValidImTokenKey(tokenSecretKey)) {
    tokenSecretKey = makeImTokenSecretKey(label, targetId);
  }

  const effectiveUrl = getEffectiveEndpointUrl();
  const reachability = effectiveUrl ? store.classifyEndpointReachability(effectiveUrl) : 'local_only';
  const id = _state.editId || `im_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

  const targetObj = store.normalizeImTarget({
    id,
    label,
    enabled,
    engine,
    target_type: kind,
    target_id: targetId,
    endpoint_url: endpointUrl,
    token_secret_key: tokenSecretKey,
    mention_all: mentionAll,
    mention_users: mentionUsers,
    custom_message: customMessage,
    fallback_without_mention: fallbackNoMention,
    timeout_seconds: _state.existingTimeoutSeconds || 20,
    bypass_proxy: _state.existingBypassProxy !== false,
    has_token: engine === 'onebot_v11' ? Boolean(rawToken || _state.existingHasToken) : false,
    reachability,
    is_cloud_syncable: reachability === 'public_https',
  });

  const stagedToken = rawToken || (engine === 'onebot_v11' ? getStagedOneBotToken() : '');
  return { targetObj, rawToken: stagedToken, tokenSecretKey };
}

/* ==========================================================================
   Public API: initImTargetModal & openImTargetModal
   ========================================================================== */

/**
 * Initialize and wire DOM listeners inside `#modal-im-target` (idempotent).
 * @param {{
 *   onSave?: (targetObj: any, editIndex: number, meta: { rawToken: string, tokenSecretKey: string }) => void | boolean | Promise<void | boolean>,
 *   onTest?: (targetObj: any, meta: { rawToken: string, tokenSecretKey: string, btnEl: HTMLButtonElement | null }) => void | Promise<void>,
 * }} [options]
 */
export function initImTargetModal({ onSave = null, onTest = null } = {}) {
  _callbacks.onSave = typeof onSave === 'function' ? onSave : null;
  _callbacks.onTest = typeof onTest === 'function' ? onTest : null;

  if (_state.initialized) return;
  _state.initialized = true;

  mountSegmentedControls();
  renderPlaceholderChips();

  // Wire OneBot token password eye toggle if present in markup
  const tokenInp = $('im-onebot-token');
  const tokenEye = tokenInp?.parentElement?.querySelector('.hw-pw-toggle') || null;
  if (tokenInp && tokenEye) {
    wirePasswordToggle(tokenInp, tokenEye);
  }

  // URL & reachability live listeners
  $('im-astrbot-override-url')?.addEventListener('input', () => {
    syncReachabilityPills();
    renderLivePreview();
  });

  $('im-onebot-url')?.addEventListener('input', () => {
    syncReachabilityPills();
    renderLivePreview();
  });

  tokenInp?.addEventListener('input', () => {
    const savedEl = $('im-onebot-token-saved');
    if (savedEl) {
      savedEl.classList.toggle('is-hidden', !_state.existingHasToken || Boolean(tokenInp.value.trim()));
    }
  });

  // OneBot actions
  $('btn-onebot-test')?.addEventListener('click', handleOneBotTestConnection);
  $('btn-onebot-fetch')?.addEventListener('click', handleOneBotFetchTargets);

  // Quick-pick search & privacy mask toggle
  $('im-quickpick-search')?.addEventListener('input', (ev) => {
    _state.quickPickQuery = ev.target.value || '';
    renderQuickPick();
  });

  $('btn-im-mask-toggle')?.addEventListener('click', () => {
    _state.revealPrivateIds = !_state.revealPrivateIds;
    renderQuickPick();
  });

  // Manual inputs
  $('im-label')?.addEventListener('input', () => {
    renderLivePreview();
  });

  $('im-target-umo')?.addEventListener('input', (ev) => {
    const val = ev.target.value.trim();
    _state.rememberedUmo = val;
    const parsed = parseUmoParts(val);
    if (parsed.platformId) _state.rememberedPlatformId = parsed.platformId;
    _state.rememberedPlatformType = inferPlatformType(parsed.platformId, val);
    if (/^\d+$/.test(parsed.sessionId) && !($('im-target-id')?.value || '').trim()) {
      _state.rememberedTargetId = parsed.sessionId;
    }
    syncMentionsUI();
    renderQuickPick();
    renderLivePreview();
  });

  $('im-target-id')?.addEventListener('input', (ev) => {
    const val = ev.target.value.trim();
    _state.rememberedTargetId = val;
    renderQuickPick();
    renderLivePreview();
  });

  // 1-click Switch to OneBot v11 CTA inside AstrBot mentions callout
  $('btn-switch-to-onebot')?.addEventListener('click', () => {
    const curUmo = ($('im-target-umo')?.value || _state.rememberedUmo || '').trim();
    const parsed = parseUmoParts(curUmo);
    if (/^\d+$/.test(parsed.sessionId)) {
      _state.rememberedTargetId = parsed.sessionId;
      const idInp = $('im-target-id');
      if (idInp && !idInp.value.trim()) idInp.value = parsed.sessionId;
    }
    _state.engine = 'onebot_v11';
    if (_state.engineSeg) _state.engineSeg.setValue('onebot_v11', { silent: true });
    syncKindAndEngineUI();
    showToast(t('im_farewell.toast_switched_onebot'), 'info', 3400);
    const obUrl = $('im-onebot-url');
    if (obUrl && !obUrl.value.trim()) {
      window.setTimeout(() => obUrl.focus(), 120);
    }
  });

  // Mentions controls
  $('im-mention-all')?.addEventListener('change', renderLivePreview);
  $('btn-im-add-mention')?.addEventListener('click', addMentionUsersFromInput);
  $('im-mention-user-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ',') {
      ev.preventDefault();
      addMentionUsersFromInput();
    }
  });
  $('btn-im-fetch-members')?.addEventListener('click', handleFetchGroupMembers);

  // Custom message & reset
  $('im-custom-message')?.addEventListener('input', () => {
    syncMsgCounter();
    renderLivePreview();
  });

  $('btn-im-reset-msg')?.addEventListener('click', () => {
    const ta = $('im-custom-message');
    if (ta) ta.value = '';
    syncMsgCounter();
    renderLivePreview();
  });

  // Footer: Test, Cancel, Close, Save
  $('btn-im-modal-test')?.addEventListener('click', async () => {
    const built = buildTargetFromModal({ strict: true });
    if (!built) return;
    const btnEl = $('btn-im-modal-test');
    if (_callbacks.onTest) {
      await _callbacks.onTest(built.targetObj, {
        rawToken: built.rawToken,
        tokenSecretKey: built.tokenSecretKey,
        btnEl,
      });
      return;
    }
    // Safe standalone fallback if caller did not wire onTest
    if (btnEl) btnEl.disabled = true;
    try {
      const res = await api.apiTestImTarget({
        target: built.targetObj,
        token: built.rawToken || undefined,
        suppress_mentions: Boolean(built.targetObj.mention_all),
      });
      if (res.ok) {
        showToast(t('im_farewell.toast_test_ok'), 'ok');
      } else {
        const detail = (res.data && (res.data.detail || res.data.error)) || t('log.failed');
        showToast(t('im_farewell.toast_test_fail', { detail }), 'danger');
      }
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  });

  const handleClose = () => closeModal('modal-im-target');
  $('btn-im-modal-cancel')?.addEventListener('click', handleClose);
  $('btn-close-im-modal')?.addEventListener('click', handleClose);

  $('btn-im-modal-save')?.addEventListener('click', async () => {
    const built = buildTargetFromModal({ strict: true });
    if (!built) return;

    const { targetObj, rawToken, tokenSecretKey } = built;

    // Stage OneBot access token into draft.pendingSecrets cleanly if entered
    if (targetObj.engine === 'onebot_v11' && rawToken && tokenSecretKey) {
      store.updateDraft((d) => {
        if (!d.pendingSecrets || typeof d.pendingSecrets !== 'object') d.pendingSecrets = {};
        d.pendingSecrets[tokenSecretKey] = rawToken;
      });
    }

    if (_callbacks.onSave) {
      const outcome = await _callbacks.onSave(targetObj, _state.editIndex, {
        rawToken,
        tokenSecretKey,
      });
      if (outcome === false) return;
    } else {
      store.updateDraft((d) => {
        if (!Array.isArray(d.notifications.post_release_im_targets)) {
          d.notifications.post_release_im_targets = [];
        }
        if (_state.editIndex >= 0 && _state.editIndex < d.notifications.post_release_im_targets.length) {
          d.notifications.post_release_im_targets[_state.editIndex] = targetObj;
        } else {
          d.notifications.post_release_im_targets.push(targetObj);
        }
      });
    }

    closeModal('modal-im-target');
  });

  // React to async discovery / sealed message updates while modal is visible
  store.subscribe(() => {
    if (!isModalOpen('modal-im-target')) return;
    syncReachabilityPills();
    renderQuickPick();
    renderLivePreview();
  }, ['discovery', 'message', 'bootstrap']);

  // Keep modal localized on live zh <-> en toggle (flush locale-sensitive OneBot probe caches)
  onLangChange(() => {
    clearOneBotCaches();
    mountSegmentedControls();
    renderPlaceholderChips();
    refreshPasswordToggles($('modal-im-target'));
    if (isModalOpen('modal-im-target')) {
      const titleEl = $('im-modal-title');
      if (titleEl) {
        titleEl.textContent = t(
          _state.editIndex >= 0 ? 'im_farewell.modal_title_edit' : 'im_farewell.modal_title_add'
        );
      }
      const savedHint = $('im-onebot-token-saved');
      if (savedHint && !savedHint.classList.contains('is-hidden')) {
        savedHint.textContent = t('im_farewell.onebot_token_saved');
      }
      syncKindAndEngineUI();
      renderMentionChips();
      renderMemberSuggestions();
    } else {
      renderQuickPick();
      renderMemberSuggestions();
    }
  });
}

/**
 * Open `#modal-im-target` for adding a new IM target (`null, -1`) or editing an existing one.
 * @param {Record<string, any> | null} [existingTargetOrNull=null]
 * @param {number} [indexOrMinusOne=-1]
 */
export function openImTargetModal(existingTargetOrNull = null, indexOrMinusOne = -1) {
  if (!_state.initialized) {
    initImTargetModal();
  }

  const existing = existingTargetOrNull && typeof existingTargetOrNull === 'object'
    ? store.normalizeImTarget(existingTargetOrNull)
    : null;

  _state.editIndex = typeof indexOrMinusOne === 'number' ? indexOrMinusOne : -1;
  _state.editId = existing ? (existing.id || '') : '';
  _state.existingTokenSecretKey = existing ? (existing.token_secret_key || '') : '';
  _state.existingHasToken = Boolean(
    existing && (existing.has_token || existing.token_secret_key || store.getImTargetPendingToken(existing))
  );
  _state.existingTimeoutSeconds = existing ? (existing.timeout_seconds || 20) : 20;
  _state.existingBypassProxy = existing ? existing.bypass_proxy !== false : true;

  _state.kind = existing ? (existing.target_type === 'private' ? 'private' : 'group') : 'group';
  _state.engine = existing ? (existing.engine === 'onebot_v11' ? 'onebot_v11' : 'astrbot_openapi') : 'astrbot_openapi';
  _state.mentionUsers = existing && Array.isArray(existing.mention_users) ? [...existing.mention_users] : [];
  _state.revealPrivateIds = false;
  _state.showInactiveGroups = false;
  _state.quickPickQuery = '';
  _state.autoLabelValue = '';
  clearOneBotCaches();

  // Populate remembered UMO / numeric target ID so engine switching never loses user selection
  _state.rememberedUmo = '';
  _state.rememberedTargetId = '';
  _state.rememberedPlatformId = '';
  _state.rememberedPlatformType = '';

  if (existing) {
    if (existing.engine === 'onebot_v11') {
      _state.rememberedTargetId = existing.target_id || '';
      const matched = getQuickPickItems().find(
        (it) => String(it.groupId || it.sessionId || '') === _state.rememberedTargetId
      );
      if (matched) {
        _state.rememberedUmo = matched.umo || '';
        _state.rememberedPlatformId = matched.platformId || '';
        _state.rememberedPlatformType = matched.platformType || '';
      } else if (_state.rememberedTargetId) {
        const seg = _state.kind === 'private' ? 'FriendMessage' : 'GroupMessage';
        _state.rememberedUmo = `aiocqhttp:${seg}:${_state.rememberedTargetId}`;
      }
    } else {
      _state.rememberedUmo = existing.target_id || '';
      const parsed = parseUmoParts(_state.rememberedUmo);
      _state.rememberedPlatformId = parsed.platformId;
      _state.rememberedPlatformType = existing.platform_type || inferPlatformType(parsed.platformId, _state.rememberedUmo);
      if (/^\d+$/.test(parsed.sessionId)) {
        _state.rememberedTargetId = parsed.sessionId;
      }
    }
  }

  // Header title
  const titleEl = $('im-modal-title');
  if (titleEl) {
    titleEl.textContent = t(
      existing ? 'im_farewell.modal_title_edit' : 'im_farewell.modal_title_add'
    );
  }

  // Reset form values cleanly
  const setVal = (id, v) => {
    const el = $(id);
    if (el) el.value = v;
  };
  const setChk = (id, v) => {
    const el = $(id);
    if (el) el.checked = Boolean(v);
  };

  setVal('im-quickpick-search', '');
  setVal('im-label', existing ? (existing.label || '') : '');
  setVal('im-target-umo', _state.rememberedUmo);
  setVal('im-target-id', _state.rememberedTargetId);
  setVal('im-astrbot-override-url', existing && existing.engine === 'astrbot_openapi' ? (existing.endpoint_url || '') : '');
  setVal('im-onebot-url', existing && existing.engine === 'onebot_v11' ? (existing.endpoint_url || '') : '');

  const pendingTok = existing ? store.getImTargetPendingToken(existing) : '';
  const tokenInp = $('im-onebot-token');
  if (tokenInp) {
    tokenInp.type = 'password';
    tokenInp.value = pendingTok;
  }
  const savedHint = $('im-onebot-token-saved');
  if (savedHint) {
    const showSaved = Boolean(_state.existingHasToken && !pendingTok);
    savedHint.textContent = t('im_farewell.onebot_token_saved');
    savedHint.classList.toggle('is-hidden', !showSaved);
  }

  setProbeResult('');
  setVal('im-mention-user-input', '');
  setChk('im-mention-all', existing ? Boolean(existing.mention_all) : false);
  setChk('im-fallback-no-mention', existing ? existing.fallback_without_mention !== false : true);
  setVal('im-custom-message', existing ? (existing.custom_message || '') : '');
  setChk('im-enabled', existing ? existing.enabled !== false : true);

  if (_state.kindSeg) _state.kindSeg.setValue(_state.kind, { silent: true });
  if (_state.engineSeg) _state.engineSeg.setValue(_state.engine, { silent: true });

  syncMsgCounter();
  renderMentionChips();
  renderMemberSuggestions();
  syncKindAndEngineUI();
  refreshPasswordToggles($('modal-im-target'));

  // Trigger lazy private chat discovery when opening a private target
  if (_state.kind === 'private') {
    ensurePrivateDiscoveryLoaded();
  }

  // Trigger initial group discovery if online and nothing discovered yet
  const st = store.getState();
  if (st.online && !st.discovered.loading && !st.discovered.data) {
    store.runDiscovery('astrbot', {
      path: st.draft?.archive?.astrbot?.data_dir || '',
      includePrivate: _state.kind === 'private',
    });
  }

  const activeKindBtn = $('im-kind-seg')?.querySelector('.seg-option.is-active') || null;
  openModal('modal-im-target', {
    initialFocus: activeKindBtn || 'btn-close-im-modal',
  });

  const modalBody = $('modal-im-target')?.querySelector('.modal-body');
  const qpList = $('im-quickpick-list');
  if (modalBody) modalBody.scrollTop = 0;
  if (qpList) qpList.scrollTop = 0;

  // Keep modal scrolled cleanly to top & refresh sliding segmented pill positions once measurable
  requestAnimationFrame(() => {
    if (modalBody) modalBody.scrollTop = 0;
    if (qpList) qpList.scrollTop = 0;
    _state.kindSeg?.refresh();
    _state.engineSeg?.refresh();
  });
}
