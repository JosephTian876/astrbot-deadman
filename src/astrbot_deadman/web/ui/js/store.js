/**
 * AstrBot Deadman · Single Source of Truth Reactive State Store
 *
 * Eliminates Rules Tab <-> Wizard Step 1 desync forever:
 * BOTH surfaces read and mutate the exact same `store.getState().draft` object.
 * Computes exact per-section dirty diffs for the Sticky Floating Save Bar,
 * canonicalizes group/private-chat/plugin-policy matching, and cleanly persists
 * partial or full config patches via api.js.
 */

import * as api from './api.js';

export const PRIVATE_CHAT_POLICIES = Object.freeze(['strip_all', 'whitelist_only', 'keep_all']);
export const PLUGIN_POLICIES = Object.freeze(['rule', 'holdback', 'generic_scrub', 'exclude']);
export const SECTION_ORDER = Object.freeze([
  'profile',
  'liveness',
  'timing',
  'scope',
  'crypto',
  'notifications',
  'proxy',
]);

/* ==========================================================================
   Pure Normalization, Canonical Matching & Deep-Clone Helpers
   ========================================================================== */

function deepClone(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(deepClone);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    out[k] = deepClone(v);
  }
  return out;
}

function stableJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(stableJson).join(',')}]`;
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(val[k])}`).join(',')}}`;
}

const LOOPBACK_HOSTNAMES = new Set(['localhost', 'ip6-localhost', 'ip6-loopback']);
const LOCAL_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.lan',
  '.internal',
  '.home.arpa',
  '.localdomain',
];
const HOST_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const IM_TARGET_UI_ONLY_KEYS = new Set([
  'has_token',
  'endpoint_masked',
  'reachability',
  'is_cloud_syncable',
  'platform_type',
  'token',
]);

function parseIpv4Octets(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}

function isLocalOnlyIpv4(octets) {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
  return false;
}

function parseIpv6Groups(rawHost) {
  const host = rawHost.split('%', 1)[0].toLowerCase();
  if (!host.includes(':')) return null;

  // Handle dotted IPv4 tail (e.g. ::ffff:127.0.0.1)
  let working = host;
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblParts = working.split('::');
  if (dblParts.length > 2) return null;
  const left = dblParts[0] ? dblParts[0].split(':') : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(':') : [];

  const parseSegs = (segs) => {
    const nums = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      nums.push(parseInt(seg, 16));
    }
    return nums;
  };

  const leftNums = parseSegs(left);
  const rightNums = parseSegs(right);
  if (!leftNums || !rightNums) return null;

  if (dblParts.length === 1) {
    return leftNums.length === 8 ? leftNums : null;
  }
  const missing = 8 - (leftNums.length + rightNums.length);
  if (missing < 1) return null;
  return [...leftNums, ...new Array(missing).fill(0), ...rightNums];
}

function isLocalOnlyIpv6(groups) {
  const allZero = groups.every((g) => g === 0);
  if (allZero) return true; // :: unspecified
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) return true; // ::1 loopback

  // IPv4-mapped IPv6 (::ffff:a.b.c.d)
  const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (isV4Mapped) {
    const octets = [
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    ];
    return isLocalOnlyIpv4(octets);
  }

  const g0 = groups[0];
  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g0 & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((g0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g0 === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true; // 100::/64 discard
  if (g0 === 0x2001 && groups[1] === 0x0db8) return true; // 2001:db8::/32 documentation
  return false;
}

/**
 * Classify an HTTP(S) endpoint URL for cloud vs local-only reachability.
 * Mirrors backend `core/notifier.py:classify_endpoint_reachability(url)`.
 *
 * @param {string} url
 * @returns {'local_only' | 'public_https' | 'public_http' | 'invalid'}
 */
export function classifyEndpointReachability(url) {
  if (typeof url !== 'string') return 'invalid';
  const cleaned = url.trim();
  if (!cleaned || /\s/.test(cleaned)) return 'invalid';

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch (_err) {
    return 'invalid';
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') return 'invalid';

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return 'invalid';
  }

  let host = String(parsed.hostname || '').trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  host = host.replace(/\.+$/, '');
  if (!host || host.length > 253) return 'invalid';

  // IPv6 check (including zone-scoped link-local)
  if (host.includes(':')) {
    const groups = parseIpv6Groups(host);
    if (!groups) return 'invalid';
    if (isLocalOnlyIpv6(groups)) return 'local_only';
    return scheme === 'https:' ? 'public_https' : 'public_http';
  }

  // IPv4 check
  const octets = parseIpv4Octets(host);
  if (octets) {
    if (isLocalOnlyIpv4(octets)) return 'local_only';
    return scheme === 'https:' ? 'public_https' : 'public_http';
  }

  // Hostname structure check
  if (host.includes('..') || host.startsWith('.') || host.includes('%')) {
    return 'invalid';
  }
  const labels = host.split('.');
  if (!labels.length || labels.some((lbl) => !HOST_LABEL_RE.test(lbl))) {
    return 'invalid';
  }

  if (LOOPBACK_HOSTNAMES.has(host) || LOCAL_HOST_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return 'local_only';
  }

  // Single-label Docker/LAN hostnames cannot be reached from cloud runners
  if (!host.includes('.')) {
    return 'local_only';
  }

  return scheme === 'https:' ? 'public_https' : 'public_http';
}

/**
 * Return true if `url` is globally reachable from GitHub Actions cloud runners.
 * @param {string} url
 * @param {{ requireHttps?: boolean }} [options]
 */
export function isCloudSyncableUrl(url, { requireHttps = true } = {}) {
  const cls = classifyEndpointReachability(url);
  if (requireHttps) return cls === 'public_https';
  return cls === 'public_https' || cls === 'public_http';
}

function normalizeStringList(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const clean = String(item ?? '').trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function normalizeWebhookEntry(raw = {}) {
  const copy = deepClone(raw && typeof raw === 'object' ? raw : {});
  copy.name = String(copy.name || '').trim();
  copy.provider = String(copy.provider || 'generic').trim().toLowerCase();
  copy.enabled = copy.enabled !== false;
  copy.url = String(copy.url || '').trim();
  copy.url_secret_key = String(copy.url_secret_key || '').trim();
  copy.secret_key = String(copy.secret_key || '').trim();
  copy.chat_id = String(copy.chat_id || '').trim();
  copy.events = Array.isArray(copy.events) ? copy.events.map((e) => String(e)) : [];
  copy.timeout_seconds = Number.isFinite(Number(copy.timeout_seconds))
    ? Math.max(1, Math.round(Number(copy.timeout_seconds)))
    : 20;
  copy.mention_all = Boolean(copy.mention_all);
  copy.mention_users = normalizeStringList(copy.mention_users);
  copy.custom_message = typeof copy.custom_message === 'string' ? copy.custom_message : '';
  copy.fallback_without_mention = copy.fallback_without_mention !== false;
  return copy;
}

/**
 * Normalize a PostReleaseImTargetConfig entry cleanly while preserving optional
 * API-provided display metadata (`has_token`, `endpoint_masked`, `reachability`, `is_cloud_syncable`).
 * @param {any} raw
 */
export function normalizeImTarget(raw = {}) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const engine = String(src.engine || 'astrbot_openapi').trim().toLowerCase() === 'onebot_v11'
    ? 'onebot_v11'
    : 'astrbot_openapi';
  const targetType = String(src.target_type || 'group').trim().toLowerCase() === 'private'
    ? 'private'
    : 'group';
  const out = {
    id: String(src.id || '').trim(),
    label: String(src.label || '').trim(),
    enabled: src.enabled !== false,
    engine,
    target_type: targetType,
    target_id: String(src.target_id || '').trim(),
    endpoint_url: String(src.endpoint_url || '').trim(),
    token_secret_key: String(src.token_secret_key || '').trim(),
    mention_all: Boolean(src.mention_all),
    mention_users: normalizeStringList(src.mention_users),
    custom_message: typeof src.custom_message === 'string' ? src.custom_message : '',
    fallback_without_mention: src.fallback_without_mention !== false,
    timeout_seconds: Number.isFinite(Number(src.timeout_seconds))
      ? Math.max(1, Math.round(Number(src.timeout_seconds)))
      : 20,
    bypass_proxy: src.bypass_proxy !== false,
  };
  if (src.has_token !== undefined) out.has_token = Boolean(src.has_token);
  if (typeof src.endpoint_masked === 'string') out.endpoint_masked = src.endpoint_masked;
  if (typeof src.reachability === 'string') out.reachability = src.reachability;
  if (src.is_cloud_syncable !== undefined) out.is_cloud_syncable = Boolean(src.is_cloud_syncable);
  if (typeof src.platform_type === 'string' && src.platform_type) out.platform_type = src.platform_type;
  return out;
}

function stripImTargetUiFields(target) {
  const clean = {};
  for (const [k, v] of Object.entries(target || {})) {
    if (IM_TARGET_UI_ONLY_KEYS.has(k)) continue;
    clean[k] = deepClone(v);
  }
  return clean;
}

/**
 * Normalize a plugin identifier for alias matching (mirrors backend discovery.py).
 * Strips `astrbot_plugin_` / `astrbot-plugin-` prefix and lowercases.
 * @param {string} raw
 * @returns {string}
 */
export function normalizePluginKey(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/-/g, '_');
  if (s.startsWith('astrbot_plugin_')) return s.slice('astrbot_plugin_'.length);
  return s;
}

/**
 * Canonicalize a plugin_policies dictionary against discovered plugins so
 * alias keys (e.g. `memory_companion` vs `astrbot_plugin_memory_companion`)
 * never produce duplicate rows or stale override drift.
 *
 * @param {Record<string, string>} policyMap
 * @param {Array<{ plugin_id?: string, matched_rule?: string | null }>} [discoveredPlugins=[]]
 * @returns {Record<string, string>}
 */
export function canonicalizePluginPolicyMap(policyMap, discoveredPlugins = []) {
  const raw = policyMap && typeof policyMap === 'object' ? policyMap : {};
  const byExact = new Map();
  const byNorm = new Map();

  if (Array.isArray(discoveredPlugins)) {
    for (const p of discoveredPlugins) {
      if (!p || !p.plugin_id) continue;
      const pid = String(p.plugin_id).trim();
      if (!pid) continue;
      byExact.set(pid, pid);
      const norm = normalizePluginKey(pid);
      if (norm && !byNorm.has(norm)) byNorm.set(norm, pid);
      if (p.matched_rule) {
        const rNorm = normalizePluginKey(p.matched_rule);
        if (rNorm && !byNorm.has(rNorm)) byNorm.set(rNorm, pid);
      }
    }
  }

  const out = {};
  // First pass: non-exact alias entries; second pass: exact plugin_id wins
  const entries = Object.entries(raw);
  for (const [key, val] of entries) {
    const cleanKey = String(key || '').trim();
    const cleanVal = String(val || '').trim();
    if (!cleanKey || !PLUGIN_POLICIES.includes(cleanVal)) continue;
    if (byExact.has(cleanKey)) continue;
    const canon = byNorm.get(normalizePluginKey(cleanKey)) || cleanKey;
    out[canon] = cleanVal;
  }
  for (const [key, val] of entries) {
    const cleanKey = String(key || '').trim();
    const cleanVal = String(val || '').trim();
    if (!cleanKey || !PLUGIN_POLICIES.includes(cleanVal)) continue;
    if (!byExact.has(cleanKey)) continue;
    out[cleanKey] = cleanVal;
  }
  return out;
}

/**
 * Determine whether a discovered group is matched by `whitelistArr` — handles
 * raw `group_id`, `platform:group_id`, `platform:GroupMessage:group_id`,
 * `display_name`, and backend `g.whitelisted` seamlessly!
 *
 * @param {{ group_id?: string, platform_id?: string, display_name?: string, whitelisted?: boolean }} groupObj
 * @param {string[]} whitelistArr
 * @param {{ trustBackendFlag?: boolean }} [options]
 * @returns {{ matched: boolean, canonicalEntry: string, matchedEntries: string[] }}
 */
export function canonicalizeGroupMatch(groupObj, whitelistArr = [], options = {}) {
  const gid = String(groupObj?.group_id || '').trim();
  const pid = String(groupObj?.platform_id || '').trim();
  const disp = String(groupObj?.display_name || '').trim();
  const list = Array.isArray(whitelistArr) ? whitelistArr : [];

  const candidates = new Set();
  if (gid) {
    candidates.add(gid.toLowerCase());
    if (pid) {
      candidates.add(`${pid}:${gid}`.toLowerCase());
      candidates.add(`${pid}:groupmessage:${gid}`.toLowerCase());
    }
  }
  if (disp) {
    candidates.add(disp.toLowerCase());
  }

  const matchedEntries = [];
  for (const entry of list) {
    const clean = String(entry || '').trim();
    if (!clean) continue;
    const low = clean.toLowerCase();
    if (candidates.has(low)) {
      matchedEntries.push(clean);
      continue;
    }
    // Also match full UMO ending with :group_id when platform matches or unspecified
    if (gid && low.includes(':groupmessage:')) {
      const parts = low.split(':');
      const entryPid = parts[0] || '';
      const entryGid = parts.slice(2).join(':');
      if (entryGid === gid.toLowerCase() && (!pid || entryPid === pid.toLowerCase())) {
        matchedEntries.push(clean);
      }
    }
  }

  const matched = matchedEntries.length > 0 || (Boolean(options.trustBackendFlag) && groupObj?.whitelisted === true);
  // Canonical stored entry: prefer clean group_id (matching existing user configs & cross-adapter simplicity)
  const canonicalEntry = gid || disp;
  return { matched, canonicalEntry, matchedEntries };
}

/**
 * Determine whether a discovered private chat is matched by `privateWhitelistArr`.
 * Mirrors backend `is_private_whitelisted` (canonical UMO, `platform:sid`, bare `sid`, webchat CID).
 *
 * @param {{ umo?: string, platform_id?: string, session_id?: string, whitelisted?: boolean }} chatObj
 * @param {string[]} privateWhitelistArr
 * @param {{ trustBackendFlag?: boolean }} [options]
 * @returns {{ matched: boolean, canonicalEntry: string, matchedEntries: string[] }}
 */
export function canonicalizePrivateMatch(chatObj, privateWhitelistArr = [], options = {}) {
  const umo = String(chatObj?.umo || '').trim();
  const pid = String(chatObj?.platform_id || '').trim();
  const sid = String(chatObj?.session_id || '').trim();
  const list = Array.isArray(privateWhitelistArr) ? privateWhitelistArr : [];

  const candidates = new Set();
  if (umo) candidates.add(umo.toLowerCase());
  if (sid) {
    candidates.add(sid.toLowerCase());
    if (pid) candidates.add(`${pid}:${sid}`.toLowerCase());
    // Support bare webchat CID (last segment of webchat!user!cid)
    if (sid.toLowerCase().startsWith('webchat!')) {
      const parts = sid.split('!');
      const cid = parts[parts.length - 1];
      if (cid) candidates.add(cid.toLowerCase());
    }
  }

  const matchedEntries = [];
  for (const entry of list) {
    const clean = String(entry || '').trim();
    if (!clean) continue;
    if (candidates.has(clean.toLowerCase())) {
      matchedEntries.push(clean);
    }
  }

  const matched = matchedEntries.length > 0 || (Boolean(options.trustBackendFlag) && chatObj?.whitelisted === true);
  const canonicalEntry = umo || (pid && sid ? `${pid}:FriendMessage:${sid}` : sid);
  return { matched, canonicalEntry, matchedEntries };
}

/**
 * Build a clean normalized draft structure from raw server `bootstrap.config`.
 * @param {any} cfg
 */
export function createDraftFromConfig(cfg = {}) {
  const prof = cfg.profile || {};
  const act = cfg.activity || {};
  const timing = cfg.timing || {};
  const arch = cfg.archive || {};
  const ab = arch.astrbot || {};
  const fl = arch.folder || {};
  const notif = cfg.notifications || {};
  const im = notif.astrbot_im || {};
  const mail = notif.email || {};
  const gh = cfg.github || {};

  const privPolicy = PRIVATE_CHAT_POLICIES.includes(ab.private_chat_policy)
    ? ab.private_chat_policy
    : 'strip_all';

  const defaultUnknown = ['holdback', 'generic_scrub', 'exclude'].includes(ab.default_unknown_plugin_policy)
    ? ab.default_unknown_plugin_policy
    : 'holdback';

  const smtpSecurity = mail.use_starttls ? 'starttls' : (mail.use_ssl === false ? 'none' : 'ssl');

  return {
    profile: {
      brand_name: String(prof.brand_name || 'AstrBot Deadman'),
      bot_name: String(prof.bot_name || 'My Companion'),
      language: String(prof.language || 'zh'),
    },
    activity: {
      os_idle_enabled: act.os_idle_enabled !== false,
      astrbot_chat_enabled: Boolean(act.astrbot_chat_enabled),
      astrbot_owner_ids: Array.isArray(act.astrbot_owner_ids) ? [...act.astrbot_owner_ids] : [],
      webhook_keepalive_enabled: Boolean(act.webhook_keepalive_enabled),
    },
    timing: {
      backup_interval_days: Number.isFinite(Number(timing.backup_interval_days)) ? Number(timing.backup_interval_days) : 7,
      warning_hours: Number.isFinite(Number(timing.warning_hours)) ? Number(timing.warning_hours) : 48,
      trigger_hours: Number.isFinite(Number(timing.trigger_hours)) ? Number(timing.trigger_hours) : 72,
      popup_seconds: Number.isFinite(Number(timing.popup_seconds)) ? Number(timing.popup_seconds) : 300,
      cloud_grace_minutes: Number.isFinite(Number(timing.cloud_grace_minutes)) ? Number(timing.cloud_grace_minutes) : 15,
      cloud_check_interval_hours: [1, 3, 6, 12].includes(Number(timing.cloud_check_interval_hours))
        ? Number(timing.cloud_check_interval_hours)
        : 3,
      cloud_watchdog_days: Number(timing.cloud_watchdog_days) || 45,
    },
    archive: {
      adapter: arch.adapter === 'folder' ? 'folder' : 'astrbot',
      custom_denylist: Array.isArray(arch.custom_denylist) ? [...arch.custom_denylist] : [],
      encryption_enabled: Boolean(arch.encryption_enabled),
      astrbot: {
        data_dir: String(ab.data_dir || ''),
        whitelist_groups: Array.isArray(ab.whitelist_groups) ? [...ab.whitelist_groups] : [],
        private_chat_policy: privPolicy,
        private_whitelist: Array.isArray(ab.private_whitelist) ? [...ab.private_whitelist] : [],
        plugin_policies: ab.plugin_policies && typeof ab.plugin_policies === 'object'
          ? { ...ab.plugin_policies }
          : {},
        default_unknown_plugin_policy: defaultUnknown,
      },
      folder: {
        source_dir: String(fl.source_dir || ''),
        respect_deadmanignore: fl.respect_deadmanignore !== false,
        pii_mode: fl.pii_mode === 'scrub_and_audit' ? 'scrub_and_audit' : 'scan_only',
        exclude_globs: Array.isArray(fl.exclude_globs) ? [...fl.exclude_globs] : [],
      },
    },
    notifications: {
      astrbot_im: {
        enabled: Boolean(im.enabled),
        api_url: String(im.api_url || ''),
        target_umo: String(im.target_umo || ''),
      },
      desktop: {
        enabled: notif.desktop ? notif.desktop.enabled !== false : true,
      },
      email: {
        enabled: Boolean(mail.enabled),
        smtp_host: String(mail.smtp_host || ''),
        smtp_port: Number(mail.smtp_port) || 465,
        security: smtpSecurity,
        username: String(mail.username || ''),
        from_addr: String(mail.from_addr || ''),
        to_addrs: Array.isArray(mail.to_addrs) ? [...mail.to_addrs] : [],
      },
      webhooks: Array.isArray(notif.webhooks) ? notif.webhooks.map((w) => normalizeWebhookEntry(w)) : [],
      post_release_contacts: Array.isArray(notif.post_release_contacts)
        ? notif.post_release_contacts.map((c) => normalizeWebhookEntry(c))
        : [],
      post_release_im_targets: Array.isArray(notif.post_release_im_targets)
        ? notif.post_release_im_targets.map((t) => normalizeImTarget(t))
        : [],
      post_release_emails: Array.isArray(notif.post_release_emails) ? [...notif.post_release_emails] : [],
      cloud_prewarning_enabled: notif.cloud_prewarning_enabled !== false,
    },
    github: {
      repo: String(gh.repo || ''),
      proxy_mode: ['system', 'custom', 'direct'].includes(gh.proxy_mode) ? gh.proxy_mode : 'system',
      proxy_url: String(gh.proxy_url || ''),
    },
    pendingSecrets: {},
    pendingSmtpPassword: '',
  };
}

export const buildDraftFromConfig = createDraftFromConfig;

function sectionSlice(draft, section) {
  switch (section) {
    case 'profile':
      return {
        brand_name: draft.profile.brand_name.trim(),
        bot_name: draft.profile.bot_name.trim(),
      };
    case 'liveness':
      return draft.activity;
    case 'timing':
      return {
        backup_interval_days: Number(draft.timing.backup_interval_days),
        warning_hours: Number(draft.timing.warning_hours),
        trigger_hours: Number(draft.timing.trigger_hours),
        popup_seconds: Math.round(Number(draft.timing.popup_seconds)),
        cloud_grace_minutes: Number(draft.timing.cloud_grace_minutes),
        cloud_check_interval_hours: Number(draft.timing.cloud_check_interval_hours),
      };
    case 'scope':
      return {
        adapter: draft.archive.adapter,
        custom_denylist: draft.archive.custom_denylist,
        astrbot: draft.archive.astrbot,
        folder: draft.archive.folder,
      };
    case 'crypto':
      return { encryption_enabled: Boolean(draft.archive.encryption_enabled) };
    case 'notifications':
      return {
        notifications: {
          ...draft.notifications,
          post_release_im_targets: Array.isArray(draft.notifications.post_release_im_targets)
            ? draft.notifications.post_release_im_targets.map(stripImTargetUiFields)
            : [],
        },
        pendingSecrets: draft.pendingSecrets,
        pendingSmtpPassword: draft.pendingSmtpPassword,
      };
    case 'proxy':
      return {
        proxy_mode: draft.github.proxy_mode,
        proxy_url: draft.github.proxy_mode === 'custom' ? draft.github.proxy_url.trim() : '',
      };
    default:
      return null;
  }
}

/* ==========================================================================
   Store Implementation
   ========================================================================== */

const _state = {
  online: false,
  authRequired: false,
  demoMode: false,
  version: '',
  platform: '',
  lastSyncLocalMs: 0,
  activeView: 'overview',
  coverOpen: false,

  bootstrap: null,
  status: {},
  repo: {},
  audit: {},
  tasks: [],
  serverFlags: {
    detected_system_proxy: '',
    has_github_pat: false,
    has_smtp_password: false,
    has_archive_passphrase: false,
    has_webhook_keepalive_token: false,
  },

  message: { text: '', source: 'local' },
  messageDraft: '',
  messageDirty: false,

  discovered: {
    adapter: null,
    data: null,
    candidates: [],
    includePrivate: false,
    loading: false,
    dataDir: '',
  },
  privateChats: [],

  baselineDraft: createDraftFromConfig({}),
  draft: createDraftFromConfig({}),
  dirtySections: [],
  saving: false,
};

/** @type {Set<{ fn: Function, topics: Set<string> | null }>} */
const _listeners = new Set();

function emit(topics) {
  const topicList = Array.isArray(topics) ? topics : [topics];
  for (const sub of _listeners) {
    if (!sub.topics || topicList.some((tp) => sub.topics.has(tp) || sub.topics.has('*'))) {
      try {
        sub.fn(_state, topicList);
      } catch (err) {
        // Never allow one subscriber failure to break store notifications
        console.error('[DeadmanStore] subscriber error:', err);
      }
    }
  }
}

function recomputeDirtySections() {
  const dirty = [];
  for (const sec of SECTION_ORDER) {
    const a = stableJson(sectionSlice(_state.baselineDraft, sec));
    const b = stableJson(sectionSlice(_state.draft, sec));
    if (a !== b) dirty.push(sec);
  }
  _state.dirtySections = dirty;
  return dirty;
}

export const computeDirtySections = recomputeDirtySections;

/**
 * Look up any staged (unsaved) OneBot access token for an IM target in `draft.pendingSecrets`.
 * Checks both `target.token_secret_key` and `im_token_pending::<target.id>`.
 * @param {any} target
 * @param {Record<string, string>} [pendingSecretsOverride]
 * @returns {string}
 */
export function getImTargetPendingToken(target, pendingSecretsOverride = null) {
  if (!target || typeof target !== 'object') return '';
  const pending = pendingSecretsOverride || _state.draft.pendingSecrets || {};
  const secretKey = String(target.token_secret_key || '').trim();
  if (secretKey && typeof pending[secretKey] === 'string' && pending[secretKey].trim()) {
    return pending[secretKey].trim();
  }
  const tid = String(target.id || '').trim();
  if (tid) {
    const idKey = `im_token_pending::${tid}`;
    if (typeof pending[idKey] === 'string' && pending[idKey].trim()) {
      return pending[idKey].trim();
    }
  }
  return '';
}

/**
 * Subscribe to store updates.
 * @param {(state: typeof _state, topics: string[]) => void} listener
 * @param {string[] | string} [topics] - Optional topic filter ('bootstrap','draft','dirty','discovery','message','view','*')
 * @returns {() => void} unsubscribe
 */
export function subscribe(listener, topics = null) {
  const topicSet = topics
    ? new Set(Array.isArray(topics) ? topics : [topics])
    : null;
  const entry = { fn: listener, topics: topicSet };
  _listeners.add(entry);
  return () => _listeners.delete(entry);
}

/** @returns {typeof _state} */
export function getState() {
  return _state;
}

/** @returns {string[]} */
export function getDirtySections() {
  return [..._state.dirtySections];
}

/** @returns {boolean} */
export function isDirty() {
  return _state.dirtySections.length > 0;
}

/** @param {string} section */
export function isSectionDirty(section) {
  return _state.dirtySections.includes(section);
}

/**
 * Hydrate store from `/api/bootstrap` response.
 * Only replaces `draft` when there are no unsaved local edits OR `forceSyncDraft=true`.
 * @param {any} data
 * @param {{ forceSyncDraft?: boolean }} [options]
 */
export function hydrateFromBootstrap(data, { forceSyncDraft = false } = {}) {
  if (!data || typeof data !== 'object') return;
  if (data.csrf_token) api.setCsrfToken(data.csrf_token);

  _state.online = true;
  _state.authRequired = Boolean(data.auth_required);
  _state.demoMode = Boolean(data.demo_mode);
  _state.version = String(data.version || '');
  _state.platform = String(data.platform || '');
  _state.lastSyncLocalMs = Date.now();
  _state.bootstrap = data;
  _state.status = data.status || {};
  _state.repo = data.repo || {};
  _state.audit = data.audit || {};
  _state.tasks = Array.isArray(data.tasks) ? data.tasks : [];

  const cfg = data.config || {};
  _state.serverFlags = {
    detected_system_proxy: String(cfg.detected_system_proxy || ''),
    has_github_pat: Boolean(cfg.has_github_pat),
    has_smtp_password: Boolean(cfg.has_smtp_password),
    has_archive_passphrase: Boolean(cfg.has_archive_passphrase),
    has_webhook_keepalive_token: Boolean(cfg.has_webhook_keepalive_token),
  };

  const serverMsg = data.message || { text: '', source: 'local' };
  _state.message = serverMsg;
  if (!_state.messageDirty || forceSyncDraft) {
    _state.messageDraft = String(serverMsg.text || '');
    _state.messageDirty = false;
  }

  const nextBaseline = createDraftFromConfig(cfg);
  // Canonicalize baseline plugin_policies if discovery is already loaded
  if (_state.discovered.data && Array.isArray(_state.discovered.data.plugins)) {
    nextBaseline.archive.astrbot.plugin_policies = canonicalizePluginPolicyMap(
      nextBaseline.archive.astrbot.plugin_policies,
      _state.discovered.data.plugins
    );
  }

  const wasClean = _state.dirtySections.length === 0;
  _state.baselineDraft = nextBaseline;
  if (wasClean || forceSyncDraft) {
    _state.draft = deepClone(nextBaseline);
  }
  recomputeDirtySections();

  const topics = ['bootstrap'];
  if (wasClean || forceSyncDraft) topics.push('draft', 'dirty');
  emit(topics);
}

/** Mark connection offline cleanly. */
export function setOffline() {
  _state.online = false;
  emit(['bootstrap']);
}

/** @param {boolean} required */
export function setAuthRequired(required) {
  _state.authRequired = Boolean(required);
  emit(['bootstrap']);
}

/** @param {'overview'|'rules'|'seal'|'audit'} view */
export function setActiveView(view) {
  if (!['overview', 'rules', 'seal', 'audit'].includes(view)) return;
  if (_state.activeView === view) return;
  _state.activeView = view;
  emit(['view']);
}

/** @param {boolean} open */
export function setCoverOpen(open) {
  _state.coverOpen = Boolean(open);
  emit(['view']);
}

/**
 * Mutate the unified draft state, recompute dirty sections, and notify subscribers.
 * @param {(draft: ReturnType<typeof createDraftFromConfig>) => void} mutator
 */
export function updateDraft(mutator) {
  if (typeof mutator !== 'function') return;
  mutator(_state.draft);
  recomputeDirtySections();
  emit(['draft', 'dirty']);
}

/**
 * Convenience dot-path setter into `draft` (e.g. `setDraftPath('archive.astrbot.private_chat_policy', 'whitelist_only')`).
 * @param {string} dotPath
 * @param {any} value
 */
export function setDraftPath(dotPath, value) {
  const parts = String(dotPath || '').split('.').filter(Boolean);
  if (!parts.length) return;
  updateDraft((draft) => {
    let cur = draft;
    for (let i = 0; i < parts.length - 1; i += 1) {
      if (cur[parts[i]] === null || typeof cur[parts[i]] !== 'object') {
        cur[parts[i]] = {};
      }
      cur = cur[parts[i]];
    }
    cur[parts[parts.length - 1]] = value;
  });
}

/**
 * Reset unified draft back to last server baseline.
 */
export function resetDraft() {
  _state.draft = deepClone(_state.baselineDraft);
  recomputeDirtySections();
  emit(['draft', 'dirty']);
}

/**
 * Toggle a discovered group in `draft.archive.astrbot.whitelist_groups` cleanly:
 * - Unchecking removes ALL matched entries (including legacy display-name aliases!).
 * - Checking appends canonical group_id only if not already matched (zero duplicates!).
 */
export function toggleGroupWhitelist(groupObj, checked) {
  updateDraft((draft) => {
    const arr = draft.archive.astrbot.whitelist_groups;
    const { matchedEntries, canonicalEntry } = canonicalizeGroupMatch(groupObj, arr);
    if (checked) {
      if (matchedEntries.length === 0 && canonicalEntry) {
        arr.push(canonicalEntry);
      }
    } else {
      const toRemove = new Set(matchedEntries.map((x) => x.toLowerCase()));
      if (canonicalEntry) toRemove.add(canonicalEntry.toLowerCase());
      draft.archive.astrbot.whitelist_groups = arr.filter((x) => !toRemove.has(String(x || '').trim().toLowerCase()));
    }
  });
}

export function addWhitelistEntry(raw) {
  const clean = String(raw || '').trim();
  if (!clean) return false;
  let added = false;
  updateDraft((draft) => {
    const exists = draft.archive.astrbot.whitelist_groups.some((x) => x.toLowerCase() === clean.toLowerCase());
    if (!exists) {
      draft.archive.astrbot.whitelist_groups.push(clean);
      added = true;
    }
  });
  return added;
}

export function removeWhitelistEntry(indexOrValue) {
  updateDraft((draft) => {
    const arr = draft.archive.astrbot.whitelist_groups;
    if (typeof indexOrValue === 'number') {
      if (indexOrValue >= 0 && indexOrValue < arr.length) arr.splice(indexOrValue, 1);
    } else {
      const target = String(indexOrValue || '').trim().toLowerCase();
      draft.archive.astrbot.whitelist_groups = arr.filter((x) => String(x || '').trim().toLowerCase() !== target);
    }
  });
}

/**
 * Toggle a discovered private chat in `draft.archive.astrbot.private_whitelist`.
 */
export function togglePrivateWhitelist(chatObj, checked) {
  updateDraft((draft) => {
    const arr = draft.archive.astrbot.private_whitelist;
    const { matchedEntries, canonicalEntry } = canonicalizePrivateMatch(chatObj, arr);
    if (checked) {
      if (matchedEntries.length === 0 && canonicalEntry) {
        arr.push(canonicalEntry);
      }
    } else {
      const toRemove = new Set(matchedEntries.map((x) => x.toLowerCase()));
      if (canonicalEntry) toRemove.add(canonicalEntry.toLowerCase());
      draft.archive.astrbot.private_whitelist = arr.filter((x) => !toRemove.has(String(x || '').trim().toLowerCase()));
    }
  });
}

export function addPrivateWhitelistEntry(raw) {
  const clean = String(raw || '').trim();
  if (!clean) return false;
  let added = false;
  updateDraft((draft) => {
    const exists = draft.archive.astrbot.private_whitelist.some((x) => x.toLowerCase() === clean.toLowerCase());
    if (!exists) {
      draft.archive.astrbot.private_whitelist.push(clean);
      added = true;
    }
  });
  return added;
}

export function removePrivateWhitelistEntry(indexOrValue) {
  updateDraft((draft) => {
    const arr = draft.archive.astrbot.private_whitelist;
    if (typeof indexOrValue === 'number') {
      if (indexOrValue >= 0 && indexOrValue < arr.length) arr.splice(indexOrValue, 1);
    } else {
      const target = String(indexOrValue || '').trim().toLowerCase();
      draft.archive.astrbot.private_whitelist = arr.filter((x) => String(x || '').trim().toLowerCase() !== target);
    }
  });
}

/**
 * Set a single plugin's policy cleanly using canonical plugin_id.
 */
export function setPluginPolicy(pluginId, policy) {
  const pid = String(pluginId || '').trim();
  if (!pid || !PLUGIN_POLICIES.includes(policy)) return;
  updateDraft((draft) => {
    const plugins = _state.discovered.data?.plugins || [];
    const canonMap = canonicalizePluginPolicyMap(draft.archive.astrbot.plugin_policies, plugins);
    canonMap[pid] = policy;
    draft.archive.astrbot.plugin_policies = canonMap;
  });
}

/**
 * Bulk-update multiple plugins' policies in one reactive transaction.
 * @param {Record<string, string>} updates
 * @returns {number} count of actually changed entries
 */
export function setPluginPoliciesBulk(updates) {
  if (!updates || typeof updates !== 'object') return 0;
  let changed = 0;
  updateDraft((draft) => {
    const plugins = _state.discovered.data?.plugins || [];
    const canonMap = canonicalizePluginPolicyMap(draft.archive.astrbot.plugin_policies, plugins);
    for (const [pid, pol] of Object.entries(updates)) {
      if (!PLUGIN_POLICIES.includes(pol)) continue;
      if (canonMap[pid] !== pol) {
        canonMap[pid] = pol;
        changed += 1;
      }
    }
    draft.archive.astrbot.plugin_policies = canonMap;
  });
  return changed;
}

/**
 * Store discovery payload from `/api/discover` (shared by Rules Tab & Wizard Step 1!).
 */
export function setDiscoveryResult({ adapter, discovery, candidates = [], includePrivate = false }) {
  const prevDir = _state.discovered.dataDir;
  const nextDir = String(discovery?.source_dir || '');

  _state.discovered = {
    adapter: adapter || _state.draft.archive.adapter,
    data: discovery || null,
    candidates: Array.isArray(candidates) ? candidates : [],
    includePrivate: Boolean(includePrivate || (Array.isArray(discovery?.private_chats) && discovery.private_chats.length > 0)),
    loading: false,
    dataDir: nextDir,
  };

  // Preserve discovered private chats if we re-ran without includePrivate on the same data_dir
  if (includePrivate || (Array.isArray(discovery?.private_chats) && discovery.private_chats.length > 0)) {
    _state.privateChats = Array.isArray(discovery?.private_chats) ? discovery.private_chats : [];
  } else if (nextDir && prevDir && nextDir !== prevDir) {
    _state.privateChats = [];
  }

  // Canonicalize plugin policy keys against newly discovered plugin IDs
  if (discovery && Array.isArray(discovery.plugins)) {
    const hadScopeDirty = _state.dirtySections.includes('scope');
    _state.baselineDraft.archive.astrbot.plugin_policies = canonicalizePluginPolicyMap(
      _state.baselineDraft.archive.astrbot.plugin_policies,
      discovery.plugins
    );
    _state.draft.archive.astrbot.plugin_policies = canonicalizePluginPolicyMap(
      _state.draft.archive.astrbot.plugin_policies,
      discovery.plugins
    );
    if (!hadScopeDirty) recomputeDirtySections();
  }

  emit(['discovery', 'draft']);
}

export function setDiscoveryLoading(loading) {
  _state.discovered.loading = Boolean(loading);
  emit(['discovery']);
}

/** @type {AbortController | null} */
let _discoverController = null;

/**
 * Run discovery via api.js and publish result straight into the shared store.
 * Aborts any superseded in-flight discovery call so stale responses never
 * overwrite the active adapter or directory state.
 * @param {string} [adapter]
 * @param {{ path?: string, includePrivate?: boolean }} [options]
 */
export async function runDiscovery(adapter, { path = '', includePrivate = false } = {}) {
  const chosenAdapter = adapter || _state.draft.archive.adapter || 'astrbot';
  const effectivePath = path !== undefined && path !== null
    ? String(path).trim()
    : (chosenAdapter === 'folder'
      ? _state.draft.archive.folder.source_dir
      : _state.draft.archive.astrbot.data_dir);

  const wantPrivate = Boolean(
    includePrivate
    || (chosenAdapter === 'astrbot' && _state.draft.archive.astrbot.private_chat_policy === 'whitelist_only')
  );

  if (_discoverController) {
    try {
      _discoverController.abort();
    } catch (_err) {
      // ignore abort errors
    }
  }
  const controller = new AbortController();
  _discoverController = controller;

  setDiscoveryLoading(true);
  try {
    const res = await api.discover(chosenAdapter, {
      path: effectivePath,
      includePrivate: wantPrivate,
      signal: controller.signal,
    });
    if (controller.signal.aborted || _discoverController !== controller) {
      return { status: 0, ok: false, aborted: true, data: { ok: false, error: 'aborted' } };
    }
    _discoverController = null;
    if (!res.ok) {
      setDiscoveryLoading(false);
      return res;
    }
    const disc = res.data?.discovery || null;
    const candidates = Array.isArray(res.data?.candidates) ? res.data.candidates : [];

    // Auto-fill empty path in draft when backend finds one
    if (disc && disc.source_dir) {
      if (chosenAdapter === 'astrbot' && !_state.draft.archive.astrbot.data_dir.trim()) {
        setDraftPath('archive.astrbot.data_dir', disc.source_dir);
      } else if (chosenAdapter === 'folder' && !_state.draft.archive.folder.source_dir.trim()) {
        setDraftPath('archive.folder.source_dir', disc.source_dir);
      }
    }

    setDiscoveryResult({
      adapter: chosenAdapter,
      discovery: disc,
      candidates,
      includePrivate: wantPrivate,
    });
    return res;
  } catch (err) {
    const isAborted = (err && err.name === 'AbortError')
      || controller.signal.aborted
      || _discoverController !== controller;
    if (isAborted) {
      if (_discoverController === controller) {
        _discoverController = null;
        setDiscoveryLoading(false);
      }
      return { status: 0, ok: false, aborted: true, data: { ok: false, error: 'aborted' } };
    }
    _discoverController = null;
    setDiscoveryLoading(false);
    return { status: 0, ok: false, data: { ok: false, detail: String(err) } };
  }
}

/**
 * Validate current unified draft before saving.
 * @returns {{ valid: boolean, errorKey: string, errorField: string }}
 */
export function validateDraft() {
  const t = _state.draft.timing;
  const gh = _state.draft.github;
  const backupDays = Number(t.backup_interval_days);
  const warnH = Number(t.warning_hours);
  const trigH = Number(t.trigger_hours);
  const popupMin = Number(t.popup_seconds) / 60;

  if (!Number.isInteger(backupDays) || backupDays < 1 || backupDays > 365) {
    return { valid: false, errorKey: 'err.validation_backup_days', errorField: 'timing.backup_interval_days' };
  }
  if (!Number.isFinite(warnH) || !Number.isFinite(trigH) || warnH <= 0 || warnH >= trigH) {
    return { valid: false, errorKey: 'err.validation_warn_trigger', errorField: 'timing.warning_hours' };
  }
  if (!Number.isFinite(popupMin) || popupMin < 0.5) {
    return { valid: false, errorKey: 'err.validation_popup', errorField: 'timing.popup_seconds' };
  }
  if (gh.proxy_mode === 'custom' && !/^(https?|socks5h?):\/\/.+/i.test(String(gh.proxy_url || '').trim())) {
    return { valid: false, errorKey: 'err.validation_proxy_url', errorField: 'github.proxy_url' };
  }
  return { valid: true, errorKey: '', errorField: '' };
}

/**
 * Build a clean backend `POST /api/config` payload from the unified draft.
 * Pass `sections: ['scope']` from Wizard Step 1 to persist only scope changes
 * without clobbering unrelated in-progress Rules edits, or omit for full save.
 *
 * @param {{ sections?: string[] | null, syncCloud?: boolean, language?: string }} [options]
 */
export function buildConfigPatch({ sections = null, syncCloud = true, language = null } = {}) {
  const d = _state.draft;
  const include = (sec) => !Array.isArray(sections) || sections.includes(sec);
  const payload = { sync_cloud: Boolean(syncCloud) };

  if (include('profile')) {
    payload.profile = {
      brand_name: String(d.profile.brand_name || '').trim() || 'AstrBot Deadman',
      bot_name: String(d.profile.bot_name || '').trim() || 'My Companion',
      language: language || d.profile.language || 'zh',
    };
  }

  if (include('liveness')) {
    payload.activity = {
      os_idle_enabled: Boolean(d.activity.os_idle_enabled),
      astrbot_chat_enabled: Boolean(d.activity.astrbot_chat_enabled),
      astrbot_owner_ids: [...d.activity.astrbot_owner_ids],
      webhook_keepalive_enabled: Boolean(d.activity.webhook_keepalive_enabled),
    };
  }

  if (include('timing')) {
    payload.timing = {
      backup_interval_days: Math.round(Number(d.timing.backup_interval_days) || 7),
      warning_hours: Number(d.timing.warning_hours) || 48,
      trigger_hours: Number(d.timing.trigger_hours) || 72,
      popup_seconds: Math.round(Number(d.timing.popup_seconds) || 300),
      cloud_grace_minutes: Math.round(Number(d.timing.cloud_grace_minutes) || 0),
      cloud_check_interval_hours: Number(d.timing.cloud_check_interval_hours) || 3,
    };
  }

  if (include('scope') || include('crypto')) {
    payload.archive = {};
    if (include('scope')) {
      const plugins = _state.discovered.data?.plugins || [];
      const canonPolicies = canonicalizePluginPolicyMap(d.archive.astrbot.plugin_policies, plugins);
      payload.archive.adapter = d.archive.adapter;
      payload.archive.custom_denylist = [...d.archive.custom_denylist];
      payload.archive.astrbot = {
        data_dir: String(d.archive.astrbot.data_dir || '').trim(),
        whitelist_groups: [...d.archive.astrbot.whitelist_groups],
        private_chat_policy: d.archive.astrbot.private_chat_policy,
        private_whitelist: [...d.archive.astrbot.private_whitelist],
        plugin_policies: canonPolicies,
        default_unknown_plugin_policy: d.archive.astrbot.default_unknown_plugin_policy,
      };
      payload.archive.folder = {
        source_dir: String(d.archive.folder.source_dir || '').trim(),
        respect_deadmanignore: Boolean(d.archive.folder.respect_deadmanignore),
        pii_mode: d.archive.folder.pii_mode,
        exclude_globs: [...d.archive.folder.exclude_globs],
      };
    }
    if (include('crypto')) {
      payload.archive.encryption_enabled = Boolean(d.archive.encryption_enabled);
    }
  }

  if (include('notifications')) {
    const mail = d.notifications.email;
    const pendingSecrets = d.pendingSecrets && typeof d.pendingSecrets === 'object' ? d.pendingSecrets : {};
    const consumedImSecretKeys = new Set();

    const imTargets = (Array.isArray(d.notifications.post_release_im_targets)
      ? d.notifications.post_release_im_targets
      : []
    ).map((rawTarget) => {
      const norm = normalizeImTarget(rawTarget);
      const clean = stripImTargetUiFields(norm);
      const secretKey = clean.token_secret_key || '';
      const pendingByKey = secretKey && typeof pendingSecrets[secretKey] === 'string'
        ? pendingSecrets[secretKey].trim()
        : '';
      const idKey = clean.id ? `im_token_pending::${clean.id}` : '';
      const pendingById = idKey && typeof pendingSecrets[idKey] === 'string'
        ? pendingSecrets[idKey].trim()
        : '';
      const inlineToken = pendingByKey || pendingById;
      if (secretKey && pendingByKey) consumedImSecretKeys.add(secretKey);
      if (idKey && pendingById) consumedImSecretKeys.add(idKey);
      if (inlineToken) {
        clean.token = inlineToken;
      }
      return clean;
    });

    payload.notifications = {
      astrbot_im: {
        enabled: Boolean(d.notifications.astrbot_im.enabled),
        api_url: String(d.notifications.astrbot_im.api_url || '').trim(),
        target_umo: String(d.notifications.astrbot_im.target_umo || '').trim(),
      },
      desktop: {
        enabled: Boolean(d.notifications.desktop.enabled),
      },
      email: {
        enabled: Boolean(mail.enabled),
        smtp_host: String(mail.smtp_host || '').trim(),
        smtp_port: Number(mail.smtp_port) || 465,
        use_ssl: mail.security === 'ssl',
        use_starttls: mail.security === 'starttls',
        username: String(mail.username || '').trim(),
        from_addr: String(mail.from_addr || '').trim(),
        to_addrs: [...mail.to_addrs],
      },
      webhooks: d.notifications.webhooks.map((w) => normalizeWebhookEntry(w)),
      post_release_contacts: d.notifications.post_release_contacts.map((c) => normalizeWebhookEntry(c)),
      post_release_im_targets: imTargets,
      post_release_emails: [...d.notifications.post_release_emails],
      cloud_prewarning_enabled: Boolean(d.notifications.cloud_prewarning_enabled),
    };
    const smtpPw = String(d.pendingSmtpPassword || '').trim();
    if (smtpPw) payload.smtp_password = smtpPw;

    const remainingSecrets = {};
    for (const [k, v] of Object.entries(pendingSecrets)) {
      if (consumedImSecretKeys.has(k) || k.startsWith('im_token_pending::') || k.startsWith('im_token_')) {
        continue;
      }
      if (typeof v === 'string' && v.trim()) {
        remainingSecrets[k] = v;
      }
    }
    if (Object.keys(remainingSecrets).length > 0) {
      payload.secrets = remainingSecrets;
    }
  }

  if (include('proxy')) {
    payload.github = {
      proxy_mode: d.github.proxy_mode,
      proxy_url: d.github.proxy_mode === 'custom' ? String(d.github.proxy_url || '').trim() : '',
    };
  }

  return payload;
}

/**
 * Validate and persist unified draft (or targeted sections) to `/api/config`.
 * Always returns `{ ok, errorKey, detail, data }` — never swallows failures!
 *
 * @param {{ sections?: string[] | null, syncCloud?: boolean, language?: string, refreshBootstrap?: boolean }} [options]
 */
export async function saveConfigPatch({
  sections = null,
  syncCloud = true,
  language = null,
  refreshBootstrap = true,
} = {}) {
  const fullSave = !Array.isArray(sections);
  if (fullSave || sections.includes('timing') || sections.includes('proxy')) {
    const check = validateDraft();
    if (!check.valid) {
      return { ok: false, errorKey: check.errorKey, detail: '', data: null };
    }
  }

  _state.saving = true;
  emit(['dirty']);
  try {
    const patch = buildConfigPatch({ sections, syncCloud, language });
    const res = await api.saveConfig(patch);
    if (!res.ok) {
      return {
        ok: false,
        errorKey: '',
        detail: (res.data && (res.data.detail || res.data.error)) || `HTTP ${res.status}`,
        data: res.data,
      };
    }

    // Update baseline for saved sections immediately so dirty state reflects saved truth
    if (res.data && res.data.config) {
      if (_state.bootstrap && typeof _state.bootstrap === 'object') {
        _state.bootstrap = { ..._state.bootstrap, config: res.data.config };
      }
      const serverDraft = createDraftFromConfig(res.data.config);
      if (_state.discovered.data && Array.isArray(_state.discovered.data.plugins)) {
        serverDraft.archive.astrbot.plugin_policies = canonicalizePluginPolicyMap(
          serverDraft.archive.astrbot.plugin_policies,
          _state.discovered.data.plugins
        );
      }
      if (fullSave) {
        _state.baselineDraft = deepClone(serverDraft);
        _state.draft = deepClone(serverDraft);
      } else {
        // Sync only saved sections into baseline + draft while keeping other dirty edits intact
        if (sections.includes('scope')) {
          _state.baselineDraft.archive.adapter = serverDraft.archive.adapter;
          _state.baselineDraft.archive.custom_denylist = deepClone(serverDraft.archive.custom_denylist);
          _state.baselineDraft.archive.astrbot = deepClone(serverDraft.archive.astrbot);
          _state.baselineDraft.archive.folder = deepClone(serverDraft.archive.folder);
          _state.draft.archive.adapter = serverDraft.archive.adapter;
          _state.draft.archive.custom_denylist = deepClone(serverDraft.archive.custom_denylist);
          _state.draft.archive.astrbot = deepClone(serverDraft.archive.astrbot);
          _state.draft.archive.folder = deepClone(serverDraft.archive.folder);
        }
        if (sections.includes('crypto')) {
          _state.baselineDraft.archive.encryption_enabled = serverDraft.archive.encryption_enabled;
          _state.draft.archive.encryption_enabled = serverDraft.archive.encryption_enabled;
        }
        if (sections.includes('notifications')) {
          _state.baselineDraft.notifications = deepClone(serverDraft.notifications);
          _state.draft.notifications = deepClone(serverDraft.notifications);
          _state.baselineDraft.pendingSecrets = {};
          _state.draft.pendingSecrets = {};
          _state.baselineDraft.pendingSmtpPassword = '';
          _state.draft.pendingSmtpPassword = '';
        }
      }
    } else if (fullSave) {
      _state.draft.pendingSecrets = {};
      _state.draft.pendingSmtpPassword = '';
      _state.baselineDraft = deepClone(_state.draft);
    }

    _state.saving = false;
    recomputeDirtySections();
    emit(['draft', 'dirty']);

    if (refreshBootstrap) {
      // Fire background bootstrap sync non-blocking so Wizard "Save Only" / Rules
      // save toast resolves immediately (<100ms) after POST /api/config succeeds.
      api.fetchBootstrap({ refresh: false })
        .then((boot) => {
          if (boot && boot.ok && boot.data && !boot.data.auth_required) {
            hydrateFromBootstrap(boot.data, { forceSyncDraft: false });
          }
        })
        .catch(() => {
          // Non-fatal background sync error; config is already saved on server.
        });
    }

    return { ok: true, errorKey: '', detail: (res.data && res.data.cloud_detail) || '', data: res.data };
  } catch (err) {
    return { ok: false, errorKey: '', detail: String(err), data: null };
  } finally {
    if (_state.saving) {
      _state.saving = false;
      emit(['dirty']);
    }
  }
}

/* ==========================================================================
   Sealed Message Draft Helpers
   ========================================================================== */

export function setMessageDraft(text) {
  _state.messageDraft = String(text ?? '');
  _state.messageDirty = _state.messageDraft !== String(_state.message?.text || '');
  emit(['message']);
}

export function markMessageSaved(text, source) {
  _state.message = {
    text: String(text ?? _state.messageDraft),
    source: source || _state.message?.source || 'local',
  };
  _state.messageDraft = _state.message.text;
  _state.messageDirty = false;
  emit(['message']);
}
