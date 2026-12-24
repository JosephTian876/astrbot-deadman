/**
 * AstrBot Deadman · Shared Formatting & Pure DOM Helpers
 * Zero raw HTML injection, 100% locale-aware (zh / en), shared across all views.
 */

import { t, getLang } from './i18n.js';
import { createIcon, mountIcon } from './icons.js';
import { setTooltip } from './ui/tooltip.js';

export function isFiniteNum(v) {
  return typeof v === 'number' && Number.isFinite(v);
}

export function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

export function pad2(n) {
  return String(Math.floor(Math.abs(n))).padStart(2, '0');
}

export function clearEl(el) {
  if (!el) return;
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function isSafeHttpUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url.trim());
}

export function setSafeHref(anchorEl, url) {
  if (!anchorEl) return;
  if (isSafeHttpUrl(url)) {
    anchorEl.href = url.trim();
    anchorEl.removeAttribute('aria-disabled');
  } else {
    anchorEl.removeAttribute('href');
    anchorEl.setAttribute('aria-disabled', 'true');
  }
}

export function formatBytes(bytes) {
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

export function formatNumber(n) {
  if (!isFiniteNum(n)) return '--';
  return n.toLocaleString(getLang() === 'en' ? 'en-US' : 'zh-CN');
}

export function formatClock(dateObj) {
  if (!(dateObj instanceof Date) || Number.isNaN(dateObj.getTime())) return '--:--:--';
  return `${pad2(dateObj.getHours())}:${pad2(dateObj.getMinutes())}:${pad2(dateObj.getSeconds())}`;
}

export function formatLocalDateTime(isoStr, shortYear = false) {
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

/**
 * Split remaining seconds into padded H / M / S segments for the breathing-colon clock.
 * @param {number} totalSec
 * @returns {{ h: string, m: string, s: string }}
 */
export function formatBigHMSParts(totalSec) {
  if (!isFiniteNum(totalSec)) return { h: '--', m: '--', s: '--' };
  const s = Math.max(0, Math.floor(totalSec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const hStr = h < 100 ? pad2(h) : String(h);
  return { h: hStr, m: pad2(m), s: pad2(sec) };
}

export function formatCompactCountdown(hours) {
  if (!isFiniteNum(hours)) return '--';
  const isEn = getLang() === 'en';
  if (hours <= 0) return isEn ? 'Imminent' : '即将执行';
  const totalMin = Math.floor(hours * 60);
  const days = Math.floor(totalMin / 1440);
  const remH = Math.floor((totalMin % 1440) / 60);
  const remM = totalMin % 60;
  if (days >= 1) return isEn ? `${days}d ${remH}h` : `${days}天 ${remH}小时`;
  if (remH >= 1) return isEn ? `${remH}h ${remM}m` : `${remH}小时 ${remM}分`;
  return isEn ? `${Math.max(1, remM)}m` : `${Math.max(1, remM)}分钟`;
}

export function formatIdleCompact(seconds) {
  if (!isFiniteNum(seconds)) return '--';
  const isEn = getLang() === 'en';
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return isEn ? `${s}s` : `${s} 秒`;
  const m = Math.floor(s / 60);
  if (m < 60) return isEn ? `${m}m ${s % 60}s` : `${m} 分 ${s % 60} 秒`;
  const h = Math.floor(m / 60);
  if (h < 24) return isEn ? `${h}h ${m % 60}m` : `${h} 小时 ${m % 60} 分`;
  const d = Math.floor(h / 24);
  return isEn ? `${d}d ${h % 24}h` : `${d} 天 ${h % 24} 小时`;
}

export function formatPopupShort(popupSeconds) {
  const mins = isFiniteNum(popupSeconds) ? popupSeconds / 60 : 5;
  return Number.isInteger(mins) ? `${mins}m` : `${mins.toFixed(1)}m`;
}

export function deriveMonogram(brandName) {
  const clean = String(brandName || 'AD').trim();
  const parts = clean.split(/[\s\-_/]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return clean.slice(0, 2).toUpperCase() || 'AD';
}

export function mapAliveSource(src) {
  if (!src || typeof src !== 'string') return '--';
  const isEn = getLang() === 'en';
  const key = src.toLowerCase();
  if (key.includes('os_idle') || key.includes('input')) return isEn ? 'OS Idle' : '本机键鼠';
  if (key.includes('chat') || key.includes('astrbot')) return isEn ? 'AstrBot Chat' : 'AstrBot 对话';
  if (key.includes('webhook')) return isEn ? 'Webhook' : 'Webhook 保活';
  if (key.includes('resume')) return isEn ? 'Manual Resume' : '恢复计时';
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

export function setTag(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `tag ${variant} mono`;
}

export function setModeBadge(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `mode-badge ${variant} mono`;
}

export function maskUrlDisplay(url) {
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

export function parseCsvList(str) {
  return String(str || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function evaluatePassphraseStrength(val) {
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

/**
 * Wire a show/hide eye toggle button onto a password input (pure DOM + tooltip).
 * @param {HTMLInputElement | null} inputEl
 * @param {HTMLButtonElement | null} btnEl
 */
export function wirePasswordToggle(inputEl, btnEl) {
  if (!inputEl || !btnEl || btnEl.dataset.pwWired === '1') return;
  btnEl.dataset.pwWired = '1';

  const sync = () => {
    const shown = inputEl.type === 'text';
    const label = t(shown ? 'common.hide_secret' : 'common.show_secret');
    btnEl.setAttribute('aria-label', label);
    btnEl.setAttribute('aria-pressed', shown ? 'true' : 'false');
    setTooltip(btnEl, { body: label });
    mountIcon(btnEl, shown ? 'eye-off' : 'eye', { size: 15 });
  };

  btnEl.addEventListener('click', () => {
    inputEl.type = inputEl.type === 'password' ? 'text' : 'password';
    sync();
    inputEl.focus();
  });

  sync();
  btnEl._syncPwLabel = sync;
}

/**
 * Refresh localized aria/tooltip labels on all wired password toggles.
 */
export function refreshPasswordToggles(root = document) {
  if (!root || typeof root.querySelectorAll !== 'function') return;
  root.querySelectorAll('.hw-pw-toggle').forEach((btn) => {
    if (typeof btn._syncPwLabel === 'function') btn._syncPwLabel();
  });
}

/**
 * Inline morphing copy feedback (`copy` -> emerald `check` + `common.copied`)
 * with exact subpixel float `width` lock (0.00px horizontal layout jitter)
 * and deterministic restore.
 *
 * @param {HTMLElement | null} btnEl
 * @param {boolean} ok
 * @param {{ durationMs?: number }} [options]
 */
export function flashCopyButton(btnEl, ok, { durationMs = 1600 } = {}) {
  if (!ok || !btnEl) return;

  if (btnEl._copyTimer) {
    window.clearTimeout(btnEl._copyTimer);
    btnEl._copyTimer = null;
  }

  if (!btnEl._copyOrig) {
    const rect = btnEl.getBoundingClientRect();
    const origW = rect.width > 0 ? rect.width : 0;
    const origInlineWidth = btnEl.style.width;
    const iconSlot = btnEl.querySelector('[data-icon]');
    const directSvg = !iconSlot ? btnEl.querySelector('svg') : null;
    const iconName = (iconSlot && iconSlot.getAttribute('data-icon')) || 'copy';
    const iconSize = Number(
      (iconSlot && iconSlot.getAttribute('data-icon-size'))
        || (directSvg && directSvg.getAttribute('width'))
        || 12
    );
    const labelEl = btnEl.querySelector('[data-i18n]')
      || Array.from(btnEl.children).find((c) => c.tagName === 'SPAN' && !c.hasAttribute('data-icon'))
      || null;
    const labelKey = labelEl ? labelEl.getAttribute('data-i18n') : null;
    const labelText = labelEl ? labelEl.textContent : '';

    btnEl._copyOrig = {
      origInlineWidth,
      iconSlot,
      directSvg,
      iconName,
      iconSize,
      labelEl,
      labelKey,
      labelText,
    };
    if (origW > 0) {
      btnEl.style.width = `${origW.toFixed(2)}px`;
    }
  }

  const orig = btnEl._copyOrig;
  const checkSvg = createIcon('check', {
    size: orig.iconSize,
    className: 'icon-svg copy-check-pop',
  });
  if (orig.iconSlot) {
    clearEl(orig.iconSlot);
    orig.iconSlot.appendChild(checkSvg);
  } else if (orig.directSvg) {
    const curSvg = btnEl.querySelector('svg');
    if (curSvg) curSvg.replaceWith(checkSvg);
  }
  if (orig.labelEl) {
    orig.labelEl.textContent = t('common.copied');
  }
  btnEl.classList.add('is-copied');

  btnEl._copyTimer = window.setTimeout(() => {
    btnEl._copyTimer = null;
    const saved = btnEl._copyOrig;
    btnEl._copyOrig = null;
    btnEl.classList.remove('is-copied');
    btnEl.style.width = saved ? saved.origInlineWidth : '';
    if (!saved) return;

    if (saved.iconSlot) {
      clearEl(saved.iconSlot);
      saved.iconSlot.appendChild(createIcon(saved.iconName, { size: saved.iconSize }));
    } else if (saved.directSvg) {
      const curSvg = btnEl.querySelector('svg');
      if (curSvg) curSvg.replaceWith(saved.directSvg);
    }
    if (saved.labelEl) {
      const dynKey = saved.labelEl.getAttribute('data-i18n') || saved.labelKey;
      saved.labelEl.textContent = dynKey ? t(dynKey) : saved.labelText;
    }
  }, durationMs);
}

/**
 * Resolve locale-aware plugin display name & description from DiscoveredPlugin metadata.
 * Priority: plugin.i18n[locale] -> zh: display_name / en: display_name_en -> display_name -> plugin_id.
 */
export function resolvePluginMeta(plugin) {
  const lang = getLang();
  const isEn = lang === 'en';
  const i18n = plugin && plugin.i18n && typeof plugin.i18n === 'object' ? plugin.i18n : {};
  const locEntry = isEn
    ? (i18n['en-US'] || i18n.en || i18n.en_US || null)
    : (i18n['zh-CN'] || i18n.zh || i18n.zh_CN || null);

  let name = '';
  if (locEntry && locEntry.display_name) {
    name = String(locEntry.display_name).trim();
  } else if (isEn) {
    name = String(plugin.display_name_en || plugin.display_name || plugin.plugin_id || '').trim();
  } else {
    name = String(plugin.display_name || plugin.plugin_id || '').trim();
  }
  if (!name) name = String(plugin.plugin_id || '');

  let desc = '';
  if (locEntry && (locEntry.short_desc || locEntry.desc || locEntry.description)) {
    desc = String(locEntry.short_desc || locEntry.desc || locEntry.description).trim();
  } else {
    desc = String(plugin.description || '').trim();
  }

  return { name, desc };
}
