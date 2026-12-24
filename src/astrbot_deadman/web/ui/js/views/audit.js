/**
 * AstrBot Deadman · 7-Gate Zero-Leak Audit View
 *
 * Balanced 12-col (3+4) precision matrix (ZERO orphan card!),
 * policy-scoped Gate 3 badge reflecting `private_chat_policy` & `retained_private_chat_count`,
 * hit sample disclosure, coverage telemetry, SHA-256 copy, and 1-click re-run audit.
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from '../api.js';
import * as store from '../store.js';
import { t, getLang } from '../i18n.js';
import { createIcon, mountIcon } from '../icons.js';
import { showToast } from '../ui/toast.js';
import {
  clearEl,
  formatBytes,
  formatLocalDateTime,
  formatNumber,
  setTag,
  flashCopyButton,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const DEFAULT_GATE_IDS = [
  'gate_manifest_checksums',
  'gate_excluded_paths',
  'gate_owner_and_private_identity',
  'gate_secrets_and_relays',
  'gate_sqlite_integrity_and_fts',
  'gate_os_paths_and_denylist',
  'gate_main_db_invariants',
];

let _onRerunAudit = null;

function getLocalizedPolicyLabel(policy) {
  const norm = String(policy || 'strip_all').trim().toLowerCase();
  const key = `audit.policy_label.${norm}`;
  const translated = t(key);
  if (translated && translated !== key) return translated;
  const fallbackKey = `private.mode.${norm}_short`;
  const fb = t(fallbackKey);
  return fb && fb !== fallbackKey ? fb : norm;
}

function formatGateDetail(detail) {
  const raw = String(detail || '');
  if (!raw) return '';
  const isZh = getLang() !== 'en';
  return raw.replace(
    /\s*\(\s*(strip_all|whitelist_only|keep_all)\s*\)|\b(strip_all|whitelist_only|keep_all)\b/g,
    (_match, parenPol, barePol) => {
      const pol = parenPol || barePol;
      const label = getLocalizedPolicyLabel(pol);
      if (parenPol) {
        return isZh ? `（${label}）` : ` (${label})`;
      }
      return label;
    }
  );
}

function buildGate3PolicyChip(audit, cfg) {
  const archAb = (cfg && cfg.archive && cfg.archive.astrbot) || {};
  const policy = audit.private_chat_policy || archAb.private_chat_policy || 'strip_all';
  const retained = typeof audit.retained_private_chat_count === 'number'
    ? audit.retained_private_chat_count
    : (policy === 'whitelist_only' && Array.isArray(archAb.private_whitelist) ? archAb.private_whitelist.length : 0);

  const chip = document.createElement('span');
  const label = getLocalizedPolicyLabel(policy);
  const prefix = getLang() === 'en' ? 'Policy: ' : '策略：';
  if (policy === 'whitelist_only') {
    chip.className = 'tag tag-info mono gate-policy-chip';
    chip.textContent = `${prefix}${label} (${retained})`;
  } else if (policy === 'keep_all') {
    chip.className = 'tag tag-warn mono gate-policy-chip';
    chip.textContent = `${prefix}${label} (${retained})`;
  } else {
    chip.className = 'tag tag-ok mono gate-policy-chip';
    chip.textContent = `${prefix}${label}`;
  }
  return chip;
}

export function renderAuditView() {
  const b = store.getState().bootstrap;
  if (!b) return;
  const audit = b.audit || {};
  const status = b.status || {};
  const cfg = b.config || {};
  const gates = Array.isArray(audit.gates) ? audit.gates : [];
  const passedCount = gates.filter((g) => g.passed).length;

  const heroCard = $('audit-hero-card');
  const heroLed = $('audit-hero-led');
  const heroTitle = $('audit-hero-title');
  const heroSub = $('audit-hero-sub');
  const summaryEl = $('audit-verdict-summary');
  const genAt = $('audit-generated-at');
  const ratioBadge = $('audit-ratio-badge');
  const encBadge = $('audit-encrypted-badge');
  const hitsBadge = $('audit-hits-badge');

  if (!audit.available) {
    if (heroCard) {
      heroCard.classList.remove('is-passed', 'is-failed');
    }
    if (heroLed) {
      heroLed.className = 'audit-verdict-seal';
      mountIcon(heroLed, 'shield', { size: 18 });
    }
    if (heroTitle) heroTitle.textContent = t('audit.wait_title');
    if (heroSub) heroSub.textContent = t('audit.wait_sub');
    if (summaryEl) {
      clearEl(summaryEl);
      summaryEl.classList.add('is-hidden');
    }
    if (genAt) genAt.textContent = t('audit.time_label', { time: '--' });
    if (ratioBadge) {
      ratioBadge.textContent = '-- / 7';
      ratioBadge.className = 'verdict-stamp mono tag-neutral';
    }
    setTag(encBadge, '--', 'tag-neutral');
    setTag(hitsBadge, '--', 'tag-neutral');
  } else {
    const ok = Boolean(audit.passed);
    if (heroCard) {
      heroCard.classList.toggle('is-passed', ok);
      heroCard.classList.toggle('is-failed', !ok);
    }
    if (heroLed) {
      heroLed.className = `audit-verdict-seal ${ok ? 'is-passed' : 'is-failed'}`;
      mountIcon(heroLed, ok ? 'shield-check' : 'shield-alert', { size: 18 });
    }
    if (heroTitle) heroTitle.textContent = ok ? t('audit.pass_title') : t('audit.fail_title');
    if (heroSub) heroSub.textContent = ok ? t('audit.pass_sub') : t('audit.fail_sub');
    if (summaryEl) {
      clearEl(summaryEl);
      summaryEl.classList.remove('is-hidden');
      const archCfg = cfg.archive || {};
      const addChip = (text, cls) => {
        const chip = document.createElement('span');
        chip.className = `tag mono ${cls}`;
        chip.textContent = text;
        summaryEl.appendChild(chip);
      };

      if (archCfg.adapter === 'folder') {
        addChip(t('audit.summary_folder'), 'tag-neutral');
      } else {
        const ab = archCfg.astrbot || {};
        const wlCount = Array.isArray(ab.whitelist_groups) ? ab.whitelist_groups.length : 0;
        addChip(t('audit.summary_groups', { n: wlCount }), 'tag-neutral');
        const privPolicy = audit.private_chat_policy || ab.private_chat_policy || 'strip_all';
        const privCls = privPolicy === 'strip_all' ? 'tag-ok' : privPolicy === 'whitelist_only' ? 'tag-info' : 'tag-warn';
        addChip(t('audit.summary_private', { policy: getLocalizedPolicyLabel(privPolicy) }), privCls);
      }

      const hits = audit.total_hits || 0;
      addChip(t('audit.summary_leaks', { hits }), hits === 0 ? 'tag-ok' : 'tag-danger');
      addChip(
        audit.encrypted ? t('audit.encrypted_yes') : t('audit.encrypted_no'),
        audit.encrypted ? 'tag-ok' : 'tag-neutral'
      );
    }
    if (genAt) genAt.textContent = t('audit.time_label', { time: formatLocalDateTime(audit.created_at_utc) });
    if (ratioBadge) {
      ratioBadge.textContent = `${passedCount} / ${gates.length || 7}`;
      ratioBadge.className = `verdict-stamp mono ${ok ? 'tag-ok' : 'tag-danger'}`;
    }
    setTag(
      encBadge,
      audit.encrypted ? t('audit.encrypted_yes') : t('audit.encrypted_no'),
      audit.encrypted ? 'tag-ok' : 'tag-neutral'
    );
    setTag(
      hitsBadge,
      t('audit.total_hits_label', { hits: audit.total_hits || 0 }),
      (audit.total_hits || 0) === 0 ? 'tag-ok' : 'tag-danger'
    );
  }

  // Balanced 12-Col (3+4) 7-Gate Matrix
  const grid = $('audit-gates-grid');
  if (grid) {
    clearEl(grid);
    const displayGates = gates.length
      ? gates
      : DEFAULT_GATE_IDS.map((id) => ({ gate_id: id, passed: null, hits: null, detail: '', samples: [] }));

    displayGates.forEach((g) => {
      const card = document.createElement('article');
      const hasVal = g.passed !== null && g.passed !== undefined;
      card.className = `panel gate-card${!hasVal ? '' : g.passed ? ' is-passed' : ' is-failed'}`;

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
      if (!hasVal) {
        badge.textContent = '--';
      } else if (g.passed) {
        badge.appendChild(createIcon('check', { size: 11, strokeWidth: 2.3 }));
        const lbl = document.createElement('span');
        lbl.textContent = t('audit.gate_pass');
        badge.appendChild(lbl);
      } else {
        badge.textContent = t('audit.gate_fail');
      }

      top.appendChild(titleSpan);
      top.appendChild(badge);
      card.appendChild(top);

      const val = document.createElement('div');
      val.className = `gate-val mono ${!hasVal ? '' : g.passed ? 'is-ok' : 'is-danger'}`;
      if (!hasVal) {
        val.textContent = '--';
      } else if (g.passed) {
        val.textContent = t('audit.gate_zero_leaks');
      } else {
        val.textContent = t('audit.gate_risk_hits', { hits: g.hits ?? 0 });
      }
      card.appendChild(val);

      // Gate 3 policy-scoped indicator pill
      if (g.gate_id === 'gate_owner_and_private_identity') {
        card.appendChild(buildGate3PolicyChip(audit, cfg));
      }

      const desc = document.createElement('p');
      desc.className = 'gate-desc';
      const i18nDescKey = `gate.${g.gate_id}.desc`;
      const resolvedDesc = t(i18nDescKey);
      desc.textContent = resolvedDesc !== i18nDescKey ? resolvedDesc : (g.detail || g.gate_id);
      card.appendChild(desc);

      if (g.detail && resolvedDesc !== i18nDescKey) {
        const det = document.createElement('p');
        det.className = 'gate-detail mono';
        det.textContent = formatGateDetail(g.detail);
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

      grid.appendChild(card);
    });
  }

  const setText = (id, v) => {
    const el = $(id);
    if (el) el.textContent = v;
  };
  setText('stat-files-scanned', audit.available ? formatNumber(audit.scanned_files) : '--');
  setText('stat-tables-scanned', audit.available ? formatNumber(audit.scanned_sqlite_files) : '--');
  setText('stat-total-hits', audit.available ? formatNumber(audit.total_hits) : '--');
  setText('stat-zip-size', formatBytes(status.last_backup_size_bytes));

  const sha = audit.archive_sha256 || status.last_backup_sha256 || '';
  setText('audit-sha256', sha || '--');
  const copyBtn = $('btn-copy-sha');
  if (copyBtn) {
    copyBtn.disabled = !sha;
    copyBtn.dataset.sha = sha;
  }
}

export function initAudit({ onRerunAudit } = {}) {
  _onRerunAudit = typeof onRerunAudit === 'function' ? onRerunAudit : null;

  const copyBtn = $('btn-copy-sha');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      const ok = await api.copyText(copyBtn.dataset.sha);
      flashCopyButton(copyBtn, ok);
      showToast(t(ok ? 'toast.copy_ok' : 'toast.copy_fail'), ok ? 'ok' : 'warn', 2200);
    });
  }

  const rerunBtn = $('btn-rerun-audit');
  if (rerunBtn) {
    rerunBtn.addEventListener('click', () => {
      if (_onRerunAudit) _onRerunAudit();
    });
  }
}
