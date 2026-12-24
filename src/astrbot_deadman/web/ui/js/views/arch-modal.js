/**
 * AstrBot Deadman · Interactive 4-Scenario Architecture SVG Modal
 *
 * Highlights active system nodes & drives animated stroke-dashoffset signal
 * flow along active paths across 4 scenarios (daily / idle / offline / mobile).
 * Full zh/EN dynamic re-render, pure createElementNS DOM construction.
 */

import { t } from '../i18n.js';
import { createSegmented } from '../ui/segmented.js';
import { openModal, closeModal } from '../ui/modal.js';
import { clearEl } from '../format.js';

const $ = (id) => document.getElementById(id);

const SCENARIO_ALIASES = {
  normal: 'daily',
  pc_off: 'offline',
  phone: 'mobile',
  trigger: 'idle',
};

const ARCH_SCENARIOS = {
  daily: {
    tone: 'ok',
    nodes: { local: 'is-active', vault: 'is-active' },
    edges: { 'local-vault': 'is-active' },
  },
  idle: {
    tone: 'warn',
    nodes: { local: 'is-warn', vault: 'is-warn', mobile: 'is-warn', release: 'is-danger' },
    edges: { 'local-mobile': 'is-warn', 'local-vault': 'is-warn', 'vault-release': 'is-danger' },
  },
  offline: {
    tone: 'danger',
    nodes: { vault: 'is-warn', mobile: 'is-warn', release: 'is-danger' },
    edges: { 'vault-mobile': 'is-warn', 'vault-release': 'is-danger', 'release-mobile': 'is-danger' },
  },
  mobile: {
    tone: 'ok',
    nodes: { mobile: 'is-active', vault: 'is-active' },
    edges: { 'mobile-vault': 'is-active' },
  },
};

const EDGE_MARKER_MAP = {
  'is-active': 'url(#arch-arrow-ok)',
  'is-warn': 'url(#arch-arrow-warn)',
  'is-danger': 'url(#arch-arrow-danger)',
};

const ARCH_EDGES = [
  'local-vault',
  'vault-release',
  'local-mobile',
  'mobile-vault',
  'vault-mobile',
  'release-mobile',
];

let _currentScenario = 'daily';
let _segWidget = null;
let _explainAnimTimer = null;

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

function mountScenarioTabs() {
  const mount = $('arch-scenario-mount');
  if (!mount) return;
  if (_segWidget) {
    _segWidget.destroy();
    _segWidget = null;
  }
  clearEl(mount);
  _segWidget = createSegmented({
    value: _currentScenario,
    role: 'tablist',
    ariaLabel: t('arch.title'),
    size: 'sm',
    fullWidth: true,
    equalWidth: true,
    options: [
      { value: 'daily', label: t('arch.sc_daily') },
      { value: 'idle', label: t('arch.sc_idle') },
      { value: 'offline', label: t('arch.sc_offline') },
      { value: 'mobile', label: t('arch.sc_mobile') },
    ],
    onChange(nextVal) {
      selectArchScenario(nextVal);
    },
  });
  mount.appendChild(_segWidget.element);
}

export function selectArchScenario(scenario, { animate = true } = {}) {
  const mapped = SCENARIO_ALIASES[scenario] || scenario;
  const key = ARCH_SCENARIOS[mapped] ? mapped : 'daily';
  const changed = key !== _currentScenario;
  _currentScenario = key;
  const cfg = ARCH_SCENARIOS[key];

  if (_segWidget) _segWidget.setValue(key, { silent: true });

  ['local', 'vault', 'release', 'mobile'].forEach((n) => {
    const el = $(`arch-node-${n}`);
    if (!el) return;
    el.classList.remove('is-active', 'is-warn', 'is-danger');
    if (cfg.nodes[n]) el.classList.add(cfg.nodes[n]);
  });

  ARCH_EDGES.forEach((e) => {
    const flowEl = $(`arch-path-${e}`);
    const railEl = $(`arch-rail-${e}`);
    const stateCls = cfg.edges[e];

    if (railEl) {
      railEl.classList.remove('is-active', 'is-warn', 'is-danger');
      if (stateCls) {
        railEl.classList.add(stateCls);
        railEl.removeAttribute('marker-end');
      } else {
        railEl.setAttribute('marker-end', 'url(#arch-arrow-idle)');
      }
    }

    if (flowEl) {
      flowEl.classList.remove('is-active', 'is-warn', 'is-danger');
      if (stateCls) {
        flowEl.classList.add(stateCls);
        flowEl.setAttribute('marker-end', EDGE_MARKER_MAP[stateCls] || 'url(#arch-arrow-idle)');
      } else if (railEl) {
        flowEl.removeAttribute('marker-end');
      } else {
        flowEl.setAttribute('marker-end', 'url(#arch-arrow-idle)');
      }
    }
  });

  const explainEl = $('arch-explain') || document.querySelector('.arch-explain');
  if (explainEl) {
    explainEl.dataset.tone = cfg.tone || 'ok';
  }

  const titleEl = $('arch-sc-title');
  const descEl = $('arch-sc-desc');
  if (titleEl) titleEl.textContent = t(`arch.sc_${key}_title`);
  if (descEl) descEl.textContent = t(`arch.sc_${key}_desc`);

  const innerEl = $('arch-explain-inner');
  if (innerEl && animate && changed) {
    if (_explainAnimTimer !== null) {
      window.clearTimeout(_explainAnimTimer);
      _explainAnimTimer = null;
    }
    innerEl.classList.remove('is-entering', 'is-swapping');
    void innerEl.offsetWidth;
    innerEl.classList.add('is-entering');
    _explainAnimTimer = window.setTimeout(() => {
      _explainAnimTimer = null;
      innerEl.classList.remove('is-entering');
    }, 220);
  }
}

export function renderArchModal() {
  mountScenarioTabs();

  const setText = (id, key) => {
    const el = $(id);
    if (el) el.textContent = t(key);
  };
  setText('arch-svg-local', 'arch.svg_local');
  setSvgMultilineText($('arch-svg-local-sub'), t('arch.svg_local_sub'));
  setText('arch-svg-vault', 'arch.svg_vault');
  setSvgMultilineText($('arch-svg-vault-sub'), t('arch.svg_vault_sub'));
  setText('arch-svg-release', 'arch.svg_release');
  setSvgMultilineText($('arch-svg-release-sub'), t('arch.svg_release_sub'));
  setText('arch-svg-mobile', 'arch.svg_mobile');
  setSvgMultilineText($('arch-svg-mobile-sub'), t('arch.svg_mobile_sub'));

  selectArchScenario(_currentScenario, { animate: false });
}

export function openArchModal() {
  renderArchModal();
  openModal('modal-arch');
  requestAnimationFrame(() => {
    if (_segWidget) _segWidget.refresh();
  });
}

export function initArchModal() {
  const closeIds = ['btn-close-arch', 'btn-arch-done'];
  closeIds.forEach((id) => {
    const btn = $(id);
    if (btn) btn.addEventListener('click', () => closeModal('modal-arch'));
  });
  renderArchModal();
}
