/**
 * AstrBot Deadman · Sonner-Style Hover-Fanning Stacked Toast Deck
 *
 * Adapted from Sonner's stacked-deck notification pattern (MIT License).
 * Features:
 * - Smooth spring stacked deck (up to 5 visible items) that fans out on hover/focus
 * - Semantic Lucide SVG icons built via pure DOM APIs
 * - Auto-dismiss progress bar that pauses seamlessly on hover/focus
 * - Click-to-dismiss + optional inline action button
 */

import { createIcon } from '../icons.js';

const MAX_VISIBLE = 5;
const STACK_GAP_COLLAPSED = 10;
const STACK_GAP_EXPANDED = 8;
const COLLAPSE_DEBOUNCE_MS = 80;

const TYPE_ICON = {
  ok: 'check-circle',
  warn: 'alert-triangle',
  danger: 'x-circle',
  info: 'info',
};

let _nextId = 1;
let _expanded = false;
let _deckEl = null;
let _stackHost = null;
let _collapseTimer = null;

/**
 * @typedef {{
 *   id: number,
 *   el: HTMLElement,
 *   progressEl: HTMLElement | null,
 *   duration: number,
 *   remaining: number,
 *   startedAt: number,
 *   timerId: number | null,
 *   leaving: boolean,
 * }} ToastItem
 */

/** @type {ToastItem[]} newest first (index 0 is front toast) */
const _items = [];

function cancelCollapse() {
  if (_collapseTimer !== null) {
    window.clearTimeout(_collapseTimer);
    _collapseTimer = null;
  }
}

function scheduleCollapse() {
  cancelCollapse();
  _collapseTimer = window.setTimeout(() => {
    _collapseTimer = null;
    setExpanded(false);
  }, COLLAPSE_DEBOUNCE_MS);
}

function ensureDeck() {
  if (_deckEl && _deckEl.isConnected) return _deckEl;

  let host = document.getElementById('toast-stack');
  if (!host) {
    host = document.createElement('div');
    host.id = 'toast-stack';
    host.className = 'toast-stack';
    host.setAttribute('aria-live', 'polite');
    host.setAttribute('aria-atomic', 'false');
    document.body.appendChild(host);
  }
  _stackHost = host;

  let deck = host.querySelector('.toast-deck');
  if (!deck) {
    deck = document.createElement('div');
    deck.className = 'toast-deck';
    host.appendChild(deck);
  }
  _deckEl = deck;

  if (!host.dataset.toastBound) {
    host.dataset.toastBound = '1';
    host.addEventListener('pointerenter', () => {
      cancelCollapse();
      setExpanded(true);
    });
    host.addEventListener('pointerleave', () => {
      scheduleCollapse();
    });
    host.addEventListener('focusin', () => {
      cancelCollapse();
      setExpanded(true);
    });
    host.addEventListener('focusout', (ev) => {
      if (!host.contains(ev.relatedTarget)) {
        scheduleCollapse();
      }
    });
  }
  return deck;
}

function setExpanded(expanded) {
  if (expanded) cancelCollapse();
  if (_expanded === expanded) return;
  _expanded = expanded;
  if (_expanded) {
    pauseAllTimers();
  } else {
    resumeAllTimers();
  }
  layoutDeck();
}

function pauseAllTimers() {
  const now = performance.now();
  for (const item of _items) {
    if (item.timerId !== null) {
      window.clearTimeout(item.timerId);
      item.timerId = null;
      item.remaining = Math.max(200, item.remaining - (now - item.startedAt));
    }
    if (item.progressEl && item.duration > 0) {
      const ratio = Math.max(0, Math.min(1, item.remaining / item.duration));
      item.progressEl.style.transition = 'none';
      item.progressEl.style.transform = `scaleX(${ratio.toFixed(4)})`;
    }
  }
}

function resumeAllTimers() {
  for (const item of _items) {
    if (item.leaving || item.duration <= 0) continue;
    startTimer(item);
  }
}

function startTimer(item) {
  if (item.duration <= 0 || item.leaving) return;
  if (item.timerId !== null) window.clearTimeout(item.timerId);
  item.startedAt = performance.now();
  if (item.progressEl) {
    const startRatio = Math.max(0, Math.min(1, item.remaining / item.duration));
    item.progressEl.style.transition = 'none';
    item.progressEl.style.transform = `scaleX(${startRatio.toFixed(4)})`;
    void item.progressEl.offsetWidth;
    item.progressEl.style.transition = `transform ${Math.round(item.remaining)}ms linear`;
    item.progressEl.style.transform = 'scaleX(0)';
  }
  item.timerId = window.setTimeout(() => {
    item.timerId = null;
    dismissToast(item.id);
  }, item.remaining);
}

function layoutDeck() {
  if (!_deckEl) return;
  const hasItems = _items.length > 0;
  let expandedOffset = 0;
  let visibleCount = 0;

  if (_stackHost) {
    _stackHost.classList.toggle('has-items', hasItems);
    _stackHost.classList.toggle('is-expanded', hasItems && _expanded);
  }
  _deckEl.classList.toggle('has-items', hasItems);
  _deckEl.classList.toggle('is-expanded', hasItems && _expanded);

  _items.forEach((item, index) => {
    const visible = index < MAX_VISIBLE;
    const h = item.el.offsetHeight || 48;

    if (_expanded) {
      item.el.style.setProperty('--toast-y', `${-expandedOffset}px`);
      item.el.style.setProperty('--toast-scale', '1');
      item.el.style.setProperty('--toast-opacity', visible ? '1' : '0');
      if (visible) {
        expandedOffset += h + STACK_GAP_EXPANDED;
        visibleCount += 1;
      }
    } else {
      const y = -index * STACK_GAP_COLLAPSED;
      const scale = Math.max(0.84, 1 - index * 0.045);
      const opacity = visible ? Math.max(0.38, 1 - index * 0.16) : 0;
      item.el.style.setProperty('--toast-y', `${y}px`);
      item.el.style.setProperty('--toast-scale', scale.toFixed(3));
      item.el.style.setProperty('--toast-opacity', opacity.toFixed(2));
      if (visible) visibleCount += 1;
    }

    item.el.style.setProperty('--toast-z', String(100 - index));
    item.el.style.pointerEvents = visible && !item.leaving ? 'auto' : 'none';
  });

  if (_stackHost) {
    if (!hasItems) {
      _deckEl.style.height = '0px';
      return;
    }
    const frontHeight = _items[0] ? (_items[0].el.offsetHeight || 48) : 0;
    const expandedTotal = visibleCount > 0 ? Math.max(frontHeight, expandedOffset - STACK_GAP_EXPANDED) : 0;
    const collapsedTotal = frontHeight + Math.min(_items.length - 1, MAX_VISIBLE - 1) * STACK_GAP_COLLAPSED;
    const totalHeight = _expanded ? expandedTotal : collapsedTotal;
    _deckEl.style.height = `${Math.max(0, totalHeight)}px`;
  }
}

/**
 * Show a toast notification.
 * Supports both legacy signature `showToast(msg, 'ok', 3600)` and rich options object.
 *
 * @param {string} message
 * @param {'info'|'ok'|'warn'|'danger' | {
 *   type?: 'info'|'ok'|'warn'|'danger',
 *   title?: string,
 *   duration?: number,
 *   action?: { label: string, onClick: () => void } | null,
 * }} [optionsOrType='info']
 * @param {number} [durationMs=3800]
 * @returns {number} toast id
 */
export function showToast(message, optionsOrType = 'info', durationMs = 3800) {
  const deck = ensureDeck();
  const opts = typeof optionsOrType === 'string'
    ? { type: optionsOrType, duration: durationMs }
    : { type: 'info', duration: durationMs, ...(optionsOrType || {}) };

  const type = ['ok', 'warn', 'danger', 'info'].includes(opts.type) ? opts.type : 'info';
  const duration = typeof opts.duration === 'number' ? opts.duration : durationMs;
  const id = _nextId++;

  const el = document.createElement('div');
  el.className = `toast toast-${type} is-entering`;
  el.setAttribute('role', type === 'danger' ? 'alert' : 'status');

  const iconWrap = document.createElement('span');
  iconWrap.className = 'toast-icon';
  iconWrap.appendChild(createIcon(TYPE_ICON[type], { size: 16 }));

  const body = document.createElement('div');
  body.className = 'toast-body';

  if (opts.title) {
    const titleEl = document.createElement('div');
    titleEl.className = 'toast-title';
    titleEl.textContent = String(opts.title);
    body.appendChild(titleEl);
  }

  const msgEl = document.createElement('div');
  msgEl.className = 'toast-msg';
  msgEl.textContent = String(message || '');
  body.appendChild(msgEl);

  if (opts.action && opts.action.label && typeof opts.action.onClick === 'function') {
    const actBtn = document.createElement('button');
    actBtn.type = 'button';
    actBtn.className = 'hw-btn hw-btn-micro mt-6';
    actBtn.textContent = String(opts.action.label);
    actBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      opts.action.onClick();
      dismissToast(id);
    });
    body.appendChild(actBtn);
  }

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'toast-close';
  closeBtn.setAttribute('aria-label', 'Dismiss');
  closeBtn.appendChild(createIcon('x', { size: 14 }));
  closeBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    dismissToast(id);
  });

  el.appendChild(iconWrap);
  el.appendChild(body);
  el.appendChild(closeBtn);

  let progressEl = null;
  if (duration > 0) {
    progressEl = document.createElement('div');
    progressEl.className = 'toast-progress';
    el.appendChild(progressEl);
  }

  el.addEventListener('click', () => dismissToast(id));

  /** @type {ToastItem} */
  const item = {
    id,
    el,
    progressEl,
    duration,
    remaining: duration,
    startedAt: 0,
    timerId: null,
    leaving: false,
  };

  _items.unshift(item);
  deck.appendChild(el);

  // Enforce hard cap by smoothly dismissing overflow tail
  while (_items.length > MAX_VISIBLE + 2) {
    const oldest = _items[_items.length - 1];
    if (oldest) dismissToast(oldest.id);
    else break;
  }

  requestAnimationFrame(() => {
    el.classList.remove('is-entering');
    layoutDeck();
    if (!_expanded && item.duration > 0) {
      startTimer(item);
    }
  });

  return id;
}

/**
 * Dismiss a specific toast by ID.
 * @param {number} id
 */
export function dismissToast(id) {
  const idx = _items.findIndex((t) => t.id === id);
  if (idx < 0) return;
  const [item] = _items.splice(idx, 1);
  if (item.timerId !== null) {
    window.clearTimeout(item.timerId);
    item.timerId = null;
  }
  item.leaving = true;
  item.el.classList.add('is-leaving');
  layoutDeck();
  window.setTimeout(() => {
    item.el.remove();
    if (_items.length === 0) {
      cancelCollapse();
      _expanded = false;
    }
    layoutDeck();
  }, 240);
}

/** Dismiss all active toasts immediately. */
export function clearToasts() {
  const ids = _items.map((item) => item.id);
  ids.forEach((id) => dismissToast(id));
}
