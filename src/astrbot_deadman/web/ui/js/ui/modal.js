/**
 * AstrBot Deadman · Stackable ARIA Modal Manager
 *
 * Features:
 * - Multi-modal stack (e.g. Confirm dialog above Wizard or Webhook editor)
 * - Body scroll lock with scrollbar-width compensation (zero layout shift)
 * - Full Tab / Shift+Tab focus trap & automatic focus restoration on close
 * - GPU-composited spring enter/exit transitions (prefers-reduced-motion aware)
 * - Escape key & backdrop-click handling (configurable per modal)
 * - Async `beforeClose` dirty-guard hook
 */

import { hideTooltip } from './tooltip.js';

const FOCUSABLE_SELECTOR = [
  'a[href]:not([aria-disabled="true"])',
  'button:not([disabled]):not([tabindex="-1"])',
  'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
  'select:not([disabled]):not([tabindex="-1"])',
  'textarea:not([disabled]):not([tabindex="-1"])',
  'details > summary:not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

/**
 * @typedef {{
 *   el: HTMLElement,
 *   dismissable: boolean,
 *   closeOnBackdrop: boolean,
 *   previousFocus: HTMLElement | null,
 *   beforeClose: (() => boolean | Promise<boolean>) | null,
 *   onClose: (() => void) | null,
 *   closing: boolean,
 * }} ModalEntry
 */

/** @type {ModalEntry[]} */
const _stack = [];
let _initialized = false;
let _savedBodyPaddingRight = '';

function resolveEl(elOrId) {
  if (!elOrId) return null;
  if (typeof elOrId === 'string') return document.getElementById(elOrId);
  return elOrId instanceof HTMLElement ? elOrId : null;
}

function prefersReducedMotion() {
  return typeof window !== 'undefined'
    && typeof window.matchMedia === 'function'
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter((node) => {
    if (!(node instanceof HTMLElement)) return false;
    if (node.closest('.is-hidden, [hidden], [inert]')) return false;
    const style = window.getComputedStyle(node);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    return true;
  });
}

function syncBodyScrollLock() {
  const anyOpen = _stack.length > 0;
  if (anyOpen && !document.body.classList.contains('is-modal-open')) {
    const scrollbarW = window.innerWidth - document.documentElement.clientWidth;
    _savedBodyPaddingRight = document.body.style.paddingRight || '';
    if (scrollbarW > 0) {
      document.body.style.paddingRight = `${scrollbarW}px`;
    }
    document.body.classList.add('is-modal-open');
  } else if (!anyOpen && document.body.classList.contains('is-modal-open')) {
    document.body.classList.remove('is-modal-open');
    document.body.style.paddingRight = _savedBodyPaddingRight;
  }
}

function updateZIndices() {
  _stack.forEach((entry, idx) => {
    entry.el.style.zIndex = String(200 + idx * 10);
  });
}

function handleDocumentKeydown(ev) {
  if (_stack.length === 0) return;
  const top = _stack[_stack.length - 1];
  if (!top) return;

  if (ev.key === 'Escape') {
    if (!top.dismissable) return;
    ev.preventDefault();
    ev.stopPropagation();
    closeModal(top.el);
    return;
  }

  if (ev.key === 'Tab') {
    const dialogBox = top.el.querySelector('.modal-box') || top.el;
    const focusables = getFocusableElements(dialogBox);
    if (focusables.length === 0) {
      ev.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;

    if (ev.shiftKey) {
      if (active === first || !dialogBox.contains(active)) {
        ev.preventDefault();
        last.focus();
      }
    } else if (active === last || !dialogBox.contains(active)) {
      ev.preventDefault();
      first.focus();
    }
  }
}

function handleBackdropPointerDown(ev) {
  if (_stack.length === 0) return;
  const top = _stack[_stack.length - 1];
  if (!top) return;
  if (ev.target === top.el) {
    if (!top.dismissable || !top.closeOnBackdrop) {
      ev.preventDefault();
      return;
    }
    closeModal(top.el);
  }
}

/**
 * Initialize global keyboard & backdrop listeners (idempotent).
 */
export function initModalManager() {
  if (_initialized) return;
  _initialized = true;
  document.addEventListener('keydown', handleDocumentKeydown);
  document.addEventListener('mousedown', handleBackdropPointerDown);
}

/**
 * Open a modal backdrop element with spring entrance, focus trap & scroll lock.
 * @param {HTMLElement | string} elOrId
 * @param {{
 *   dismissable?: boolean,
 *   closeOnBackdrop?: boolean,
 *   initialFocus?: HTMLElement | string | null,
 *   beforeClose?: (() => boolean | Promise<boolean>) | null,
 *   onClose?: (() => void) | null,
 * }} [options]
 */
export function openModal(elOrId, options = {}) {
  initModalManager();
  hideTooltip();
  const el = resolveEl(elOrId);
  if (!el) return null;

  // If already in stack, update options and bring to front
  const existingIdx = _stack.findIndex((item) => item.el === el);
  if (existingIdx >= 0) {
    const [existing] = _stack.splice(existingIdx, 1);
    existing.dismissable = options.dismissable !== false;
    existing.closeOnBackdrop = options.closeOnBackdrop !== false;
    existing.beforeClose = typeof options.beforeClose === 'function' ? options.beforeClose : existing.beforeClose;
    existing.onClose = typeof options.onClose === 'function' ? options.onClose : existing.onClose;
    existing.closing = false;
    _stack.push(existing);
    updateZIndices();
    el.classList.remove('is-hidden', 'is-closing');
    el.classList.add('is-open');
    el.setAttribute('aria-hidden', 'false');
    return existing;
  }

  const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  /** @type {ModalEntry} */
  const entry = {
    el,
    dismissable: options.dismissable !== false,
    closeOnBackdrop: options.closeOnBackdrop !== false,
    previousFocus,
    beforeClose: typeof options.beforeClose === 'function' ? options.beforeClose : null,
    onClose: typeof options.onClose === 'function' ? options.onClose : null,
    closing: false,
  };

  _stack.push(entry);
  updateZIndices();
  syncBodyScrollLock();

  el.classList.remove('is-hidden', 'is-closing');
  el.setAttribute('aria-hidden', 'false');

  // Force reflow before adding .is-open so CSS transition animates smoothly
  if (!prefersReducedMotion()) {
    void el.offsetWidth;
  }
  el.classList.add('is-open');

  // Move focus cleanly into dialog
  const targetFocus = options.initialFocus ? resolveEl(options.initialFocus) : null;
  requestAnimationFrame(() => {
    if (!_stack.includes(entry)) return;
    if (targetFocus && el.contains(targetFocus) && !targetFocus.disabled) {
      targetFocus.focus();
      return;
    }
    const dialogBox = el.querySelector('.modal-box') || el;
    const focusables = getFocusableElements(dialogBox);
    if (focusables.length > 0) {
      focusables[0].focus();
    } else if (dialogBox instanceof HTMLElement) {
      dialogBox.setAttribute('tabindex', '-1');
      dialogBox.focus();
    }
  });

  return entry;
}

/**
 * Close a specific modal (or the topmost modal if omitted).
 * Runs `beforeClose` dirty guard unless `force: true`.
 * @param {HTMLElement | string | null} [elOrId]
 * @param {{ force?: boolean }} [options]
 * @returns {Promise<boolean>} true if closed
 */
export async function closeModal(elOrId = null, { force = false } = {}) {
  const el = elOrId ? resolveEl(elOrId) : (_stack.length ? _stack[_stack.length - 1].el : null);
  if (!el) return false;

  const idx = _stack.findIndex((item) => item.el === el);
  if (idx < 0) {
    el.classList.remove('is-open', 'is-closing');
    el.classList.add('is-hidden');
    el.setAttribute('aria-hidden', 'true');
    return true;
  }

  const entry = _stack[idx];
  if (entry.closing) return false;

  if (!force && typeof entry.beforeClose === 'function') {
    const allowed = await entry.beforeClose();
    if (allowed === false) return false;
  }

  entry.closing = true;
  hideTooltip();
  const currentIdx = _stack.indexOf(entry);
  if (currentIdx >= 0) _stack.splice(currentIdx, 1);

  el.classList.remove('is-open');
  el.classList.add('is-closing');
  el.setAttribute('aria-hidden', 'true');

  const finalize = () => {
    // Only hide if not re-opened while animating out
    if (!_stack.some((item) => item.el === el)) {
      el.classList.remove('is-closing');
      el.classList.add('is-hidden');
      el.style.zIndex = '';
    }
  };

  if (prefersReducedMotion()) {
    finalize();
  } else {
    window.setTimeout(finalize, 220);
  }

  syncBodyScrollLock();
  updateZIndices();

  if (typeof entry.onClose === 'function') {
    try {
      entry.onClose();
    } catch (err) {
      console.error('[Modal] onClose error:', err);
    }
  }

  // Restore focus to previous modal or triggering control
  if (_stack.length === 0 && entry.previousFocus && entry.previousFocus.isConnected) {
    requestAnimationFrame(() => {
      try {
        entry.previousFocus.focus();
      } catch (_err) {
        // ignore unfocusable element
      }
      hideTooltip();
    });
  } else {
    hideTooltip();
  }
  return true;
}

export function closeTopModal(options = {}) {
  return closeModal(null, options);
}

/**
 * Check whether any modal (or a specific modal) is currently open.
 * @param {HTMLElement | string | null} [elOrId]
 */
export function isModalOpen(elOrId = null) {
  if (!elOrId) return _stack.length > 0;
  const el = resolveEl(elOrId);
  return Boolean(el && _stack.some((item) => item.el === el));
}

/** @returns {HTMLElement | null} */
export function getTopModal() {
  return _stack.length ? _stack[_stack.length - 1].el : null;
}
