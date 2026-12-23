/**
 * AstrBot Deadman · Smart Viewport-Clamped Floating Hardware Tooltip
 *
 * Mounted as a fixed portal on `document.body` so rich hover explanations
 * (4-tier plugin policies, 3-mode private chat policies, key hardware controls)
 * NEVER clip inside `overflow: hidden` drawers, tables, or scrollable modals!
 *
 * Pure DOM APIs only, keyboard focus accessible, warm-group instant
 * handoff when scanning adjacent segmented pills.
 */

const VIEWPORT_MARGIN = 10;
const TRIGGER_GAP = 8;
const SHOW_DELAY_MS = 170;
const HIDE_DELAY_MS = 85;
const WARM_WINDOW_MS = 280;

const TRIGGER_SELECTOR = '[data-tooltip], [data-tooltip-title], [data-tooltip-body]';

let _initialized = false;
let _portalEl = null;
let _titleEl = null;
let _bodyEl = null;
let _metaEl = null;
let _activeTarget = null;
let _suppressedTrigger = null;
let _suppressedCleanup = null;
let _showTimer = null;
let _hideTimer = null;
let _lastHiddenAt = 0;

function clearSuppressedTrigger() {
  if (_suppressedCleanup) {
    _suppressedCleanup();
    _suppressedCleanup = null;
  }
  _suppressedTrigger = null;
}

function suppressTrigger(trigger) {
  if (!trigger || trigger === _suppressedTrigger) return;
  clearSuppressedTrigger();
  _suppressedTrigger = trigger;
  const onLeave = () => {
    clearSuppressedTrigger();
  };
  trigger.addEventListener('pointerleave', onLeave, { once: true });
  _suppressedCleanup = () => {
    trigger.removeEventListener('pointerleave', onLeave);
  };
}

function ensurePortal() {
  if (_portalEl && _portalEl.isConnected) return _portalEl;
  const el = document.createElement('div');
  el.id = 'hw-tooltip-portal';
  el.className = 'hw-tooltip';
  el.setAttribute('role', 'tooltip');
  el.setAttribute('aria-hidden', 'true');

  const titleEl = document.createElement('div');
  titleEl.className = 'hw-tooltip-title';
  const bodyEl = document.createElement('div');
  bodyEl.className = 'hw-tooltip-body';
  const metaEl = document.createElement('div');
  metaEl.className = 'hw-tooltip-meta';

  el.appendChild(titleEl);
  el.appendChild(bodyEl);
  el.appendChild(metaEl);
  document.body.appendChild(el);

  _portalEl = el;
  _titleEl = titleEl;
  _bodyEl = bodyEl;
  _metaEl = metaEl;
  return el;
}

function readTooltipData(targetEl) {
  if (!(targetEl instanceof Element)) return null;
  const title = targetEl.getAttribute('data-tooltip-title') || '';
  const body = targetEl.getAttribute('data-tooltip-body') || targetEl.getAttribute('data-tooltip') || '';
  const meta = targetEl.getAttribute('data-tooltip-meta') || '';
  const tone = targetEl.getAttribute('data-tooltip-tone') || '';
  const placement = targetEl.getAttribute('data-tooltip-placement') || 'top';
  if (!title && !body) return null;
  return { title, body, meta, tone, placement };
}

function positionPortal(targetEl, preferredPlacement = 'top') {
  if (!_portalEl || !targetEl) return;
  const rect = targetEl.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) return;

  // Reset position to measure true natural dimensions
  _portalEl.style.left = '0px';
  _portalEl.style.top = '0px';
  const tipRect = _portalEl.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;

  let placement = preferredPlacement;
  if (placement === 'top' && rect.top - tipRect.height - TRIGGER_GAP < VIEWPORT_MARGIN) {
    placement = 'bottom';
  } else if (placement === 'bottom' && rect.bottom + tipRect.height + TRIGGER_GAP > vh - VIEWPORT_MARGIN) {
    placement = 'top';
  } else if (placement === 'left' && rect.left - tipRect.width - TRIGGER_GAP < VIEWPORT_MARGIN) {
    placement = 'right';
  } else if (placement === 'right' && rect.right + tipRect.width + TRIGGER_GAP > vw - VIEWPORT_MARGIN) {
    placement = 'left';
  }

  let left = 0;
  let top = 0;

  if (placement === 'top') {
    left = rect.left + rect.width / 2 - tipRect.width / 2;
    top = rect.top - tipRect.height - TRIGGER_GAP;
  } else if (placement === 'bottom') {
    left = rect.left + rect.width / 2 - tipRect.width / 2;
    top = rect.bottom + TRIGGER_GAP;
  } else if (placement === 'left') {
    left = rect.left - tipRect.width - TRIGGER_GAP;
    top = rect.top + rect.height / 2 - tipRect.height / 2;
  } else {
    left = rect.right + TRIGGER_GAP;
    top = rect.top + rect.height / 2 - tipRect.height / 2;
  }

  // Clamp strictly inside viewport bounds so tooltip NEVER clips off-screen
  left = Math.max(VIEWPORT_MARGIN, Math.min(left, vw - tipRect.width - VIEWPORT_MARGIN));
  top = Math.max(VIEWPORT_MARGIN, Math.min(top, vh - tipRect.height - VIEWPORT_MARGIN));

  _portalEl.style.left = `${Math.round(left)}px`;
  _portalEl.style.top = `${Math.round(top)}px`;
}

function clearTimers() {
  if (_showTimer !== null) {
    window.clearTimeout(_showTimer);
    _showTimer = null;
  }
  if (_hideTimer !== null) {
    window.clearTimeout(_hideTimer);
    _hideTimer = null;
  }
}

/**
 * Show the floating hardware tooltip anchored to `targetEl` immediately.
 * @param {Element} targetEl
 */
export function showTooltipFor(targetEl) {
  const data = readTooltipData(targetEl);
  if (!data) return;

  clearTimers();
  const portal = ensurePortal();

  if (_activeTarget && _activeTarget !== targetEl) {
    _activeTarget.removeAttribute('aria-describedby');
  }
  _activeTarget = targetEl;
  targetEl.setAttribute('aria-describedby', portal.id);

  if (data.tone) portal.dataset.tone = data.tone;
  else delete portal.dataset.tone;

  if (_titleEl) {
    _titleEl.textContent = data.title;
    _titleEl.classList.toggle('is-hidden', !data.title);
  }
  if (_bodyEl) {
    _bodyEl.textContent = data.body;
    _bodyEl.classList.toggle('is-hidden', !data.body);
  }
  if (_metaEl) {
    _metaEl.textContent = data.meta;
    _metaEl.classList.toggle('is-hidden', !data.meta);
  }

  portal.setAttribute('aria-hidden', 'false');
  positionPortal(targetEl, data.placement);
  portal.classList.add('is-visible');
}

function performHide({ armWarm = false, suppressActive = false } = {}) {
  clearTimers();
  if (suppressActive && _activeTarget) {
    suppressTrigger(_activeTarget);
  }
  if (_activeTarget) {
    _activeTarget.removeAttribute('aria-describedby');
    _activeTarget = null;
  }
  if (_portalEl) {
    _portalEl.classList.remove('is-visible');
    _portalEl.setAttribute('aria-hidden', 'true');
  }
  _lastHiddenAt = armWarm ? performance.now() : 0;
}

/**
 * Hide the floating tooltip immediately.
 * Programmatic hides suppress resurrection on the active trigger until
 * the pointer leaves it, and never arm the warm-handoff timer.
 */
export function hideTooltip() {
  performHide({ armWarm: false, suppressActive: true });
}

function scheduleShow(targetEl) {
  clearTimers();
  const isWarm = _activeTarget !== null || (_lastHiddenAt > 0 && (performance.now() - _lastHiddenAt) < WARM_WINDOW_MS);
  if (isWarm) {
    showTooltipFor(targetEl);
    return;
  }
  _showTimer = window.setTimeout(() => {
    _showTimer = null;
    if (targetEl.isConnected && targetEl !== _suppressedTrigger) {
      showTooltipFor(targetEl);
    }
  }, SHOW_DELAY_MS);
}

function scheduleHide() {
  clearTimers();
  _hideTimer = window.setTimeout(() => {
    _hideTimer = null;
    performHide({ armWarm: true, suppressActive: false });
  }, HIDE_DELAY_MS);
}

function findTrigger(node) {
  if (!(node instanceof Element)) return null;
  return node.closest(TRIGGER_SELECTOR);
}

function onPointerOver(ev) {
  const trigger = findTrigger(ev.target);
  if (!trigger) return;
  if (trigger === _suppressedTrigger) return;
  if (_suppressedTrigger && trigger !== _suppressedTrigger) {
    clearSuppressedTrigger();
  }
  if (trigger === _activeTarget && _portalEl && _portalEl.classList.contains('is-visible')) {
    clearTimers();
    return;
  }
  scheduleShow(trigger);
}

function onPointerOut(ev) {
  const trigger = findTrigger(ev.target);
  if (!trigger) return;
  const relatedTrigger = findTrigger(ev.relatedTarget);
  if (relatedTrigger === trigger) return;
  if (trigger === _suppressedTrigger) return;
  scheduleHide();
}

function onPointerDown(ev) {
  const trigger = findTrigger(ev.target);
  if (trigger) {
    suppressTrigger(trigger);
    performHide({ armWarm: false, suppressActive: false });
  } else if (_activeTarget) {
    performHide({ armWarm: false, suppressActive: false });
  }
}

function onClick(ev) {
  const trigger = findTrigger(ev.target);
  if (trigger) {
    suppressTrigger(trigger);
    performHide({ armWarm: false, suppressActive: false });
  }
}

function onFocusIn(ev) {
  const trigger = findTrigger(ev.target);
  if (!trigger) return;
  let focusVisible = false;
  try {
    focusVisible = trigger.matches(':focus-visible');
  } catch (_err) {
    focusVisible = false;
  }
  if (!focusVisible) return;
  showTooltipFor(trigger);
}

function onFocusOut(ev) {
  const trigger = findTrigger(ev.target);
  if (trigger && trigger === _activeTarget) {
    performHide({ armWarm: false, suppressActive: false });
  }
}

function onKeyDown(ev) {
  if (ev.key === 'Escape' && _activeTarget) {
    hideTooltip();
  }
}

function onViewportChange() {
  if (_activeTarget) {
    performHide({ armWarm: false, suppressActive: false });
  }
}

/**
 * Initialize document-level delegated hover & keyboard-focus tooltip handling (idempotent).
 */
export function initTooltip() {
  if (_initialized) return;
  _initialized = true;
  document.addEventListener('pointerover', onPointerOver);
  document.addEventListener('pointerout', onPointerOut);
  document.addEventListener('pointerdown', onPointerDown, true);
  document.addEventListener('click', onClick, true);
  document.addEventListener('focusin', onFocusIn);
  document.addEventListener('focusout', onFocusOut);
  document.addEventListener('keydown', onKeyDown);
  window.addEventListener('scroll', onViewportChange, true);
  window.addEventListener('resize', onViewportChange);
}

/**
 * Tear down delegated listeners and portal DOM node.
 */
export function destroyTooltip() {
  if (!_initialized) return;
  _initialized = false;
  clearSuppressedTrigger();
  performHide({ armWarm: false, suppressActive: false });
  document.removeEventListener('pointerover', onPointerOver);
  document.removeEventListener('pointerout', onPointerOut);
  document.removeEventListener('pointerdown', onPointerDown, true);
  document.removeEventListener('click', onClick, true);
  document.removeEventListener('focusin', onFocusIn);
  document.removeEventListener('focusout', onFocusOut);
  document.removeEventListener('keydown', onKeyDown);
  window.removeEventListener('scroll', onViewportChange, true);
  window.removeEventListener('resize', onViewportChange);
  if (_portalEl) {
    _portalEl.remove();
    _portalEl = null;
  }
}

/**
 * Declaratively attach rich hardware tooltip attributes to an element.
 * Removes native `title` attribute so the OS yellow tooltip never doubles up.
 *
 * @param {Element | null} el
 * @param {{
 *   title?: string,
 *   body?: string,
 *   meta?: string,
 *   tone?: string,
 *   placement?: 'top'|'bottom'|'left'|'right',
 * }} config
 */
export function setTooltip(el, config = {}) {
  if (!el) return;
  el.removeAttribute('title');
  if (config.title) el.setAttribute('data-tooltip-title', config.title);
  else el.removeAttribute('data-tooltip-title');

  if (config.body) el.setAttribute('data-tooltip-body', config.body);
  else el.removeAttribute('data-tooltip-body');

  if (config.meta) el.setAttribute('data-tooltip-meta', config.meta);
  else el.removeAttribute('data-tooltip-meta');

  if (config.tone) el.setAttribute('data-tooltip-tone', config.tone);
  else el.removeAttribute('data-tooltip-tone');

  if (config.placement) el.setAttribute('data-tooltip-placement', config.placement);
  else el.removeAttribute('data-tooltip-placement');
}
