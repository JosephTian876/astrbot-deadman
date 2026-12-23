/**
 * AstrBot Deadman · Accessible Sliding-Pill Segmented Control
 *
 * Replaces raw native <select>s and static underline tabs with a tactile
 * machined sliding pill driven by GPU transform + ResizeObserver reflow safety.
 * Includes full radiogroup/tablist keyboard navigation and declarative hover
 * tooltip attribute wiring.
 */

import { createIcon } from '../icons.js';
import { setTooltip } from './tooltip.js';

/**
 * Position the sliding `.seg-pill` indicator over `activeEl`.
 * @param {HTMLElement} container
 * @param {HTMLElement | null} activeEl
 * @param {{ instant?: boolean }} [opts]
 */
function positionPill(container, activeEl, { instant = false } = {}) {
  if (!container) return;
  if (!activeEl || activeEl.offsetWidth === 0) {
    container.style.setProperty('--pill-opacity', '0');
    return;
  }
  if (instant) container.classList.add('is-instant');
  container.style.setProperty('--pill-x', `${activeEl.offsetLeft}px`);
  container.style.setProperty('--pill-w', `${activeEl.offsetWidth}px`);
  container.style.setProperty('--pill-opacity', '1');
  if (instant) {
    requestAnimationFrame(() => container.classList.remove('is-instant'));
  }
}

/**
 * Create a self-contained accessible sliding-pill Segmented Control.
 *
 * @param {{
 *   options: Array<{
 *     value: string,
 *     label: string,
 *     shortLabel?: string,
 *     icon?: string,
 *     tone?: string,
 *     disabled?: boolean,
 *     badge?: string | number | null,
 *     tooltipTitle?: string,
 *     tooltipBody?: string,
 *     tooltipMeta?: string,
 *   }>,
 *   value?: string,
 *   ariaLabel?: string,
 *   size?: 'md' | 'sm' | 'xs',
 *   equalWidth?: boolean,
 *   fullWidth?: boolean,
 *   role?: 'radiogroup' | 'tablist',
 *   className?: string,
 *   onChange?: (value: string, prevValue: string) => void,
 * }} config
 */
export function createSegmented(config) {
  const {
    options = [],
    value: initialValue,
    ariaLabel = '',
    size = 'md',
    equalWidth = false,
    fullWidth = false,
    role = 'radiogroup',
    className = '',
    onChange = null,
  } = config || {};

  const container = document.createElement('div');
  const sizeCls = size === 'xs' ? ' seg-xs' : size === 'sm' ? ' seg-sm' : '';
  const eqCls = equalWidth ? ' is-equal' : '';
  const fullCls = fullWidth ? ' is-full' : '';
  const extraCls = className ? ` ${className}` : '';
  container.className = `seg-control${sizeCls}${eqCls}${fullCls}${extraCls}`;
  container.setAttribute('role', role);
  if (ariaLabel) container.setAttribute('aria-label', ariaLabel);

  const pill = document.createElement('span');
  pill.className = 'seg-pill';
  pill.setAttribute('aria-hidden', 'true');
  container.appendChild(pill);

  const itemRole = role === 'tablist' ? 'tab' : 'radio';
  const stateAttr = role === 'tablist' ? 'aria-selected' : 'aria-checked';

  /** @type {Map<string, { btn: HTMLButtonElement, opt: any, badgeEl: HTMLElement | null }>} */
  const btnMap = new Map();
  /** @type {HTMLButtonElement[]} */
  const buttons = [];

  let currentValue = initialValue !== undefined
    ? String(initialValue)
    : (options.find((o) => !o.disabled)?.value ?? '');

  function selectValue(nextVal, { silent = false, focus = false, instant = false } = {}) {
    const entry = btnMap.get(String(nextVal));
    if (!entry || entry.btn.disabled) return;
    const prev = currentValue;
    currentValue = String(nextVal);

    buttons.forEach((b) => {
      const isAct = b === entry.btn;
      b.classList.toggle('is-active', isAct);
      b.setAttribute(stateAttr, isAct ? 'true' : 'false');
      b.tabIndex = isAct ? 0 : -1;
    });

    if (entry.opt.tone) {
      container.dataset.tone = entry.opt.tone;
    } else {
      delete container.dataset.tone;
    }

    positionPill(container, entry.btn, { instant });
    if (focus) entry.btn.focus();

    if (!silent && prev !== currentValue && typeof onChange === 'function') {
      onChange(currentValue, prev);
    }
  }

  for (const opt of options) {
    const val = String(opt.value);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'seg-option';
    btn.dataset.value = val;
    btn.setAttribute('role', itemRole);
    btn.disabled = Boolean(opt.disabled);

    if (opt.icon) {
      btn.appendChild(createIcon(opt.icon, { size: size === 'xs' ? 12 : 14 }));
    }

    const labelSpan = document.createElement('span');
    labelSpan.className = 'seg-label';
    labelSpan.textContent = opt.shortLabel || opt.label;
    btn.appendChild(labelSpan);

    let badgeEl = null;
    if (opt.badge !== undefined && opt.badge !== null && opt.badge !== '') {
      badgeEl = document.createElement('span');
      badgeEl.className = 'seg-badge';
      badgeEl.textContent = String(opt.badge);
      btn.appendChild(badgeEl);
    }

    if (opt.tooltipTitle || opt.tooltipBody) {
      setTooltip(btn, {
        title: opt.tooltipTitle || opt.label,
        body: opt.tooltipBody || '',
        meta: opt.tooltipMeta || '',
        tone: opt.tone || '',
      });
    }

    btn.addEventListener('click', () => selectValue(val, { silent: false }));
    container.appendChild(btn);
    btnMap.set(val, { btn, opt, badgeEl });
    buttons.push(btn);
  }

  // Keyboard navigation (ArrowLeft / ArrowRight / Home / End)
  container.addEventListener('keydown', (ev) => {
    const enabledBtns = buttons.filter((b) => !b.disabled);
    if (!enabledBtns.length) return;
    const curIdx = enabledBtns.indexOf(document.activeElement);
    if (curIdx < 0) return;

    let nextIdx = -1;
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') {
      nextIdx = (curIdx + 1) % enabledBtns.length;
    } else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') {
      nextIdx = (curIdx - 1 + enabledBtns.length) % enabledBtns.length;
    } else if (ev.key === 'Home') {
      nextIdx = 0;
    } else if (ev.key === 'End') {
      nextIdx = enabledBtns.length - 1;
    }

    if (nextIdx >= 0) {
      ev.preventDefault();
      const targetVal = enabledBtns[nextIdx].dataset.value;
      if (targetVal !== undefined) {
        selectValue(targetVal, { silent: false, focus: true });
      }
    }
  });

  // Keep pill aligned across resize, font load, and modal/tab reveal
  let resizeObserver = null;
  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(() => {
      const entry = btnMap.get(currentValue);
      positionPill(container, entry ? entry.btn : null, { instant: true });
    });
    resizeObserver.observe(container);
  }

  // Initial active sync
  selectValue(currentValue, { silent: true, instant: true });
  requestAnimationFrame(() => {
    const entry = btnMap.get(currentValue);
    positionPill(container, entry ? entry.btn : null, { instant: true });
  });

  return {
    element: container,
    getValue() {
      return currentValue;
    },
    setValue(val, { silent = true } = {}) {
      selectValue(val, { silent });
    },
    setOptionDisabled(val, disabled) {
      const entry = btnMap.get(String(val));
      if (!entry) return;
      entry.btn.disabled = Boolean(disabled);
    },
    setBadge(val, badgeText) {
      const entry = btnMap.get(String(val));
      if (!entry) return;
      if (badgeText === null || badgeText === undefined || badgeText === '') {
        if (entry.badgeEl) {
          entry.badgeEl.remove();
          entry.badgeEl = null;
        }
      } else {
        if (!entry.badgeEl) {
          entry.badgeEl = document.createElement('span');
          entry.badgeEl.className = 'seg-badge';
          entry.btn.appendChild(entry.badgeEl);
        }
        entry.badgeEl.textContent = String(badgeText);
      }
      this.refresh();
    },
    refresh() {
      const entry = btnMap.get(currentValue);
      positionPill(container, entry ? entry.btn : null, { instant: true });
    },
    destroy() {
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
    },
  };
}

/**
 * Enhance an existing DOM navigation bar or button group (e.g. `.topnav`)
 * with a GPU-composited sliding `.seg-pill` indicator and Left/Right arrow nav.
 *
 * @param {HTMLElement | null} containerEl
 * @param {{
 *   itemSelector?: string,
 *   activeClass?: string,
 *   onSelect?: (el: HTMLElement) => void,
 * }} [options]
 */
export function enhanceSegmented(containerEl, options = {}) {
  if (!containerEl) {
    return { refresh() {}, setActive() {}, destroy() {} };
  }
  const {
    itemSelector = '.tab-btn, .seg-option',
    activeClass = 'is-active',
    onSelect = null,
  } = options;

  let pill = containerEl.querySelector(':scope > .seg-pill');
  if (!pill) {
    pill = document.createElement('span');
    pill.className = 'seg-pill';
    pill.setAttribute('aria-hidden', 'true');
    containerEl.insertBefore(pill, containerEl.firstChild);
  }

  const getItems = () => Array.from(containerEl.querySelectorAll(itemSelector));
  const getActive = () => containerEl.querySelector(`${itemSelector}.${activeClass}`);

  const refresh = (instant = false) => {
    positionPill(containerEl, getActive(), { instant });
  };

  const onKeyDown = (ev) => {
    const items = getItems().filter((el) => !el.disabled);
    const idx = items.indexOf(document.activeElement);
    if (idx < 0) return;
    let next = -1;
    if (ev.key === 'ArrowRight') next = (idx + 1) % items.length;
    else if (ev.key === 'ArrowLeft') next = (idx - 1 + items.length) % items.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = items.length - 1;
    if (next >= 0) {
      ev.preventDefault();
      const target = items[next];
      target.focus();
      if (typeof onSelect === 'function') onSelect(target);
      else target.click();
    }
  };
  containerEl.addEventListener('keydown', onKeyDown);

  let resizeObserver = null;
  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(() => refresh(true));
    resizeObserver.observe(containerEl);
  }

  requestAnimationFrame(() => refresh(true));

  return {
    refresh,
    setActive(el) {
      positionPill(containerEl, el || getActive(), { instant: false });
    },
    destroy() {
      containerEl.removeEventListener('keydown', onKeyDown);
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
    },
  };
}
