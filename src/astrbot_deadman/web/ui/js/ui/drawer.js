/**
 * AstrBot Deadman · Smooth CSS Grid Accordion / Drawer Controller
 *
 * Drives 60fps GPU-friendly `grid-template-rows: 0fr <-> 1fr` disclosure
 * animations with accessible `aria-expanded` and `inert` keyboard isolation.
 */

/**
 * Create a structured `0fr <-> 1fr` drawer DOM element.
 * @param {{ open?: boolean, content?: Node | null, className?: string }} [options]
 */
export function createDrawer(options = {}) {
  const { open = false, content = null, className = '' } = options;

  const wrapper = document.createElement('div');
  wrapper.className = `hw-drawer${className ? ` ${className}` : ''}`;

  const inner = document.createElement('div');
  inner.className = 'hw-drawer-inner';
  if (content) inner.appendChild(content);
  wrapper.appendChild(inner);

  setDrawerOpen(wrapper, open);

  return {
    element: wrapper,
    inner,
    isOpen() {
      return wrapper.classList.contains('is-open');
    },
    setOpen(nextOpen, triggerEl = null) {
      setDrawerOpen(wrapper, nextOpen, triggerEl);
    },
    toggle(triggerEl = null) {
      return toggleDrawer(wrapper, triggerEl);
    },
  };
}

/**
 * Open or close an existing drawer element (`.hw-drawer`, `.nested-drawer`,
 * `.log-body`, `.plugin-data-drawer`) cleanly.
 * @param {HTMLElement | null} drawerEl
 * @param {boolean} open
 * @param {HTMLElement | null} [triggerEl]
 */
export function setDrawerOpen(drawerEl, open, triggerEl = null) {
  if (!drawerEl) return;
  const isOpen = Boolean(open);
  drawerEl.classList.toggle('is-open', isOpen);
  drawerEl.classList.toggle('is-collapsed', !isOpen);
  drawerEl.setAttribute('aria-hidden', isOpen ? 'false' : 'true');

  // Prevent keyboard Tab / hit-testing inside collapsed fields
  if ('inert' in drawerEl) {
    drawerEl.inert = !isOpen;
  }
  const inner = drawerEl.firstElementChild;
  if (inner instanceof HTMLElement && 'inert' in inner) {
    inner.inert = !isOpen;
  }

  if (triggerEl) {
    triggerEl.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
  }
}

/**
 * Toggle drawer open state and return the new boolean state.
 * @param {HTMLElement | null} drawerEl
 * @param {HTMLElement | null} [triggerEl]
 * @returns {boolean}
 */
export function toggleDrawer(drawerEl, triggerEl = null) {
  if (!drawerEl) return false;
  const currentlyOpen = drawerEl.classList.contains('is-open') && !drawerEl.classList.contains('is-collapsed');
  const next = !currentlyOpen;
  setDrawerOpen(drawerEl, next, triggerEl);
  return next;
}

/**
 * Bind a trigger button to toggle a drawer element.
 * @param {HTMLElement | null} triggerEl
 * @param {HTMLElement | null} drawerEl
 * @param {{ onChange?: (open: boolean) => void }} [options]
 * @returns {() => void} cleanup function
 */
export function bindDrawerToggle(triggerEl, drawerEl, options = {}) {
  if (!triggerEl || !drawerEl) return () => {};
  const initialOpen = drawerEl.classList.contains('is-open') && !drawerEl.classList.contains('is-collapsed');
  setDrawerOpen(drawerEl, initialOpen, triggerEl);
  const handler = () => {
    const next = toggleDrawer(drawerEl, triggerEl);
    if (typeof options.onChange === 'function') {
      options.onChange(next);
    }
  };
  triggerEl.addEventListener('click', handler);
  return () => triggerEl.removeEventListener('click', handler);
}
