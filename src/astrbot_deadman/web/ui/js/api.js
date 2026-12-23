/**
 * AstrBot Deadman · API Transport Layer
 * CSRF-aware fetch JSON wrapper, 401 headless auth hook, SSE job stream client,
 * discovery helper (with includePrivate support), and safe clipboard copy.
 */

let _csrfToken = '';
let _authHandler = null;

/** @param {string} token */
export function setCsrfToken(token) {
  if (typeof token === 'string' && token) {
    _csrfToken = token;
  }
}

/** @returns {string} */
export function getCsrfToken() {
  return _csrfToken;
}

/**
 * Register a callback invoked whenever an API call receives HTTP 401
 * or `{ auth_required: true }`.
 * @param {(() => void) | null} fn
 */
export function setAuthHandler(fn) {
  _authHandler = typeof fn === 'function' ? fn : null;
}

function triggerAuthHook() {
  if (typeof _authHandler === 'function') {
    _authHandler();
  }
}

/**
 * Perform a same-origin JSON GET request.
 * @param {string} path
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<{ status: number, ok: boolean, data: any }>}
 */
export async function apiGet(path, options = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      signal: options.signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    return {
      status: 0,
      ok: false,
      data: {
        ok: false,
        error: 'network_error',
        detail: (err && err.message) ? String(err.message) : String(err || 'Network error'),
      },
    };
  }
  let data = {};
  try {
    data = await resp.json();
  } catch (_err) {
    data = { ok: false, error: `HTTP ${resp.status}` };
  }
  if (data && typeof data.csrf_token === 'string' && data.csrf_token) {
    _csrfToken = data.csrf_token;
  }
  if (resp.status === 401 || data.auth_required === true) {
    triggerAuthHook();
  }
  return { status: resp.status, ok: resp.ok && data.ok !== false, data };
}

/**
 * Perform a same-origin JSON POST request with X-CSRF-Token header.
 * @param {string} path
 * @param {Record<string, any>} [body={}]
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<{ status: number, ok: boolean, data: any }>}
 */
export async function apiPost(path, body = {}, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (_csrfToken) {
    headers['X-CSRF-Token'] = _csrfToken;
  }
  let resp;
  try {
    resp = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify(body),
      signal: options.signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    return {
      status: 0,
      ok: false,
      data: {
        ok: false,
        error: 'network_error',
        detail: (err && err.message) ? String(err.message) : String(err || 'Network error'),
      },
    };
  }
  let data = {};
  try {
    data = await resp.json();
  } catch (_err) {
    data = { ok: false, error: `HTTP ${resp.status}` };
  }
  if (data && typeof data.csrf_token === 'string' && data.csrf_token) {
    _csrfToken = data.csrf_token;
  }
  if (resp.status === 401 || data.auth_required === true) {
    triggerAuthHook();
  }
  return { status: resp.status, ok: resp.ok && data.ok !== false, data };
}

/**
 * Fetch consolidated console bootstrap payload.
 * @param {{ refresh?: boolean }} [opts]
 */
export function fetchBootstrap({ refresh = false } = {}) {
  return apiGet(refresh ? '/api/bootstrap?refresh=1' : '/api/bootstrap');
}

/**
 * Discover archive sources (groups, plugins, optionally private chats).
 * @param {string} adapter - 'astrbot' | 'folder'
 * @param {{ path?: string, includePrivate?: boolean, signal?: AbortSignal }} [opts]
 */
export function discover(adapter, { path = '', includePrivate = false, signal } = {}) {
  const qs = new URLSearchParams();
  if (adapter) qs.set('adapter', adapter);
  if (path && String(path).trim()) qs.set('path', String(path).trim());
  if (includePrivate) qs.set('include_private', '1');
  return apiGet(`/api/discover?${qs.toString()}`, { signal });
}

export function saveConfig(patch) {
  return apiPost('/api/config', patch);
}

export function saveMessage(text, pushToRepo = false) {
  return apiPost('/api/message', { text, push_to_repo: Boolean(pushToRepo) });
}

export function saveToken(payload) {
  return apiPost('/api/token', payload);
}

export function savePassphrase({ passphrase = '', clear = false } = {}) {
  return apiPost('/api/crypto/passphrase', clear ? { clear: true } : { passphrase, clear: false });
}

export function bootstrapRepo(payload) {
  return apiPost('/api/repo/bootstrap', payload);
}

export function postAction(action, body = {}) {
  return apiPost(`/api/action/${encodeURIComponent(action)}`, body);
}

export function testWebhook(webhook) {
  return apiPost('/api/webhook/test', { webhook });
}

export function enableWorkflow() {
  return apiPost('/api/workflow/enable', {});
}

export function armSystem({ confirmText, localOnlyOk = false } = {}) {
  return apiPost('/api/arm', {
    confirm_text: confirmText,
    local_only_ok: Boolean(localOnlyOk),
  });
}

export function disarmSystem() {
  return apiPost('/api/disarm', {});
}

export function unlockTrigger(confirmText) {
  return apiPost('/api/unlock-trigger', { confirm_text: confirmText });
}

/**
 * Install or uninstall background scheduled tasks for either scope.
 * @param {boolean} install
 * @param {'guardian' | 'web'} [scope='guardian']
 */
export function manageTasks(install, scope = 'guardian') {
  return apiPost('/api/tasks', {
    action: install ? 'install' : 'uninstall',
    scope,
  });
}

export function login(token) {
  return apiPost('/api/auth/login', { token });
}

/**
 * Attach to a background job SSE stream (`/api/jobs/<id>/stream`).
 * @param {string} jobId
 * @param {{
 *   onLog?: (payload: { stage?: string, message?: string, level?: string, raw?: string }) => void,
 *   onProgress?: (payload: { stage?: string, message?: string, percent?: number, raw?: string }) => void,
 *   onDone?: (payload: { ok: boolean, result?: any, error?: string }) => void,
 *   onError?: (err: Event) => void
 * }} [handlers]
 * @returns {{ close: () => void, eventSource: EventSource }}
 */
const MAX_SSE_RECONNECTS = 3;

export function openJobStream(jobId, handlers = {}) {
  const es = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/stream`);
  let closed = false;
  let reconnectAttempts = 0;

  const parsePayload = (ev) => {
    try {
      return JSON.parse(ev.data || '{}');
    } catch (_err) {
      return { message: String(ev.data || ''), raw: String(ev.data || '') };
    }
  };

  es.onopen = () => {
    if (!closed) {
      reconnectAttempts = 0;
    }
  };

  es.addEventListener('log', (ev) => {
    if (closed) return;
    reconnectAttempts = 0;
    if (typeof handlers.onLog === 'function') {
      handlers.onLog(parsePayload(ev));
    }
  });

  es.addEventListener('progress', (ev) => {
    if (closed) return;
    reconnectAttempts = 0;
    if (typeof handlers.onProgress === 'function') {
      handlers.onProgress(parsePayload(ev));
    } else if (typeof handlers.onLog === 'function') {
      handlers.onLog(parsePayload(ev));
    }
  });

  es.addEventListener('done', (ev) => {
    if (closed) return;
    closed = true;
    es.close();
    if (typeof handlers.onDone === 'function') {
      handlers.onDone(parsePayload(ev));
    }
  });

  es.onerror = (ev) => {
    if (closed) return;
    reconnectAttempts += 1;
    // Allow up to MAX_SSE_RECONNECTS automatic browser EventSource reconnects
    // (leveraging server Last-Event-ID resume) before giving up cleanly.
    if (es.readyState !== EventSource.CLOSED && reconnectAttempts <= MAX_SSE_RECONNECTS) {
      return;
    }
    closed = true;
    es.close();
    if (typeof handlers.onError === 'function') {
      handlers.onError(ev);
    }
    if (typeof handlers.onDone === 'function') {
      handlers.onDone(false);
    }
  };

  return {
    eventSource: es,
    close() {
      if (closed) return;
      closed = true;
      es.close();
    },
  };
}

/**
 * Copy text to clipboard safely with graceful textarea fallback.
 * @param {string} text
 * @returns {Promise<boolean>}
 */
export async function copyText(text) {
  const val = String(text || '');
  if (!val) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(val);
      return true;
    }
  } catch (_err) {
    // Fall through to execCommand fallback
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = val;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return Boolean(ok);
  } catch (_err) {
    return false;
  }
}
