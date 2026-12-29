// SPDX-FileCopyrightText: 2026 ESP-KVM contributors
// SPDX-License-Identifier: Apache-2.0

// Single REST / XHR API client (zero DOM dependencies).

class ApiError extends Error {
  constructor(message, opts) {
    super(message);
    this.name = 'ApiError';
    this.status = (opts && opts.status) || 0;
    this.data = (opts && opts.data) || null;
    this.isAuth = Boolean(opts && opts.isAuth);
    this.isAbort = Boolean(opts && opts.isAbort);
  }
}

function createApiClient(opts) {
  const onUnauthorized = opts && typeof opts.onUnauthorized === 'function'
    ? opts.onUnauthorized
    : () => {};

  function handle401(url) {
    try { onUnauthorized(url); } catch (_) {}
  }

  async function getJson(url, reqOpts) {
    const signal = reqOpts && reqOpts.signal;
    let r;
    try {
      r = await fetch(url, {
        credentials: 'same-origin',
        cache: 'no-store',
        signal,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new ApiError('Request aborted', { isAbort: true });
      }
      throw new ApiError(err ? err.message : 'Network error');
    }
    if (r.status === 401) {
      handle401(url);
      return { _auth: true };
    }
    if (!r.ok) {
      throw new ApiError(`${url}: HTTP ${r.status}`, { status: r.status });
    }
    return r.json();
  }

  async function getText(url, reqOpts) {
    const signal = reqOpts && reqOpts.signal;
    let r;
    try {
      r = await fetch(url, {
        credentials: 'same-origin',
        cache: 'no-store',
        signal,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new ApiError('Request aborted', { isAbort: true });
      }
      throw new ApiError(err ? err.message : 'Network error');
    }
    if (r.status === 401) {
      handle401(url);
      throw new ApiError('Authentication required', { status: 401, isAuth: true });
    }
    if (!r.ok) {
      throw new ApiError(`HTTP ${r.status}`, { status: r.status });
    }
    return r.text();
  }

  async function reqJson(method, url, bodyObj, reqOpts) {
    const signal = reqOpts && reqOpts.signal;
    const suppressAuthHook = Boolean(reqOpts && reqOpts.suppressAuthHook);
    const headers = { 'X-ESP-KVM': '1' };
    const fetchOpts = {
      method,
      credentials: 'same-origin',
      headers,
      signal,
    };
    if (bodyObj !== undefined) {
      headers['Content-Type'] = 'application/json';
      fetchOpts.body = JSON.stringify(bodyObj);
    }
    let r;
    try {
      r = await fetch(url, fetchOpts);
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new ApiError('Request aborted', { isAbort: true });
      }
      throw new ApiError(err ? err.message : 'Network error');
    }
    const txt = await r.text();
    let parsed = null;
    try { parsed = JSON.parse(txt); } catch (_) {}
    if (r.status === 401 && !suppressAuthHook) {
      handle401(url);
    }
    if (!r.ok) {
      const msg = (parsed && parsed.error) || txt || `HTTP ${r.status}`;
      throw new ApiError(msg, { status: r.status, data: parsed, isAuth: r.status === 401 });
    }
    return parsed || {};
  }

  function uploadOta(file, uploadOpts) {
    const trial = Boolean(uploadOpts && uploadOpts.trial);
    const onProgress = uploadOpts && uploadOpts.onProgress;
    const signal = uploadOpts && uploadOpts.signal;
    const url = trial ? '/api/v1/system/update?trial=180' : '/api/v1/system/update';
    const xhr = new XMLHttpRequest();

    const promise = new Promise((resolve, reject) => {
      xhr.open('POST', url, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('X-ESP-KVM', '1');
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');

      xhr.upload.onprogress = ev => {
        if (ev.lengthComputable && typeof onProgress === 'function') {
          const pct = Math.round((ev.loaded * 100) / ev.total);
          onProgress({ loaded: ev.loaded, total: ev.total, pct });
        }
      };
      xhr.onload = () => {
        if (xhr.status === 401) {
          handle401(url);
          reject(new ApiError('Authentication required', { status: 401, isAuth: true }));
          return;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve({ status: xhr.status, text: xhr.responseText || '' });
        } else {
          reject(new ApiError(`OTA failed (HTTP ${xhr.status}): ${xhr.responseText || ''}`, { status: xhr.status }));
        }
      };
      xhr.onerror = () => {
        reject(new ApiError('Upload connection closed (device may already be rebooting).', { status: 0 }));
      };
      xhr.onabort = () => {
        reject(new ApiError('Upload aborted', { isAbort: true }));
      };

      if (signal) {
        if (signal.aborted) {
          xhr.abort();
          return;
        }
        signal.addEventListener('abort', () => xhr.abort(), { once: true });
      }
      xhr.send(file);
    });

    return { url, promise, abort: () => xhr.abort() };
  }

  return {
    ApiError,
    getJson,
    getText,
    reqJson,
    postJson: (url, body, opts2) => reqJson('POST', url, body, opts2),
    putJson: (url, body, opts2) => reqJson('PUT', url, body, opts2),
    delJson: (url, opts2) => reqJson('DELETE', url, undefined, opts2),
    uploadOta,
  };
}
