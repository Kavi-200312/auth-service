const API = '/api/v1';
const output = document.getElementById('output');
const csrfState = document.getElementById('csrf-state');

function readCookie(name) {
  const prefix = `${name}=`;
  const hit = document.cookie.split(';').map((c) => c.trim()).find((c) => c.startsWith(prefix));
  return hit ? decodeURIComponent(hit.slice(prefix.length)) : '';
}

function refreshCsrfLabel() {
  const token = readCookie('csrf_token');
  csrfState.textContent = token ? `${token.slice(0, 8)}... (${token.length} chars)` : 'none';
}

function show(label, status, headers, body) {
  refreshCsrfLabel();
  const rl = headers.get('x-ratelimit-remaining');
  const reqId = headers.get('x-request-id');
  const meta = [`${label} -> HTTP ${status}`];
  if (reqId) meta.push(`requestId=${reqId}`);
  if (rl !== null) meta.push(`rateLimitRemaining=${rl}`);
  const payload = typeof body === 'string' ? body : JSON.stringify(body, null, 2);
  output.textContent = `${meta.join(' | ')}\n\n${payload}`;
}

async function callApi(method, path, jsonBody) {
  const headers = {};
  const csrfToken = readCookie('csrf_token');
  if (csrfToken && method !== 'GET') headers['X-CSRF-Token'] = csrfToken;
  if (jsonBody !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(`${API}${path}`, {
    method,
    credentials: 'include',
    headers,
    body: jsonBody !== undefined ? JSON.stringify(jsonBody) : undefined,
  });
  const text = await res.text();
  let parsed = text || '(empty response)';
  try { if (text) parsed = JSON.parse(text); } catch { /* leave raw text */ }
  show(`${method} ${path}`, res.status, res.headers, parsed);
}

function formValues() {
  return {
    email: document.getElementById('email').value.trim(),
    password: document.getElementById('password').value,
    displayName: document.getElementById('displayName').value.trim() || 'Demo User',
  };
}

document.getElementById('btn-register').addEventListener('click', () => callApi('POST', '/auth/register', formValues()));
document.getElementById('btn-login').addEventListener('click', () => {
  const { email, password } = formValues();
  return callApi('POST', '/auth/login', { email, password });
});
document.getElementById('btn-csrf').addEventListener('click', () => callApi('GET', '/auth/csrf-token'));
document.getElementById('btn-refresh').addEventListener('click', () => callApi('POST', '/auth/refresh'));
document.getElementById('btn-me').addEventListener('click', () => callApi('GET', '/users/me'));
document.getElementById('btn-sessions').addEventListener('click', () => callApi('GET', '/sessions'));
document.getElementById('btn-logout').addEventListener('click', () => callApi('POST', '/auth/logout'));
refreshCsrfLabel();
