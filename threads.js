// Тонкий клієнт офіційного Threads API. Бази URL винесені в env, щоб тестувати з імітацією.
const AUTH = () => process.env.THREADS_AUTH_BASE || 'https://threads.com';
const GRAPH = () => process.env.THREADS_GRAPH_BASE || 'https://graph.threads.com';

export function authorizeUrl(state) {
  const p = new URLSearchParams({
    client_id: process.env.THREADS_APP_ID,
    redirect_uri: process.env.THREADS_REDIRECT_URI,
    scope: process.env.THREADS_SCOPES || 'threads_basic,threads_keyword_search',
    response_type: 'code',
    state,
  });
  return `${AUTH()}/oauth/authorize?${p}`;
}

async function parse(res) {
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.error) {
    const msg = body.error?.message || body.error_message || `HTTP ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    err.code = body.error?.code;
    throw err;
  }
  return body;
}

// code -> короткий токен (1 година)
export async function exchangeCode(code) {
  const body = new URLSearchParams({
    client_id: process.env.THREADS_APP_ID,
    client_secret: process.env.THREADS_APP_SECRET,
    grant_type: 'authorization_code',
    redirect_uri: process.env.THREADS_REDIRECT_URI,
    code,
  });
  return parse(await fetch(`${GRAPH()}/oauth/access_token`, { method: 'POST', body }));
}

// короткий -> довгий (60 днів)
export async function toLongLived(shortToken) {
  const p = new URLSearchParams({
    grant_type: 'th_exchange_token',
    client_secret: process.env.THREADS_APP_SECRET,
    access_token: shortToken,
  });
  return parse(await fetch(`${GRAPH()}/access_token?${p}`));
}

// продовження довгого токена ще на 60 днів
export async function refreshLongLived(token) {
  const p = new URLSearchParams({ grant_type: 'th_refresh_token', access_token: token });
  return parse(await fetch(`${GRAPH()}/refresh_access_token?${p}`));
}

export async function getProfile(token) {
  const p = new URLSearchParams({ fields: 'id,username,name', access_token: token });
  return parse(await fetch(`${GRAPH()}/v1.0/me?${p}`));
}
