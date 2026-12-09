import { reactive } from 'vue'

export const state = reactive({ user: null, toasts: [], status: null })

let toastId = 0
export function toast(title, text = '', kind = 'ok') {
  const id = ++toastId
  state.toasts.push({ id, title, text, kind })
  setTimeout(() => { state.toasts = state.toasts.filter(t => t.id !== id) }, kind === 'error' ? 7000 : 3500)
}

export class ApiError extends Error {
  constructor(status, detail) { super(detail); this.status = status }
}

export async function api(path, { method = 'GET', body, raw = false, form } = {}) {
  const opts = { method, headers: { 'X-Requested-With': 'ipam' }, credentials: 'same-origin' }
  if (form) opts.body = form
  else if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body) }
  const r = await fetch('/api' + path, opts)
  if (r.status === 401 && !path.startsWith('/auth/')) {
    state.user = null
    window.location.hash = '#/login'
    throw new ApiError(401, 'Nicht angemeldet')
  }
  if (raw) return r
  let data = null
  const ct = r.headers.get('content-type') || ''
  data = ct.includes('json') ? await r.json() : await r.text()
  if (!r.ok) {
    let msg = data?.detail ?? data
    if (Array.isArray(msg)) msg = msg.map(e => `${(e.loc || []).slice(1).join('.')}: ${e.msg}`).join('\n')
    throw new ApiError(r.status, typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  return data
}

export const get = (p) => api(p)
export const post = (p, body) => api(p, { method: 'POST', body: body ?? {} })
export const put = (p, body) => api(p, { method: 'PUT', body })
export const del = (p) => api(p, { method: 'DELETE' })

export const can = {
  edit: () => ['editor', 'admin'].includes(state.user?.role),
  admin: () => state.user?.role === 'admin',
}

// ---------------- Formatierung
export function fmtDate(v) {
  if (!v) return '–'
  const d = typeof v === 'number' ? new Date(v * 1000) : new Date(v)
  return d.toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' })
}
export function fmtDuration(s) {
  if (s == null) return '–'
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.round(s / 60)} min`
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`
  return `${Math.floor(s / 86400)} d ${Math.round((s % 86400) / 3600)} h`
}
export function fmtNum(n) { return n == null ? '–' : Number(n).toLocaleString('de-DE') }
export function fmtBytes(n) {
  if (n < 1024) return n + ' B'
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'
  return (n / 1048576).toFixed(1) + ' MB'
}
export function ipCompare(a, b) {
  const pa = toBig(a), pb = toBig(b)
  return pa < pb ? -1 : pa > pb ? 1 : 0
}
function toBig(ip) {
  if (ip.includes(':')) {
    let [h, t] = ip.split('::')
    const hp = h ? h.split(':') : [], tp = t !== undefined ? (t ? t.split(':') : []) : []
    const parts = t !== undefined ? [...hp, ...Array(8 - hp.length - tp.length).fill('0'), ...tp] : hp
    return parts.reduce((acc, p) => (acc << 16n) + BigInt(parseInt(p || '0', 16)), 1n << 200n)
  }
  return ip.split('.').reduce((acc, p) => (acc << 8n) + BigInt(+p), 0n)
}
export const lines = (s) => (s || '').split(/[\n,;\s]+/).map(x => x.trim()).filter(Boolean)
