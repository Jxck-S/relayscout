// Thin client for the relayscout JSON API. Every state-changing request
// carries X-Relayscout: 1, which the server requires (CSRF guard).

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(method !== 'GET' ? { 'X-Relayscout': '1' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (res.status === 204 || res.status === 202) return undefined as T
  const text = await res.text()
  const data = text ? JSON.parse(text) : undefined
  if (!res.ok) throw new ApiError(res.status, data?.error ?? res.statusText)
  return data as T
}

export const api = {
  get: <T>(p: string) => request<T>('GET', p),
  post: <T>(p: string, b: unknown = {}) => request<T>('POST', p, b),
  put: <T>(p: string, b: unknown) => request<T>('PUT', p, b),
  patch: <T>(p: string, b: unknown) => request<T>('PATCH', p, b),
  del: <T>(p: string) => request<T>('DELETE', p),
}

// ---- types mirroring the Rust side ----

export interface User {
  id: number
  username: string
  is_admin: boolean
  must_change_password: boolean
  created_at: number
  accounts?: number
  temporary_password?: string
}

export type Mode = 'auto' | 'manual' | 'off'

export interface ListSettings {
  mode: Mode
  count: number
  always: string[]
  never: string[]
  starter: string[]
  keep_existing: boolean
}

export interface AccountSettings {
  relays: ListSettings
  blossom: ListSettings
  interval_hours: number
  publish: boolean
  rebroadcast_after_days: number
}

export interface AccountState {
  planned_relays: string[]
  planned_blossom: string[]
  current_relays: string[]
  current_blossom: string[]
  current_relay_markers: Record<string, string>
  relay_list_created_at: number | null
  blossom_list_created_at: number | null
  last_reconcile: number | null
  last_publish: number | null
  last_message: string | null
  last_dry_run: boolean
  profile_name: string | null
  profile_picture: string | null
  rejections: Record<string, number>
}

export interface Account {
  id: number
  label: string
  pubkey: string
  npub: string
  owner: string | null
  user_id: number
  settings: AccountSettings
  state: AccountState
  next_run_at: number
  created_at: number
  busy: boolean
}

export interface Activity {
  id: number
  account_id: number | null
  ts: number
  level: 'info' | 'warn' | 'error'
  message: string
}

export interface Seed {
  url: string
  alive: boolean | null
  consecutive_failures: number
  last_ok: number | null
  last_error: string | null
}

export interface Status {
  version: string
  publishing_enabled: boolean
  seeds: Seed[]
  last_discovery: number | null
  last_probe: number | null
  next_discovery: number | null
  known_relays: number
  known_blossom: number
  usable_relays: number
  usable_blossom: number
  sampled_relay_lists: number
  sampled_blossom_lists: number
  worker: string | null
  accounts: number
  vault_locked: boolean
  vault_protected: boolean
}

export interface Candidate {
  url: string
  popularity: number
  probed: boolean
  ok: boolean | null
  uptime: number | null
  checks: number
  rtt_ms: number | null
  last_checked: number | null
  last_error: string | null
  ineligible: string | null
  excluded: boolean
}

export interface Discovery {
  last_discovery: number | null
  last_probe: number | null
  sampled_relay_lists: number
  sampled_blossom_lists: number
  sample_mode: 'trusted' | 'public' | null
  trusted_authors: number
  relays: Candidate[]
  blossom: Candidate[]
}

export interface Settings {
  seeds: string[]
  dead_after_failures: number
  discovery_hours: number
  probe_hours: number
  sample_lists: number
  max_relay_probes: number
  max_blossom_probes: number
  probe_timeout_secs: number
  exclude_relays: string[]
  exclude_blossom: string[]
  alert_webhook: string | null
  publishing_enabled: boolean
  trusted_discovery: boolean
  min_trusted_authors: number
  candidate_min_age_days: number
}
