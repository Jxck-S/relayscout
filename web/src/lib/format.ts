export function ago(ts: number | null | undefined): string {
  if (!ts) return 'never'
  const s = Math.floor(Date.now() / 1000) - ts
  if (s < 0) return until(ts)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function until(ts: number | null | undefined): string {
  if (!ts) return 'now'
  const s = ts - Math.floor(Date.now() / 1000)
  if (s <= 0) return 'due now'
  if (s < 3600) return `in ${Math.max(1, Math.floor(s / 60))}m`
  if (s < 86400) return `in ${Math.floor(s / 3600)}h`
  return `in ${Math.floor(s / 86400)}d`
}

export function fullTime(ts: number | null | undefined): string {
  return ts ? new Date(ts * 1000).toLocaleString() : '—'
}

export const INTERVALS: { hours: number; label: string }[] = [
  { hours: 1, label: 'Hourly' },
  { hours: 6, label: 'Every 6 hours' },
  { hours: 12, label: 'Every 12 hours' },
  { hours: 24, label: 'Daily' },
  { hours: 72, label: 'Every 3 days' },
  { hours: 168, label: 'Weekly' },
  { hours: 720, label: 'Monthly' },
]

export function intervalLabel(h: number): string {
  return INTERVALS.find((i) => i.hours === h)?.label ?? `Every ${h} hours`
}

export function host(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

export function shortNpub(npub: string): string {
  return npub.length > 20 ? `${npub.slice(0, 12)}…${npub.slice(-6)}` : npub
}
