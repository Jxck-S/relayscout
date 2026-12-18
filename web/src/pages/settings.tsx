import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Power, ShieldCheck, ShieldAlert } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError, type Settings, type Status } from '@/lib/api'
import { ago } from '@/lib/format'
import { UrlList } from '@/components/url-list'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

function NumberField({ id, label, hint, value, onChange, min, max, suffix }: {
  id: string; label: string; hint?: string; value: number; onChange: (n: number) => void; min: number; max: number; suffix?: string
}) {
  return (
    <div className="flex items-center justify-between gap-4">
      <div>
        <Label htmlFor={id}>{label}</Label>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
      <div className="flex items-center gap-2">
        <Input id={id} type="number" min={min} max={max} value={value} onChange={(e) => onChange(Number(e.target.value) || min)} className="w-24" />
        {suffix && <span className="w-12 text-sm text-muted-foreground">{suffix}</span>}
      </div>
    </div>
  )
}

export function SettingsPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['settings'], queryFn: () => api.get<Settings>('/settings') })
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get<Status>('/status') })
  const [d, setD] = useState<Settings | null>(null)
  useEffect(() => {
    if (q.data) setD(q.data)
  }, [q.data])

  const save = useMutation({
    mutationFn: (s: Settings) => api.put<Settings>('/settings', s),
    onSuccess: (s) => {
      qc.setQueryData(['settings'], s)
      qc.invalidateQueries({ queryKey: ['status'] })
      toast.success('Settings saved')
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : 'Failed'),
  })

  if (!d) return <Skeleton className="h-96 rounded-xl" />
  const set = (p: Partial<Settings>) => setD({ ...d, ...p })
  const dirty = JSON.stringify(d) !== JSON.stringify(q.data)
  const seedStatus = new Map(status.data?.seeds.map((s) => [s.url, s]))

  return (
    <div className="space-y-6 pb-24">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
        <p className="text-sm text-muted-foreground">Server-wide settings. Each account has its own lists and schedule.</p>
      </div>

      <Card className={cn('py-4', !q.data?.publishing_enabled && 'border-amber-500/50 bg-amber-500/5')}>
        <CardContent className="flex items-center gap-4 px-4">
          <Power className="size-5 text-muted-foreground" />
          <div className="flex-1">
            <Label htmlFor="pub" className="text-base">Publishing for all accounts</Label>
            <p className="text-sm text-muted-foreground">
              Master switch. When off, every account runs as a dry run regardless of its own setting.
            </p>
          </div>
          <Switch
            id="pub"
            checked={q.data?.publishing_enabled}
            onCheckedChange={(v) => q.data && save.mutate({ ...q.data, publishing_enabled: v })}
          />
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Seed relays</CardTitle>
            <CardDescription>
              Indexers used to discover lists and look up each account's current lists. Accounts' profiles and lists are also sent here. They're never put in anyone's relay list.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <UrlList value={d.seeds} onChange={(seeds) => set({ seeds })} placeholder="wss://indexer.example.com" />
            {d.seeds.length > 0 && (
              <ul className="space-y-1 text-xs">
                {d.seeds.map((u) => {
                  const s = seedStatus.get(u)
                  return (
                    <li key={u} className="flex items-center gap-2">
                      <span className={cn('size-2 rounded-full', s?.alive ? 'bg-emerald-500' : s?.alive === false ? 'bg-red-500' : 'bg-muted-foreground/40')} />
                      <span className="flex-1 font-mono">{u}</span>
                      <span className="text-muted-foreground">
                        {s?.alive === false ? `failing (${s.consecutive_failures}): ${s.last_error ?? ''}` : s?.last_ok ? `ok ${ago(s.last_ok)}` : 'unchecked'}
                      </span>
                    </li>
                  )
                })}
              </ul>
            )}
            <NumberField id="dead" label="Alert after failures" hint="Consecutive failed checks before a seed is reported dead" value={d.dead_after_failures} onChange={(n) => set({ dead_after_failures: n })} min={1} max={100} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Discovery & probing</CardTitle>
            <CardDescription>How often other people's lists are sampled, and how hard servers are checked.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <NumberField id="disc" label="Rediscover every" value={d.discovery_hours} onChange={(n) => set({ discovery_hours: n })} min={1} max={720} suffix="hours" />
            <NumberField id="probe" label="Re-probe popular servers every" value={d.probe_hours} onChange={(n) => set({ probe_hours: n })} min={1} max={720} suffix="hours" />
            <NumberField id="sample" label="Lists sampled per seed" value={d.sample_lists} onChange={(n) => set({ sample_lists: n })} min={100} max={100000} />
            <NumberField id="mrp" label="Relays probed" hint="The most used ones, plus everything accounts use" value={d.max_relay_probes} onChange={(n) => set({ max_relay_probes: n })} min={5} max={500} />
            <NumberField id="mbp" label="Blossom servers probed" value={d.max_blossom_probes} onChange={(n) => set({ max_blossom_probes: n })} min={5} max={500} />
            <NumberField id="pt" label="Probe timeout" value={d.probe_timeout_secs} onChange={(n) => set({ probe_timeout_secs: n })} min={2} max={60} suffix="sec" />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Trust</CardTitle>
            <CardDescription>
              Anyone can publish lists from thousands of fresh keys to make a relay look popular. Counting only people your accounts follow stops that.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div className="space-y-1">
                <Label htmlFor="trusted">Only count people the managed accounts follow</Label>
                <p className="text-xs text-muted-foreground">Falls back to the public sample until enough followed people have lists.</p>
              </div>
              <Switch id="trusted" checked={d.trusted_discovery} onCheckedChange={(v) => set({ trusted_discovery: v })} />
            </div>
            <NumberField id="mta" label="Followed people needed" hint="With fewer relay lists than this, the public sample is used" value={d.min_trusted_authors} onChange={(n) => set({ min_trusted_authors: n })} min={1} max={10000} />
            <NumberField id="age" label="New candidates wait" hint="Days before a newly discovered server can be picked automatically" value={d.candidate_min_age_days} onChange={(n) => set({ candidate_min_age_days: n })} min={0} max={90} suffix="days" />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Excluded everywhere</CardTitle>
            <CardDescription>Never put in any account's lists. URLs or bare hosts.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label>Relays</Label>
              <UrlList value={d.exclude_relays} onChange={(exclude_relays) => set({ exclude_relays })} placeholder="relay.example.com" />
            </div>
            <div className="space-y-2">
              <Label>Blossom servers</Label>
              <UrlList value={d.exclude_blossom} onChange={(exclude_blossom) => set({ exclude_blossom })} placeholder="blossom.example.com" />
            </div>
          </CardContent>
        </Card>

        <Card className={cn(status.data && !status.data.vault_protected && 'border-amber-500/50')}>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              {status.data?.vault_protected ? (
                <ShieldCheck className="size-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="size-4 text-amber-500" />
              )}
              Key storage
            </CardTitle>
            <CardDescription>
              Account keys are encrypted with XChaCha20-Poly1305 inside AES-256-GCM (independent HKDF-SHA512 keys) under the master key.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {status.data?.vault_protected ? (
              <p>
                master.key is protected by a passphrase (Argon2id, 128 MiB). A stolen data folder or backup can't decrypt the keys without it.
              </p>
            ) : (
              <>
                <p>
                  master.key is <span className="font-medium">not passphrase-protected</span>: anyone with the data folder or a backup of it can decrypt every stored key.
                </p>
                <p className="text-muted-foreground">
                  Protect it by running <code className="rounded bg-muted px-1">relayscout set-passphrase</code>, or start with{' '}
                  <code className="rounded bg-muted px-1">RELAYSCOUT_PASSPHRASE_FILE</code> pointing at a secret. Without the passphrase at start, the server stays locked until an admin unlocks it here.
                </p>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Alerts</CardTitle>
            <CardDescription>Discord-compatible webhook for warnings, like a seed relay that stopped answering.</CardDescription>
          </CardHeader>
          <CardContent>
            <Input
              placeholder="https://discord.com/api/webhooks/…"
              value={d.alert_webhook ?? ''}
              onChange={(e) => set({ alert_webhook: e.target.value || null })}
            />
          </CardContent>
        </Card>
      </div>

      {dirty && (
        <div className="fixed inset-x-0 bottom-4 z-20 flex justify-center px-4">
          <div className="flex items-center gap-3 rounded-full border bg-background/95 py-2 pr-2 pl-5 shadow-lg backdrop-blur">
            <span className="text-sm">Unsaved changes</span>
            <Button variant="ghost" size="sm" onClick={() => setD(q.data!)}>
              Discard
            </Button>
            <Button size="sm" className="rounded-full" onClick={() => save.mutate(d)} disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              Save
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
