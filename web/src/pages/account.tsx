import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useParams } from 'react-router-dom'
import {
  Copy, Eye, HardDrive, Loader2, MoreHorizontal, Pencil, Play, Radio, KeyRound, Trash2, Clock, Info, AlertTriangle, CircleCheck, CircleX,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  api, ApiError, type Account, type AccountSettings, type Activity, type Candidate, type Discovery, type ListSettings, type Mode, type Status,
} from '@/lib/api'
import { ago, fullTime, INTERVALS, shortNpub, until } from '@/lib/format'
import { AccountAvatar } from '@/components/account-avatar'
import { HealthDot } from '@/components/health-dot'
import { UrlList } from '@/components/url-list'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { cn } from '@/lib/utils'

const errMsg = (e: unknown) => (e instanceof ApiError ? e.message : 'Something went wrong')

export function AccountPage() {
  const { id } = useParams()
  const qc = useQueryClient()
  const account = useQuery({
    queryKey: ['account', id],
    queryFn: () => api.get<Account>(`/accounts/${id}`),
    refetchInterval: (q) => (q.state.data?.busy ? 2500 : 30000),
  })
  const discovery = useQuery({ queryKey: ['discovery'], queryFn: () => api.get<Discovery>('/discovery'), staleTime: 60_000 })
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get<Status>('/status') })

  // When a run finishes, refresh everything that depends on it.
  const busy = account.data?.busy
  useEffect(() => {
    if (busy === false) {
      qc.invalidateQueries({ queryKey: ['activity', id] })
      qc.invalidateQueries({ queryKey: ['discovery'] })
      qc.invalidateQueries({ queryKey: ['accounts'] })
    }
  }, [busy, id, qc])

  if (account.isLoading) return <Skeleton className="h-96 rounded-xl" />
  if (!account.data) return <p className="text-muted-foreground">Account not found.</p>
  return <AccountView a={account.data} discovery={discovery.data} publishingEnabled={status.data?.publishing_enabled ?? true} />
}

function AccountView({ a, discovery, publishingEnabled }: { a: Account; discovery?: Discovery; publishingEnabled: boolean }) {
  const qc = useQueryClient()
  const nav = useNavigate()
  const [draft, setDraft] = useState<AccountSettings>(a.settings)
  const [renameOpen, setRenameOpen] = useState(false)
  const [keyOpen, setKeyOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const dirty = JSON.stringify(draft) !== JSON.stringify(a.settings)

  // Take server changes when there are no local edits.
  useEffect(() => {
    if (!dirty) setDraft(a.settings)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [a.settings])

  const relayHealth = useMemo(() => new Map(discovery?.relays.map((c) => [c.url, c])), [discovery])
  const blossomHealth = useMemo(() => new Map(discovery?.blossom.map((c) => [c.url, c])), [discovery])
  const usable = (cs?: Candidate[]) => cs?.filter((c) => c.ok && !c.ineligible && !c.excluded).map((c) => c.url) ?? []

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['account', String(a.id)] })
    qc.invalidateQueries({ queryKey: ['accounts'] })
  }

  const save = useMutation({
    mutationFn: (body: { settings?: AccountSettings; label?: string }) => api.patch<Account>(`/accounts/${a.id}`, body),
    onSuccess: (acc) => {
      qc.setQueryData(['account', String(a.id)], acc)
      setDraft(acc.settings)
      qc.invalidateQueries({ queryKey: ['accounts'] })
      toast.success('Saved')
    },
    onError: (e) => toast.error(errMsg(e)),
  })

  const run = useMutation({
    mutationFn: (preview: boolean) => api.post(`/accounts/${a.id}/run`, { preview }),
    onSuccess: (_, preview) => {
      toast.info(preview ? 'Preview started' : 'Run started', { description: 'Checking relays and servers, this takes about a minute.' })
      refresh()
    },
    onError: (e) => toast.error(errMsg(e)),
  })

  const togglePublish = (on: boolean) => save.mutate({ settings: { ...a.settings, publish: on } })

  const copy = (s: string) => {
    navigator.clipboard.writeText(s)
    toast.success('Copied')
  }

  const s = a.state
  return (
    <div className="space-y-6 pb-24">
      {/* header */}
      <div className="flex flex-wrap items-center gap-4">
        <AccountAvatar account={a} className="size-14 text-lg" />
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-2xl font-semibold tracking-tight">{a.label}</h1>
          <button onClick={() => copy(a.npub)} className="flex items-center gap-1.5 font-mono text-xs text-muted-foreground hover:text-foreground">
            {s.profile_name && <span className="font-sans">{s.profile_name} ·</span>}
            {shortNpub(a.npub)} <Copy className="size-3" />
          </button>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" onClick={() => run.mutate(true)} disabled={a.busy || run.isPending}>
            <Eye /> Preview
          </Button>
          <Button onClick={() => run.mutate(false)} disabled={a.busy || run.isPending}>
            {a.busy ? <Loader2 className="animate-spin" /> : <Play />}
            {a.busy ? 'Running…' : 'Run now'}
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" aria-label="More">
                <MoreHorizontal />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onClick={() => setRenameOpen(true)}>
                <Pencil /> Rename
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setKeyOpen(true)}>
                <KeyRound /> Re-enter key
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onClick={() => setDeleteOpen(true)}>
                <Trash2 /> Remove account
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* publish switch */}
      <Card className={cn('py-4', a.settings.publish && publishingEnabled && 'border-emerald-500/40 bg-emerald-500/5')}>
        <CardContent className="flex items-center gap-4 px-4">
          <Switch id="publish" checked={a.settings.publish} onCheckedChange={togglePublish} disabled={save.isPending} />
          <div className="flex-1">
            <Label htmlFor="publish" className="text-base">
              {a.settings.publish ? 'Publishing is on' : 'Dry run'}
            </Label>
            <p className="text-sm text-muted-foreground">
              {a.settings.publish
                ? 'Changes are signed and sent to Nostr on schedule.'
                : 'Plans are made and shown here, but nothing is signed or sent.'}
              {!publishingEnabled && ' An admin has paused publishing for everyone.'}
            </p>
          </div>
          <div className="hidden text-right text-xs text-muted-foreground sm:block">
            <p>Last run {ago(s.last_reconcile)}</p>
            <p>Next {until(a.next_run_at)}</p>
          </div>
        </CardContent>
      </Card>

      {s.last_message?.startsWith('error') && (
        <Alert variant="destructive">
          <AlertTriangle />
          <AlertTitle>Last run failed</AlertTitle>
          <AlertDescription>{s.last_message.replace(/^error: /, '')}</AlertDescription>
        </Alert>
      )}

      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="relays">Relays</TabsTrigger>
          <TabsTrigger value="blossom">Blossom</TabsTrigger>
          <TabsTrigger value="schedule">Schedule</TabsTrigger>
          <TabsTrigger value="activity">Activity</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-4 space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <ListDiff
              title="Relay list"
              icon={<Radio className="size-4" />}
              kind="kind 10002"
              current={s.current_relays}
              planned={s.planned_relays}
              health={relayHealth}
              markers={s.current_relay_markers}
              publishedAt={s.relay_list_created_at}
              mode={a.settings.relays.mode}
              ran={!!s.last_reconcile}
            />
            <ListDiff
              title="Blossom servers"
              icon={<HardDrive className="size-4" />}
              kind="kind 10063"
              current={s.current_blossom}
              planned={s.planned_blossom}
              health={blossomHealth}
              publishedAt={s.blossom_list_created_at}
              mode={a.settings.blossom.mode}
              ran={!!s.last_reconcile}
            />
          </div>
          {s.last_message && !s.last_message.startsWith('error') && (
            <p className="flex items-start gap-2 rounded-lg bg-muted/50 p-3 text-sm text-muted-foreground">
              <Info className="mt-0.5 size-4 shrink-0" />
              {s.last_message}
            </p>
          )}
        </TabsContent>

        <TabsContent value="relays" className="mt-4">
          <ListEditor
            what="relay"
            value={draft.relays}
            onChange={(relays) => setDraft({ ...draft, relays })}
            placeholder="wss://relay.example.com"
            suggestions={usable(discovery?.relays)}
          />
        </TabsContent>
        <TabsContent value="blossom" className="mt-4">
          <ListEditor
            what="Blossom server"
            value={draft.blossom}
            onChange={(blossom) => setDraft({ ...draft, blossom })}
            placeholder="https://blossom.example.com"
            suggestions={usable(discovery?.blossom)}
          />
        </TabsContent>

        <TabsContent value="schedule" className="mt-4">
          <ScheduleEditor value={draft} onChange={setDraft} account={a} />
        </TabsContent>

        <TabsContent value="activity" className="mt-4">
          <ActivityLog accountId={a.id} />
        </TabsContent>
      </Tabs>

      {/* save bar */}
      {dirty && (
        <div className="fixed inset-x-0 bottom-4 z-20 flex justify-center px-4">
          <div className="flex items-center gap-3 rounded-full border bg-background/95 py-2 pr-2 pl-5 shadow-lg backdrop-blur">
            <span className="text-sm">Unsaved changes</span>
            <Button variant="ghost" size="sm" onClick={() => setDraft(a.settings)}>
              Discard
            </Button>
            <Button size="sm" className="rounded-full" onClick={() => save.mutate({ settings: draft })} disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />}
              Save
            </Button>
          </div>
        </div>
      )}

      <RenameDialog open={renameOpen} onOpenChange={setRenameOpen} label={a.label} onSave={(label) => save.mutate({ label })} />
      <KeyDialog open={keyOpen} onOpenChange={setKeyOpen} accountId={a.id} />
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {a.label}?</AlertDialogTitle>
            <AlertDialogDescription>
              relayscout deletes its copy of the key and stops managing this account. Lists already published on Nostr stay as they are.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              onClick={async () => {
                try {
                  await api.del(`/accounts/${a.id}`)
                  await qc.invalidateQueries({ queryKey: ['accounts'] })
                  toast.success(`${a.label} removed`)
                  nav('/')
                } catch (e) {
                  toast.error(errMsg(e))
                }
              }}
            >
              Remove
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function ListDiff({
  title, icon, kind, current, planned, health, markers, publishedAt, mode, ran,
}: {
  title: string
  icon: React.ReactNode
  kind: string
  current: string[]
  planned: string[]
  health: Map<string, Candidate>
  markers?: Record<string, string>
  publishedAt: number | null
  mode: Mode
  ran: boolean
}) {
  const all = [...new Set([...planned, ...current])]
  const changes = all.filter((u) => !(planned.includes(u) && current.includes(u))).length
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            {icon} {title}
          </CardTitle>
          <div className="flex items-center gap-1.5">
            <Badge variant="outline" className="capitalize">{mode}</Badge>
            {ran && (changes > 0 ? <Badge className="bg-amber-500/15 text-amber-700 dark:text-amber-400">{changes} to change</Badge> : <Badge variant="secondary">Up to date</Badge>)}
          </div>
        </div>
        <CardDescription>
          {kind} · {publishedAt ? `published ${ago(publishedAt)}` : 'nothing published yet'}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {!ran ? (
          <p className="text-sm text-muted-foreground">Waiting for the first run…</p>
        ) : all.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing yet. No healthy candidates found.</p>
        ) : (
          <ul className="divide-y">
            {all.map((u) => {
              const add = planned.includes(u) && !current.includes(u)
              const drop = !planned.includes(u) && current.includes(u)
              return (
                <li key={u} className="flex items-center gap-2.5 py-2 text-sm">
                  <HealthDot c={health.get(u)} />
                  <span className={cn('flex-1 truncate font-mono text-xs', drop && 'text-muted-foreground line-through')}>{u}</span>
                  {markers?.[u] && <Badge variant="outline" className="text-[10px]">{markers[u]}</Badge>}
                  {add && <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">add</Badge>}
                  {drop && <Badge className="bg-red-500/15 text-red-700 dark:text-red-400">drop</Badge>}
                  {health.get(u)?.rtt_ms != null && !drop && (
                    <span className="w-14 text-right text-xs text-muted-foreground tabular-nums">{health.get(u)!.rtt_ms} ms</span>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

const MODES: { value: Mode; title: string; body: string }[] = [
  { value: 'auto', title: 'Automatic', body: 'Your always list first, then healthy ones you already have, then the best of what discovery finds.' },
  { value: 'manual', title: 'Manual', body: 'Publish exactly your always list. Nothing is added or dropped automatically.' },
  { value: 'off', title: 'Off', body: "Don't touch this list." },
]

function ListEditor({
  what, value, onChange, placeholder, suggestions,
}: {
  what: string
  value: ListSettings
  onChange: (v: ListSettings) => void
  placeholder: string
  suggestions: string[]
}) {
  const set = (p: Partial<ListSettings>) => onChange({ ...value, ...p })
  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_1.4fr]">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">How it's managed</CardTitle>
        </CardHeader>
        <CardContent className="space-y-5">
          <RadioGroup value={value.mode} onValueChange={(m) => set({ mode: m as Mode })} className="gap-2">
            {MODES.map((m) => (
              <Label
                key={m.value}
                htmlFor={`${what}-${m.value}`}
                className={cn('flex cursor-pointer items-start gap-3 rounded-lg border p-3 font-normal', value.mode === m.value && 'border-foreground/30 bg-muted/50')}
              >
                <RadioGroupItem value={m.value} id={`${what}-${m.value}`} className="mt-0.5" />
                <div className="space-y-0.5">
                  <p className="font-medium">{m.title}</p>
                  <p className="text-xs text-muted-foreground">{m.body}</p>
                </div>
              </Label>
            ))}
          </RadioGroup>
          {value.mode === 'auto' && (
            <>
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor={`${what}-count`}>How many {what}s</Label>
                <Input
                  id={`${what}-count`}
                  type="number"
                  min={1}
                  max={30}
                  value={value.count}
                  onChange={(e) => set({ count: Number(e.target.value) || 1 })}
                  className="w-20"
                />
              </div>
              <div className="flex items-center justify-between gap-4">
                <div>
                  <Label htmlFor={`${what}-keep`}>Keep what I already have</Label>
                  <p className="text-xs text-muted-foreground">While healthy, so the list doesn't churn.</p>
                </div>
                <Switch id={`${what}-keep`} checked={value.keep_existing} onCheckedChange={(v) => set({ keep_existing: v })} />
              </div>
            </>
          )}
        </CardContent>
      </Card>
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{value.mode === 'manual' ? 'Your list' : 'Always keep'}</CardTitle>
            <CardDescription>
              {value.mode === 'manual'
                ? 'Published exactly as listed.'
                : `Always in the list while reachable, even if paid or invite-only for strangers.`}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <UrlList value={value.always} onChange={(always) => set({ always })} placeholder={placeholder} suggestions={suggestions} />
          </CardContent>
        </Card>
        {value.mode === 'auto' && (
          <>
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Starter list</CardTitle>
                <CardDescription>Used as the starting point if this account has never published a list. After that, automation takes over.</CardDescription>
              </CardHeader>
              <CardContent>
                <UrlList value={value.starter} onChange={(starter) => set({ starter })} placeholder={placeholder} suggestions={suggestions} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Never use</CardTitle>
                <CardDescription>URLs or bare hosts that never go in this list.</CardDescription>
              </CardHeader>
              <CardContent>
                <UrlList value={value.never} onChange={(never) => set({ never })} placeholder="relay.example.com" />
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

function ScheduleEditor({ value, onChange, account }: { value: AccountSettings; onChange: (v: AccountSettings) => void; account: Account }) {
  const preset = INTERVALS.some((i) => i.hours === value.interval_hours)
  const [custom, setCustom] = useState(!preset)
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Clock className="size-4" /> Run schedule
          </CardTitle>
          <CardDescription>How often this account's lists are checked and updated.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <Select
            value={custom ? 'custom' : String(value.interval_hours)}
            onValueChange={(v) => {
              if (v === 'custom') return setCustom(true)
              setCustom(false)
              onChange({ ...value, interval_hours: Number(v) })
            }}
          >
            <SelectTrigger className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {INTERVALS.map((i) => (
                <SelectItem key={i.hours} value={String(i.hours)}>
                  {i.label}
                </SelectItem>
              ))}
              <SelectItem value="custom">Custom…</SelectItem>
            </SelectContent>
          </Select>
          {custom && (
            <div className="flex items-center gap-2">
              <span className="text-sm">Every</span>
              <Input
                type="number"
                min={1}
                max={2160}
                value={value.interval_hours}
                onChange={(e) => onChange({ ...value, interval_hours: Math.max(1, Number(e.target.value) || 1) })}
                className="w-24"
              />
              <span className="text-sm">hours</span>
            </div>
          )}
          <div className="grid grid-cols-2 gap-2 rounded-lg bg-muted/50 p-3 text-sm">
            <span className="text-muted-foreground">Last run</span>
            <span>{fullTime(account.state.last_reconcile)}</span>
            <span className="text-muted-foreground">Next run</span>
            <span>{account.next_run_at ? fullTime(account.next_run_at) : 'Soon'}</span>
            <span className="text-muted-foreground">Last published</span>
            <span>{fullTime(account.state.last_publish)}</span>
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Rebroadcast</CardTitle>
          <CardDescription>
            Resend an unchanged list (the same signed event) once it's this old, so relays and indexers that dropped it get it back.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex items-center gap-2">
          <span className="text-sm">After</span>
          <Input
            type="number"
            min={1}
            max={365}
            value={value.rebroadcast_after_days}
            onChange={(e) => onChange({ ...value, rebroadcast_after_days: Math.max(1, Number(e.target.value) || 1) })}
            className="w-20"
          />
          <span className="text-sm">days</span>
        </CardContent>
      </Card>
    </div>
  )
}

export function ActivityLog({ accountId }: { accountId?: number }) {
  const q = useQuery({
    queryKey: ['activity', accountId ? String(accountId) : 'global'],
    queryFn: () => api.get<Activity[]>(accountId ? `/accounts/${accountId}/activity?limit=200` : '/activity?limit=200'),
    refetchInterval: 15000,
  })
  if (q.isLoading) return <Skeleton className="h-40 rounded-xl" />
  if (!q.data?.length) return <p className="text-sm text-muted-foreground">Nothing logged yet.</p>
  const icon = (l: string) =>
    l === 'error' ? <CircleX className="size-4 text-red-500" /> : l === 'warn' ? <AlertTriangle className="size-4 text-amber-500" /> : <CircleCheck className="size-4 text-muted-foreground" />
  return (
    <Card className="py-2">
      <CardContent className="px-0">
        <ul className="divide-y">
          {q.data.map((e) => (
            <li key={e.id} className="flex gap-3 px-4 py-2.5 text-sm">
              <span className="mt-0.5">{icon(e.level)}</span>
              <span className="flex-1 break-words">{e.message}</span>
              <span className="shrink-0 text-xs text-muted-foreground" title={fullTime(e.ts)}>
                {ago(e.ts)}
              </span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

function RenameDialog({ open, onOpenChange, label, onSave }: { open: boolean; onOpenChange: (o: boolean) => void; label: string; onSave: (l: string) => void }) {
  const [v, setV] = useState(label)
  useEffect(() => setV(label), [label, open])
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            onSave(v)
            onOpenChange(false)
          }}
          className="space-y-4"
        >
          <DialogHeader>
            <DialogTitle>Rename account</DialogTitle>
          </DialogHeader>
          <Input value={v} onChange={(e) => setV(e.target.value)} maxLength={64} required autoFocus />
          <DialogFooter>
            <Button type="submit">Save</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function KeyDialog({ open, onOpenChange, accountId }: { open: boolean; onOpenChange: (o: boolean) => void; accountId: number }) {
  const [v, setV] = useState('')
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open={open} onOpenChange={(o) => { onOpenChange(o); if (!o) setV('') }}>
      <DialogContent>
        <form
          onSubmit={async (e) => {
            e.preventDefault()
            setBusy(true)
            try {
              await api.put(`/accounts/${accountId}/key`, { nsec: v })
              toast.success('Key updated')
              setV('')
              onOpenChange(false)
            } catch (err) {
              toast.error(errMsg(err))
            } finally {
              setBusy(false)
            }
          }}
          className="space-y-4"
        >
          <DialogHeader>
            <DialogTitle>Re-enter private key</DialogTitle>
            <DialogDescription>For the same pubkey, e.g. after the server's master key was replaced.</DialogDescription>
          </DialogHeader>
          <Input type="password" autoComplete="off" className="font-mono" placeholder="nsec1…" value={v} onChange={(e) => setV(e.target.value)} required />
          <DialogFooter>
            <Button type="submit" disabled={busy}>
              {busy && <Loader2 className="animate-spin" />}
              Save key
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
