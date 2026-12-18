import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Compass, HardDrive, Radio, ServerCrash, Loader2, ArrowRight, Sparkles } from 'lucide-react'
import { api, type Account, type Status, type User } from '@/lib/api'
import { ago, intervalLabel, shortNpub, until } from '@/lib/format'
import { AddAccount } from '@/components/add-account'
import { AccountAvatar } from '@/components/account-avatar'
import { Stat } from '@/components/stat'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

function sameSet(a: string[], b: string[]) {
  return a.length === b.length && a.every((x) => b.includes(x))
}

export function AccountCard({ a }: { a: Account }) {
  const s = a.state
  const relayChange = !sameSet(s.planned_relays, s.current_relays) && s.planned_relays.length > 0
  const blossomChange = !sameSet(s.planned_blossom, s.current_blossom) && s.planned_blossom.length > 0
  return (
    <Link to={`/accounts/${a.id}`} className="group">
      <Card className="h-full transition-colors group-hover:border-foreground/20">
        <CardHeader className="flex flex-row items-center gap-3">
          <AccountAvatar account={a} />
          <div className="min-w-0 flex-1">
            <CardTitle className="truncate">{a.label}</CardTitle>
            <CardDescription className="truncate font-mono text-xs">
              {s.profile_name ? `${s.profile_name} · ` : ''}
              {shortNpub(a.npub)}
            </CardDescription>
          </div>
          {a.busy ? (
            <Loader2 className="size-4 animate-spin text-muted-foreground" />
          ) : a.settings.publish ? (
            <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">Live</Badge>
          ) : (
            <Badge variant="outline">Dry run</Badge>
          )}
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-lg bg-muted/60 p-2.5">
              <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Radio className="size-3" /> Relays
              </p>
              <p className="font-medium tabular-nums">
                {s.current_relays.length}
                {relayChange && <span className="ml-1.5 text-xs text-amber-600 dark:text-amber-400">change planned</span>}
              </p>
            </div>
            <div className="rounded-lg bg-muted/60 p-2.5">
              <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <HardDrive className="size-3" /> Blossom
              </p>
              <p className="font-medium tabular-nums">
                {s.current_blossom.length}
                {blossomChange && <span className="ml-1.5 text-xs text-amber-600 dark:text-amber-400">change planned</span>}
              </p>
            </div>
          </div>
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>{intervalLabel(a.settings.interval_hours)}</span>
            <Tooltip>
              <TooltipTrigger asChild>
                <span>
                  ran {ago(s.last_reconcile)} · next {until(a.next_run_at)}
                </span>
              </TooltipTrigger>
              <TooltipContent className="max-w-xs">{s.last_message ?? 'Not run yet'}</TooltipContent>
            </Tooltip>
          </div>
          {a.owner && <p className="text-xs text-muted-foreground">Owner: {a.owner}</p>}
        </CardContent>
      </Card>
    </Link>
  )
}

export function Dashboard({ user }: { user: User }) {
  const accounts = useQuery({ queryKey: ['accounts'], queryFn: () => api.get<Account[]>('/accounts') })
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get<Status>('/status') })
  const st = status.data
  const seedsAlive = st?.seeds.filter((s) => s.alive).length ?? 0

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Hi, {user.username}</h1>
          <p className="text-sm text-muted-foreground">Your accounts' relay and Blossom lists, kept healthy automatically.</p>
        </div>
        {accounts.data && accounts.data.length > 0 && <AddAccount />}
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          icon={st && seedsAlive === 0 && st.seeds.length > 0 ? <ServerCrash className="size-4 text-destructive" /> : <Radio className="size-4" />}
          label="Seed relays answering"
          value={st ? `${seedsAlive}/${st.seeds.length}` : '—'}
          hint="Indexers used to look up lists"
        />
        <Stat icon={<Radio className="size-4" />} label="Usable relays" value={st?.usable_relays ?? '—'} hint={st ? `of ${st.known_relays} discovered` : undefined} />
        <Stat icon={<HardDrive className="size-4" />} label="Usable Blossom servers" value={st?.usable_blossom ?? '—'} hint={st ? `of ${st.known_blossom} discovered` : undefined} />
        <Stat
          icon={<Compass className="size-4" />}
          label="Last discovery"
          value={<span className="text-base">{ago(st?.last_discovery)}</span>}
          hint={st?.sampled_relay_lists ? `${st.sampled_relay_lists.toLocaleString()} relay lists sampled` : 'Runs automatically'}
        />
      </div>

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Accounts</h2>
          <Link to="/discovery" className="flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            Browse discovered servers <ArrowRight className="size-3.5" />
          </Link>
        </div>
        {accounts.isLoading ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-52 rounded-xl" />
            ))}
          </div>
        ) : accounts.data?.length ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {accounts.data.map((a) => (
              <AccountCard key={a.id} a={a} />
            ))}
          </div>
        ) : (
          <Card className="border-dashed">
            <CardContent className="flex flex-col items-center gap-4 py-14 text-center">
              <div className="flex size-12 items-center justify-center rounded-full bg-gradient-to-br from-violet-500/20 to-fuchsia-500/20">
                <Sparkles className="size-5 text-violet-500" />
              </div>
              <div className="space-y-1">
                <p className="font-medium">Add your first account</p>
                <p className="max-w-md text-sm text-muted-foreground">
                  relayscout finds relays and Blossom servers people actually use, checks they're healthy, and keeps your published lists current.
                </p>
              </div>
              <AddAccount size="lg" />
            </CardContent>
          </Card>
        )}
      </section>
    </div>
  )
}
