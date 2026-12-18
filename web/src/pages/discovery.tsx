import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Compass, Loader2, Search } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError, type Candidate, type Discovery } from '@/lib/api'
import { ago } from '@/lib/format'
import { HealthDot, healthText } from '@/components/health-dot'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'

export function DiscoveryPage({ admin }: { admin: boolean }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['discovery'], queryFn: () => api.get<Discovery>('/discovery'), refetchInterval: 30000 })
  const [tab, setTab] = useState<'relays' | 'blossom'>('relays')
  const [search, setSearch] = useState('')
  const [usableOnly, setUsableOnly] = useState(false)

  const run = useMutation({
    mutationFn: () => api.post('/discovery/run'),
    onSuccess: () => {
      toast.info('Discovery started', { description: 'Sampling lists and probing servers, a minute or two.' })
      qc.invalidateQueries({ queryKey: ['status'] })
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : 'Failed'),
  })

  const rows = useMemo(() => {
    const list: Candidate[] = (tab === 'relays' ? q.data?.relays : q.data?.blossom) ?? []
    const s = search.trim().toLowerCase()
    return list.filter((c) => (!s || c.url.includes(s)) && (!usableOnly || (c.ok && !c.ineligible && !c.excluded)))
  }, [q.data, tab, search, usableOnly])
  const maxPop = Math.max(1, ...rows.map((r) => r.popularity))
  const d = q.data

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Discovery</h1>
          <p className="text-sm text-muted-foreground">
            {d?.last_discovery
              ? `Sampled ${d.sampled_relay_lists.toLocaleString()} relay lists and ${d.sampled_blossom_lists.toLocaleString()} Blossom lists ${ago(d.last_discovery)}${
                  d.sample_mode === 'trusted'
                    ? ` from admin accounts and their follows (${d.trusted_authors.toLocaleString()} accounts)`
                    : d.sample_mode === 'public'
                      ? ' from the public sample'
                      : ''
                }. Probed ${ago(d.last_probe)}.`
              : 'Discovery runs automatically shortly after startup.'}
          </p>
        </div>
        {admin && (
          <Button variant="outline" onClick={() => run.mutate()} disabled={run.isPending}>
            {run.isPending ? <Loader2 className="animate-spin" /> : <Compass />}
            Run discovery now
          </Button>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Tabs value={tab} onValueChange={(v) => setTab(v as 'relays' | 'blossom')}>
          <TabsList>
            <TabsTrigger value="relays">Relays {d && <Badge variant="secondary" className="ml-1">{d.relays.length}</Badge>}</TabsTrigger>
            <TabsTrigger value="blossom">Blossom {d && <Badge variant="secondary" className="ml-1">{d.blossom.length}</Badge>}</TabsTrigger>
          </TabsList>
        </Tabs>
        <div className="relative max-w-xs flex-1">
          <Search className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input placeholder="Filter…" value={search} onChange={(e) => setSearch(e.target.value)} className="pl-8" />
        </div>
        <div className="flex items-center gap-2">
          <Switch id="usable" checked={usableOnly} onCheckedChange={setUsableOnly} />
          <Label htmlFor="usable">Usable only</Label>
        </div>
      </div>

      {q.isLoading ? (
        <Skeleton className="h-96 rounded-xl" />
      ) : (
        <Card className="py-0">
          <CardContent className="px-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead>{tab === 'relays' ? 'Relay' : 'Server'}</TableHead>
                  <TableHead className="w-48">Used by</TableHead>
                  <TableHead className="w-20 text-right">Latency</TableHead>
                  <TableHead className="w-20 text-right">Uptime</TableHead>
                  <TableHead className="hidden md:table-cell">Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.slice(0, 400).map((c) => (
                  <TableRow key={c.url} className={c.excluded ? 'opacity-50' : ''}>
                    <TableCell>
                      <HealthDot c={c} />
                    </TableCell>
                    <TableCell className="max-w-xs truncate font-mono text-xs">{c.url}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                          <div className="h-full rounded-full bg-gradient-to-r from-violet-500 to-fuchsia-500" style={{ width: `${(Math.log(1 + c.popularity) / Math.log(1 + maxPop)) * 100}%` }} />
                        </div>
                        <span className="w-10 text-right text-xs tabular-nums">{c.popularity}</span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right text-xs tabular-nums">{c.rtt_ms != null ? `${c.rtt_ms} ms` : '—'}</TableCell>
                    <TableCell className="text-right text-xs tabular-nums">{c.uptime != null && c.checks > 0 ? `${Math.round(c.uptime * 100)}%` : '—'}</TableCell>
                    <TableCell className="hidden max-w-xs truncate text-xs text-muted-foreground md:table-cell">
                      {c.excluded ? 'Excluded' : healthText(c)}
                    </TableCell>
                  </TableRow>
                ))}
                {rows.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                      Nothing here yet.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
