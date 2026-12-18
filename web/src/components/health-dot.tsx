import type { Candidate } from '@/lib/api'
import { cn } from '@/lib/utils'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { ago } from '@/lib/format'

export function healthText(c?: Candidate): string {
  if (!c || !c.probed) return 'Not checked yet'
  if (c.ok === false) return `Down: ${c.last_error ?? 'no answer'}`
  if (c.ineligible) return `Answers, but ${c.ineligible}`
  return `Healthy · ${c.rtt_ms ?? '?'} ms · ${Math.round((c.uptime ?? 0) * 100)}% uptime`
}

export function HealthDot({ c, className }: { c?: Candidate; className?: string }) {
  const color = !c || !c.probed ? 'bg-muted-foreground/40' : c.ok === false ? 'bg-red-500' : c.ineligible ? 'bg-amber-500' : 'bg-emerald-500'
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className={cn('inline-block size-2 shrink-0 rounded-full', color, className)} />
      </TooltipTrigger>
      <TooltipContent>
        {healthText(c)}
        {c?.last_checked ? ` · checked ${ago(c.last_checked)}` : ''}
      </TooltipContent>
    </Tooltip>
  )
}
