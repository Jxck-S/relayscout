import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Loader2, Lock, Plus } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError, type Account } from '@/lib/api'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'

export function AddAccount({ size = 'default' }: { size?: 'default' | 'lg' }) {
  const qc = useQueryClient()
  const nav = useNavigate()
  const [open, setOpen] = useState(false)
  const [label, setLabel] = useState('')
  const [nsec, setNsec] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const a = await api.post<Account>('/accounts', { label, nsec })
      setNsec('')
      setLabel('')
      setOpen(false)
      toast.success(`${a.label} added`, { description: 'Taking a first look now (dry run).' })
      await qc.invalidateQueries({ queryKey: ['accounts'] })
      nav(`/accounts/${a.id}`)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Something went wrong')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) { setNsec(''); setError(null) } }}>
      <DialogTrigger asChild>
        <Button size={size}>
          <Plus /> Add account
        </Button>
      </DialogTrigger>
      <DialogContent>
        <form onSubmit={submit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>Add a Nostr account</DialogTitle>
            <DialogDescription>
              relayscout signs this account's relay and Blossom lists, so it needs the private key.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="label">Name</Label>
            <Input id="label" placeholder="Personal, Bot…" value={label} onChange={(e) => setLabel(e.target.value)} required maxLength={64} autoFocus />
          </div>
          <div className="space-y-2">
            <Label htmlFor="nsec">Private key</Label>
            <Input id="nsec" type="password" autoComplete="off" spellCheck={false} placeholder="nsec1… or hex" value={nsec} onChange={(e) => setNsec(e.target.value)} required className="font-mono" />
            <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
              <Lock className="mt-0.5 size-3 shrink-0" />
              Encrypted at rest (AES-256-GCM) and never shown again. Publishing starts off: you'll see a dry run first.
            </p>
          </div>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button type="submit" disabled={busy}>
              {busy && <Loader2 className="animate-spin" />}
              Add account
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
