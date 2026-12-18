import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Loader2, Lock } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError } from '@/lib/api'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger,
} from '@/components/ui/dialog'

/** Shown while master.key is passphrase-protected and not yet unlocked. */
export function VaultBanner({ admin }: { admin: boolean }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [pass, setPass] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.post('/vault/unlock', { passphrase: pass })
      setPass('')
      setOpen(false)
      toast.success('Vault unlocked', { description: 'Due accounts will run shortly.' })
      qc.invalidateQueries()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Something went wrong')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Alert className="mb-6 border-amber-500/50 bg-amber-500/5">
      <Lock className="text-amber-600 dark:text-amber-400" />
      <AlertTitle>The key vault is locked</AlertTitle>
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        <span>
          Stored keys are protected by a passphrase. Nothing is signed or published until{' '}
          {admin ? 'you unlock it.' : 'an admin unlocks it.'}
        </span>
        {admin && (
          <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) { setPass(''); setError(null) } }}>
            <DialogTrigger asChild>
              <Button size="sm">Unlock</Button>
            </DialogTrigger>
            <DialogContent>
              <form onSubmit={submit} className="space-y-4">
                <DialogHeader>
                  <DialogTitle>Unlock the key vault</DialogTitle>
                  <DialogDescription>
                    Enter the passphrase protecting master.key. It stays unlocked until the server restarts.
                  </DialogDescription>
                </DialogHeader>
                <Input type="password" autoComplete="off" autoFocus value={pass} onChange={(e) => setPass(e.target.value)} required />
                {error && <p className="text-sm text-destructive">{error}</p>}
                <DialogFooter>
                  <Button type="submit" disabled={busy}>
                    {busy && <Loader2 className="animate-spin" />}
                    {busy ? 'Deriving key…' : 'Unlock'}
                  </Button>
                </DialogFooter>
              </form>
            </DialogContent>
          </Dialog>
        )}
      </AlertDescription>
    </Alert>
  )
}
