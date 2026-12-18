import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Loader2 } from 'lucide-react'
import { api, ApiError } from '@/lib/api'
import { Logo } from '@/components/logo'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'

export function AuthScreen({ mode }: { mode: 'setup' | 'login' }) {
  const qc = useQueryClient()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [token, setToken] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const setup = mode === 'setup'

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (setup && password !== confirm) return setError("Passwords don't match")
    setBusy(true)
    try {
      await api.post(setup ? '/setup' : '/login', setup ? { username, password, token } : { username, password })
      await qc.invalidateQueries()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Something went wrong')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="relative flex min-h-svh items-center justify-center overflow-hidden bg-muted/40 p-4">
      <div className="pointer-events-none absolute -top-40 left-1/2 size-[36rem] -translate-x-1/2 rounded-full bg-gradient-to-br from-violet-500/20 to-fuchsia-500/10 blur-3xl" />
      <div className="relative w-full max-w-sm space-y-6">
        <Logo className="justify-center text-lg" />
        <Card>
          <CardHeader>
            <CardTitle>{setup ? 'Create the admin account' : 'Sign in'}</CardTitle>
            <CardDescription>
              {setup
                ? "Welcome. This first account manages settings and other users."
                : 'Keep your relay and Blossom lists healthy.'}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-4">
              {setup && (
                <div className="space-y-2">
                  <Label htmlFor="t">Setup token</Label>
                  <Input id="t" autoComplete="off" spellCheck={false} className="font-mono" value={token} onChange={(e) => setToken(e.target.value)} required />
                  <p className="text-xs text-muted-foreground">Printed in the server log on first start, so only whoever runs the server can claim it.</p>
                </div>
              )}
              <div className="space-y-2">
                <Label htmlFor="u">Username</Label>
                <Input id="u" autoComplete="username" autoFocus={!setup} value={username} onChange={(e) => setUsername(e.target.value)} required />
              </div>
              <div className="space-y-2">
                <Label htmlFor="p">Password</Label>
                <Input
                  id="p"
                  type="password"
                  autoComplete={setup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={setup ? 10 : undefined}
                />
                {setup && <p className="text-xs text-muted-foreground">At least 10 characters.</p>}
              </div>
              {setup && (
                <div className="space-y-2">
                  <Label htmlFor="c">Confirm password</Label>
                  <Input id="c" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
                </div>
              )}
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              <Button type="submit" className="w-full" disabled={busy}>
                {busy && <Loader2 className="animate-spin" />}
                {setup ? 'Create account' : 'Sign in'}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
