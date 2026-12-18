import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, KeyRound, Loader2, MoreHorizontal, Shield, ShieldOff, Trash2, UserPlus } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError, type User } from '@/lib/api'
import { ago } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'

const errMsg = (e: unknown) => (e instanceof ApiError ? e.message : 'Something went wrong')

function PasswordReveal({ username, password, onClose }: { username: string; password: string | null; onClose: () => void }) {
  return (
    <Dialog open={!!password} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Temporary password for {username}</DialogTitle>
          <DialogDescription>Shown once. They'll be asked to choose their own when they sign in.</DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2">
          <code className="flex-1 rounded-md border bg-muted px-3 py-2 font-mono text-sm">{password}</code>
          <Button
            variant="outline"
            size="icon"
            onClick={() => {
              navigator.clipboard.writeText(password ?? '')
              toast.success('Copied')
            }}
          >
            <Copy />
          </Button>
        </div>
        <DialogFooter>
          <Button onClick={onClose}>Done</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function UsersPage({ me }: { me: User }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['users'], queryFn: () => api.get<User[]>('/users') })
  const [createOpen, setCreateOpen] = useState(false)
  const [username, setUsername] = useState('')
  const [isAdmin, setIsAdmin] = useState(false)
  const [reveal, setReveal] = useState<{ username: string; password: string } | null>(null)
  const [toDelete, setToDelete] = useState<User | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] })

  const create = useMutation({
    mutationFn: () => api.post<User>('/users', { username, is_admin: isAdmin }),
    onSuccess: (u) => {
      setCreateOpen(false)
      setUsername('')
      setIsAdmin(false)
      setReveal({ username: u.username, password: u.temporary_password! })
      refresh()
    },
    onError: (e) => toast.error(errMsg(e)),
  })

  const act = async (fn: () => Promise<unknown>, ok?: string) => {
    try {
      await fn()
      if (ok) toast.success(ok)
      refresh()
    } catch (e) {
      toast.error(errMsg(e))
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Users</h1>
          <p className="text-sm text-muted-foreground">People who can sign in. Each manages their own accounts; admins see all.</p>
        </div>
        <Button onClick={() => setCreateOpen(true)}>
          <UserPlus /> Add user
        </Button>
      </div>

      <Card className="py-0">
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Role</TableHead>
                <TableHead className="text-right">Accounts</TableHead>
                <TableHead className="hidden sm:table-cell">Created</TableHead>
                <TableHead className="w-10" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {q.data?.map((u) => (
                <TableRow key={u.id}>
                  <TableCell className="font-medium">
                    {u.username}
                    {u.id === me.id && <span className="ml-2 text-xs text-muted-foreground">(you)</span>}
                    {u.must_change_password && <Badge variant="outline" className="ml-2">temp password</Badge>}
                  </TableCell>
                  <TableCell>{u.is_admin ? <Badge>Admin</Badge> : <Badge variant="secondary">User</Badge>}</TableCell>
                  <TableCell className="text-right tabular-nums">{u.accounts ?? 0}</TableCell>
                  <TableCell className="hidden text-muted-foreground sm:table-cell">{ago(u.created_at)}</TableCell>
                  <TableCell>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon" aria-label="Actions">
                          <MoreHorizontal />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem
                          onClick={() =>
                            act(async () => {
                              const r = await api.post<{ temporary_password: string }>(`/users/${u.id}/reset-password`)
                              setReveal({ username: u.username, password: r.temporary_password })
                            })
                          }
                        >
                          <KeyRound /> Reset password
                        </DropdownMenuItem>
                        {u.is_admin ? (
                          <DropdownMenuItem onClick={() => act(() => api.patch(`/users/${u.id}`, { is_admin: false }), 'Admin rights removed')}>
                            <ShieldOff /> Remove admin
                          </DropdownMenuItem>
                        ) : (
                          <DropdownMenuItem onClick={() => act(() => api.patch(`/users/${u.id}`, { is_admin: true }), 'Made admin')}>
                            <Shield /> Make admin
                          </DropdownMenuItem>
                        )}
                        {u.id !== me.id && (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem variant="destructive" onClick={() => setToDelete(u)}>
                              <Trash2 /> Delete user
                            </DropdownMenuItem>
                          </>
                        )}
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              create.mutate()
            }}
            className="space-y-4"
          >
            <DialogHeader>
              <DialogTitle>Add user</DialogTitle>
              <DialogDescription>A temporary password is generated; they choose their own on first sign-in.</DialogDescription>
            </DialogHeader>
            <div className="space-y-2">
              <Label htmlFor="nu">Username</Label>
              <Input id="nu" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus maxLength={32} />
            </div>
            <div className="flex items-center justify-between">
              <Label htmlFor="na">Admin</Label>
              <Switch id="na" checked={isAdmin} onCheckedChange={setIsAdmin} />
            </div>
            <DialogFooter>
              <Button type="submit" disabled={create.isPending}>
                {create.isPending && <Loader2 className="animate-spin" />}
                Create user
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <PasswordReveal username={reveal?.username ?? ''} password={reveal?.password ?? null} onClose={() => setReveal(null)} />

      <AlertDialog open={!!toDelete} onOpenChange={(o) => !o && setToDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {toDelete?.username}?</AlertDialogTitle>
            <AlertDialogDescription>
              Their {toDelete?.accounts ?? 0} managed account(s) and stored keys are deleted too. Published lists stay on Nostr.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              onClick={() => toDelete && act(() => api.del(`/users/${toDelete.id}`), 'User deleted')}
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
