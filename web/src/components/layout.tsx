import type { ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { Activity, Compass, KeyRound, LayoutDashboard, LogOut, Settings, Users, Loader2 } from 'lucide-react'
import { api, type Account, type Status, type User } from '@/lib/api'
import { Logo } from '@/components/logo'
import { ThemeToggle } from '@/components/theme-toggle'
import { AccountAvatar } from '@/components/account-avatar'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from '@/components/ui/sidebar'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Badge } from '@/components/ui/badge'
import { VaultBanner } from '@/components/vault-banner'

export function Layout({ user, children }: { user: User; children: ReactNode }) {
  const loc = useLocation()
  const nav = useNavigate()
  const qc = useQueryClient()
  const accounts = useQuery({
    queryKey: ['accounts'],
    queryFn: () => api.get<Account[]>('/accounts'),
    refetchInterval: (q) => (q.state.data?.some((a) => a.busy) ? 3000 : 30000),
  })
  const status = useQuery({
    queryKey: ['status'],
    queryFn: () => api.get<Status>('/status'),
    refetchInterval: (q) => (q.state.data?.worker ? 3000 : 20000),
  })

  const logout = async () => {
    await api.post('/logout')
    qc.clear()
    window.location.href = '/'
  }

  const main = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/discovery', label: 'Discovery', icon: Compass },
  ]
  const admin = [
    { to: '/settings', label: 'Settings', icon: Settings },
    { to: '/users', label: 'Users', icon: Users },
    { to: '/activity', label: 'Activity', icon: Activity },
  ]

  return (
    <SidebarProvider>
      <Sidebar variant="inset">
        <SidebarHeader>
          <Logo className="px-2 py-1.5" />
        </SidebarHeader>
        <SidebarContent>
          <SidebarGroup>
            <SidebarGroupContent>
              <SidebarMenu>
                {main.map((i) => (
                  <SidebarMenuItem key={i.to}>
                    <SidebarMenuButton asChild isActive={loc.pathname === i.to}>
                      <NavLink to={i.to}>
                        <i.icon />
                        <span>{i.label}</span>
                      </NavLink>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
          <SidebarGroup>
            <SidebarGroupLabel>Accounts</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {accounts.data?.map((a) => (
                  <SidebarMenuItem key={a.id}>
                    <SidebarMenuButton asChild isActive={loc.pathname === `/accounts/${a.id}`}>
                      <NavLink to={`/accounts/${a.id}`}>
                        <AccountAvatar account={a} className="size-5" />
                        <span className="truncate">{a.label}</span>
                        {a.busy && <Loader2 className="ml-auto size-3.5 animate-spin" />}
                      </NavLink>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
                {accounts.data?.length === 0 && (
                  <p className="px-2 text-xs text-muted-foreground">None yet</p>
                )}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
          {user.is_admin && (
            <SidebarGroup>
              <SidebarGroupLabel>Admin</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {admin.map((i) => (
                    <SidebarMenuItem key={i.to}>
                      <SidebarMenuButton asChild isActive={loc.pathname === i.to}>
                        <NavLink to={i.to}>
                          <i.icon />
                          <span>{i.label}</span>
                        </NavLink>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  ))}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          )}
        </SidebarContent>
        <SidebarFooter>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <SidebarMenuButton size="lg">
                <span className="flex size-8 items-center justify-center rounded-lg bg-muted text-sm font-medium uppercase">
                  {user.username.slice(0, 2)}
                </span>
                <div className="grid flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-medium">{user.username}</span>
                  <span className="truncate text-xs text-muted-foreground">
                    {user.is_admin ? 'Admin' : 'User'}
                  </span>
                </div>
              </SidebarMenuButton>
            </DropdownMenuTrigger>
            <DropdownMenuContent side="top" align="start" className="w-56">
              <DropdownMenuLabel>{user.username}</DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => nav('/password')}>
                <KeyRound /> Change password
              </DropdownMenuItem>
              <DropdownMenuItem onClick={logout}>
                <LogOut /> Log out
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </SidebarFooter>
      </Sidebar>
      <SidebarInset>
        <header className="flex h-14 shrink-0 items-center gap-2 border-b px-4">
          <SidebarTrigger className="-ml-1" />
          <div className="flex-1" />
          {status.data?.worker && (
            <Badge variant="secondary" className="gap-1.5">
              <Loader2 className="size-3 animate-spin" />
              {status.data.worker}
            </Badge>
          )}
          {status.data && !status.data.publishing_enabled && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">
              Publishing paused
            </Badge>
          )}
          <ThemeToggle />
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 p-4 md:p-6">
          {status.data?.vault_locked && <VaultBanner admin={user.is_admin} />}
          {children}
        </main>
      </SidebarInset>
    </SidebarProvider>
  )
}
