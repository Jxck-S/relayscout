import { useQuery } from '@tanstack/react-query'
import { Navigate, Route, Routes } from 'react-router-dom'
import { api, ApiError, type User } from '@/lib/api'
import { Layout } from '@/components/layout'
import { AuthScreen } from '@/pages/auth'
import { ChangePassword } from '@/pages/change-password'
import { Dashboard } from '@/pages/dashboard'
import { AccountPage } from '@/pages/account'
import { DiscoveryPage } from '@/pages/discovery'
import { SettingsPage } from '@/pages/settings'
import { UsersPage } from '@/pages/users'
import { ActivityPage } from '@/pages/activity'
import { Loader2 } from 'lucide-react'

export function useMe() {
  return useQuery<User | null>({
    queryKey: ['me'],
    queryFn: async () => {
      try {
        return await api.get<User>('/me')
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null
        throw e
      }
    },
  })
}

export default function App() {
  const setup = useQuery({
    queryKey: ['setup'],
    queryFn: () => api.get<{ needs_setup: boolean }>('/setup'),
  })
  const me = useMe()

  if (setup.isLoading || me.isLoading) {
    return (
      <div className="flex h-svh items-center justify-center">
        <Loader2 className="size-6 animate-spin text-muted-foreground" />
      </div>
    )
  }
  if (setup.data?.needs_setup) return <AuthScreen mode="setup" />
  if (!me.data) return <AuthScreen mode="login" />
  if (me.data.must_change_password) return <ChangePassword forced />

  const admin = me.data.is_admin
  return (
    <Layout user={me.data}>
      <Routes>
        <Route path="/" element={<Dashboard user={me.data} />} />
        <Route path="/accounts/:id" element={<AccountPage />} />
        <Route path="/discovery" element={<DiscoveryPage admin={admin} />} />
        <Route path="/password" element={<ChangePassword />} />
        {admin && <Route path="/settings" element={<SettingsPage />} />}
        {admin && <Route path="/users" element={<UsersPage me={me.data} />} />}
        {admin && <Route path="/activity" element={<ActivityPage />} />}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  )
}
