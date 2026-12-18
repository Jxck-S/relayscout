import { ActivityLog } from '@/pages/account'

export function ActivityPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Activity</h1>
        <p className="text-sm text-muted-foreground">Discovery, seed health and admin changes. Account runs are logged on each account.</p>
      </div>
      <ActivityLog />
    </div>
  )
}
