import type { Account } from '@/lib/api'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { cn } from '@/lib/utils'

// A stable colour per pubkey, for accounts without a profile picture.
function hue(pk: string) {
  return parseInt(pk.slice(0, 6), 16) % 360
}

export function AccountAvatar({ account, className }: { account: Account; className?: string }) {
  return (
    <Avatar className={cn('size-10', className)}>
      {account.state.profile_picture && (
        <AvatarImage src={account.state.profile_picture} alt="" referrerPolicy="no-referrer" />
      )}
      <AvatarFallback
        className="text-[0.65em] font-semibold text-white uppercase"
        style={{ background: `oklch(0.6 0.15 ${hue(account.pubkey)})` }}
      >
        {account.label.slice(0, 2)}
      </AvatarFallback>
    </Avatar>
  )
}
