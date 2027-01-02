import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import MenuItem from '@mui/material/MenuItem'
import Paper from '@mui/material/Paper'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import { useEffect, useState } from 'react'
import { api, type AuditEvent, type AuditPage, type Role } from '../api'
import { ErrorNotice, formatTime, Loading, Muted, PageLink, PageTitle, roleName, useAction, useTitle } from '../ui'

const ACTIONS: Record<string, string> = {
  'setup.completed': 'Finished setup',
  'session.sign_in': 'Signed in',
  'session.sign_out': 'Signed out',
  'session.ended': 'Ended other sessions',
  'user.created': 'Created user',
  'user.updated': 'Edited user',
  'user.disabled': 'Disabled user',
  'user.enabled': 'Enabled user',
  'user.invited': 'Sent a new invitation',
  'user.password_reset': 'Reset password',
  'user.reset_requested': 'Asked for a password link',
  'user.password_chosen': 'Chose a password with a link',
  'user.passkey_chosen': 'Chose a passkey with a link',
  'user.app_added': 'Set up an authenticator app',
  'user.app_removed': 'Removed the authenticator app',
  'user.passkey_added': 'Added a passkey',
  'user.passkey_removed': 'Removed a passkey',
  'user.recovery_codes_replaced': 'Made new recovery codes',
  'user.second_factor_removed': 'Removed second factor',
  'user.recovery_started': 'Started recovery on the server',
  'user.password_changed': 'Changed own password',
  'user.roles_changed': 'Changed roles',
  'application.sign_in': 'Opened an application',
  'application.created': 'Created application',
  'application.updated': 'Edited application',
  'application.deleted': 'Deleted application',
  'application.secret_replaced': 'Made a new secret',
  'application.group_added': 'Gave a group access',
  'application.group_removed': 'Took access from a group',
  'group.created': 'Created group',
  'group.updated': 'Edited group',
  'group.deleted': 'Deleted group',
  'group.user_added': 'Added user to group',
  'group.user_removed': 'Removed user from group',
  'group.group_added': 'Added group to group',
  'group.group_removed': 'Removed group from group',
}
const FAILURES: Record<string, string> = {
  no_access: 'No access',
  unknown_account: 'No such account',
  wrong_password: 'Wrong password',
  wrong_code: 'Wrong code',
  account_disabled: 'Account is disabled',
  no_active_account: 'No active account',
  too_many_requests: 'Too many requests',
  mail_failed: 'The email could not be sent',
}
const METHODS: Record<string, string> = { password: 'Password', app: 'Password and authenticator app', recovery_code: 'Password and recovery code', passkey: 'Passkey', link: 'One-time link' }
const PURPOSES: Record<string, string> = { INVITATION: 'Invitation', RESET: 'Password link', RECOVERY: 'Recovery on the server' }
const FIELDS: Record<string, string> = { username: 'Username', email: 'Email', displayName: 'Name', name: 'Name', description: 'Description', homeUrl: 'Address', redirectUris: 'Sign-in addresses', signOutUris: 'Sign-out addresses', signOutNoticeUri: 'Address for sign-out notices', forEveryone: 'Open to everyone', requirePkce: 'PKCE required' }

function describe({ action, details }: AuditEvent): string {
  if (typeof details.reason === 'string') return FAILURES[details.reason] ?? details.reason
  if (action === 'user.roles_changed') {
    const [before, after] = (details.roles as Role[][]).map((roles) => roles.map(roleName).join(', ') || 'none')
    return `${before} → ${after}`
  }
  if (typeof details.method === 'string') return METHODS[details.method] ?? details.method
  if (typeof details.purpose === 'string') return PURPOSES[details.purpose] ?? details.purpose
  if (typeof details.user === 'string') return details.user
  if (typeof details.passkey === 'string') return details.passkey
  if (typeof details.group === 'string') return details.group
  return Object.entries(details)
    .filter(([key, value]) => FIELDS[key] && Array.isArray(value))
    .map(([key, value]) => `${FIELDS[key]}: ${(value as string[]).map((v) => v || 'empty').join(' → ')}`)
    .join('; ')
}

const FILTERS = [
  ['all', 'Everything'],
  ['session.', 'Sign-ins and sign-outs'],
  ['user.', 'User changes'],
  ['group.', 'Group changes'],
  ['application.', 'Applications'],
]

export function AuditLogPage() {
  useTitle('Audit log')
  const [filter, setFilter] = useState('all')
  return (
    <>
      <PageTitle title="Audit log">
        <TextField select label="Show" value={filter} onChange={(e) => setFilter(e.target.value)} sx={{ width: 220 }}>
          {FILTERS.map(([value, name]) => (
            <MenuItem key={value} value={value}>
              {name}
            </MenuItem>
          ))}
        </TextField>
      </PageTitle>
      <AuditList key={filter} query={filter === 'all' ? '' : `action=${filter}`} />
    </>
  )
}

const WIDE_ONLY = { display: { xs: 'none', md: 'table-cell' } }

/** `compact` is for the page of one user, where it is clear who is affected. */
export function AuditList({ query, compact = false }: { query: string; compact?: boolean }) {
  const [items, setItems] = useState<AuditEvent[]>()
  const [next, setNext] = useState<number | null>(null)
  const { busy, error, run } = useAction()
  const limit = compact ? 10 : 50
  const load = (before?: number) =>
    run(async () => {
      const page = await api<AuditPage>('GET', `/audit?limit=${limit}&${query}${before ? `&before=${before}` : ''}`)
      setItems((old) => (before ? [...(old ?? []), ...page.items] : page.items))
      setNext(page.nextBefore)
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => void load(), [query])

  if (!items) return error ? <ErrorNotice error={error} /> : <Loading />
  if (items.length === 0) return <Muted>Nothing recorded yet.</Muted>
  return (
    <>
      <TableContainer component={compact ? 'div' : Paper} {...(!compact && { variant: 'outlined' })}>
        <Table size="small" aria-label="Audit log">
          <TableHead>
            <TableRow>
              <TableCell sx={WIDE_ONLY}>Time</TableCell>
              <TableCell>Who</TableCell>
              <TableCell>What</TableCell>
              {!compact && <TableCell>Affected</TableCell>}
              <TableCell sx={WIDE_ONLY}>Details</TableCell>
              <TableCell sx={WIDE_ONLY}>Address</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {items.map((event) => (
              <TableRow key={event.id}>
                <TableCell sx={{ ...WIDE_ONLY, whiteSpace: 'nowrap' }}>{formatTime(event.at)}</TableCell>
                <TableCell>{event.actorName ?? <Muted>{event.action === 'setup.completed' ? 'Setup page' : event.details.by === 'settings' ? 'Server settings' : 'Not signed in'}</Muted>}</TableCell>
                <TableCell>
                  {event.succeeded ? (
                    (ACTIONS[event.action] ?? event.action)
                  ) : (
                    <Box component="span" sx={{ color: 'error.main' }}>
                      {event.action === 'application.sign_in' ? 'Was refused an application' : 'Sign-in failed'}
                    </Box>
                  )}
                  {/* Narrow windows have no columns for the details and the time. */}
                  <Box sx={{ display: { md: 'none' } }}>
                    <Muted>{describe(event)}</Muted>
                    <Muted>{formatTime(event.at)}</Muted>
                  </Box>
                </TableCell>
                {!compact && (
                  <TableCell>
                    {event.targetId && !['group.deleted', 'application.deleted'].includes(event.action) ? (
                      <PageLink to={`/${event.targetType}s/${event.targetId}`}>{event.targetName}</PageLink>
                    ) : (
                      event.targetName
                    )}
                  </TableCell>
                )}
                <TableCell sx={{ ...WIDE_ONLY, overflowWrap: 'anywhere' }}>{describe(event)}</TableCell>
                <TableCell sx={WIDE_ONLY}>
                  <Muted>{event.ip}</Muted>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      <ErrorNotice error={error} />
      {next && (
        <Button variant="outlined" loading={busy} onClick={() => void load(next)} sx={{ justifySelf: 'start', alignSelf: 'start' }}>
          Show older entries
        </Button>
      )}
    </>
  )
}
