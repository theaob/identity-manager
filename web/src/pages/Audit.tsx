import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { api, type AuditEvent, type AuditPage } from '../api'
import { ErrorNotice, formatTime, Loading, roleName, useAction, useTitle } from '../ui'
import type { Role } from '../api'

const ACTIONS: Record<string, string> = {
  'setup.completed': 'Finished setup',
  'session.sign_in': 'Signed in',
  'session.sign_out': 'Signed out',
  'user.created': 'Created user',
  'user.updated': 'Edited user',
  'user.disabled': 'Disabled user',
  'user.enabled': 'Enabled user',
  'user.password_reset': 'Reset password',
  'user.password_changed': 'Changed own password',
  'user.roles_changed': 'Changed roles',
  'group.created': 'Created group',
  'group.updated': 'Edited group',
  'group.deleted': 'Deleted group',
  'group.user_added': 'Added user to group',
  'group.user_removed': 'Removed user from group',
  'group.group_added': 'Added group to group',
  'group.group_removed': 'Removed group from group',
}
const FAILURES: Record<string, string> = {
  unknown_account: 'No such account',
  wrong_password: 'Wrong password',
  account_disabled: 'Account is disabled',
}
const FIELDS: Record<string, string> = { username: 'Username', email: 'Email', displayName: 'Name', name: 'Name', description: 'Description' }

function describe({ action, details }: AuditEvent): string {
  if (typeof details.reason === 'string') return FAILURES[details.reason] ?? details.reason
  if (action === 'user.roles_changed') {
    const [before, after] = (details.roles as Role[][]).map((roles) => roles.map(roleName).join(', ') || 'none')
    return `${before} → ${after}`
  }
  if (typeof details.user === 'string') return details.user
  if (typeof details.group === 'string') return details.group
  return Object.entries(details)
    .filter(([key, value]) => FIELDS[key] && Array.isArray(value))
    .map(([key, value]) => `${FIELDS[key]}: ${(value as string[]).map((v) => v || 'empty').join(' → ')}`)
    .join('; ')
}

export function AuditLogPage() {
  useTitle('Audit log')
  const [filter, setFilter] = useState('')
  return (
    <>
      <div className="title-row">
        <h1>Audit log</h1>
        <label className="inline">
          Show
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">Everything</option>
            <option value="session.">Sign-ins and sign-outs</option>
            <option value="user.">User changes</option>
            <option value="group.">Group changes</option>
          </select>
        </label>
      </div>
      <AuditList key={filter} query={filter ? `action=${filter}` : ''} />
    </>
  )
}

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
  if (items.length === 0) return <p className="muted">Nothing recorded yet.</p>
  return (
    <>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Who</th>
              <th>What</th>
              {!compact && <th>Affected</th>}
              <th>Details</th>
              <th>Address</th>
            </tr>
          </thead>
          <tbody>
            {items.map((event) => (
              <tr key={event.id}>
                <td className="nowrap">{formatTime(event.at)}</td>
                <td>{event.actorName ?? <span className="muted">{event.action === 'setup.completed' ? 'Setup page' : 'Not signed in'}</span>}</td>
                <td>{event.succeeded ? (ACTIONS[event.action] ?? event.action) : <span className="bad">Sign-in failed</span>}</td>
                {!compact && (
                  <td>
                    {event.targetId && event.action !== 'group.deleted' ? (
                      <Link to={`/${event.targetType}s/${event.targetId}`}>{event.targetName}</Link>
                    ) : (
                      event.targetName
                    )}
                  </td>
                )}
                <td className="wrap">{describe(event)}</td>
                <td className="muted">{event.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ErrorNotice error={error} />
      {next && (
        <button disabled={busy} onClick={() => void load(next)}>
          Show older entries
        </button>
      )}
    </>
  )
}
