import { useDeferredValue, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { api, type Role, type Status, type TemporaryPassword, type User, type UserGroup } from '../api'
import { useSession } from '../App'
import {
  ConfirmDialog, Dialog, ErrorNotice, Field, Form, formatTime, Loading, Notice, roleName, ROLES, StatusBadge,
  TemporaryPasswordDialog, useAction, useLoad, useTitle,
} from '../ui'
import { AuditList } from './Audit'

const PAGE = 50

export function UsersPage() {
  useTitle('Users')
  const { can } = useSession()
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [status, setStatus] = useState<Status | ''>('')
  const [offset, setOffset] = useState(0)
  const [creating, setCreating] = useState(false)
  const q = useDeferredValue(text)
  const { data, error } = useLoad(
    () => api<{ items: User[]; total: number }>('GET', `/users?${new URLSearchParams({ q, ...(status && { status }), limit: `${PAGE}`, offset: `${offset}` })}`),
    [q, status, offset],
  )
  return (
    <>
      <div className="title-row">
        <h1>Users</h1>
        {can('MANAGE_USERS') && (
          <button className="primary" onClick={() => setCreating(true)}>
            New user
          </button>
        )}
      </div>
      <div className="filters">
        <input
          type="search"
          aria-label="Search users"
          placeholder="Search by name, username or email"
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setOffset(0)
          }}
        />
        <select
          aria-label="Status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as Status | '')
            setOffset(0)
          }}
        >
          <option value="">Any status</option>
          <option value="ACTIVE">Active</option>
          <option value="DISABLED">Disabled</option>
        </select>
      </div>
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.items.length === 0 ? (
        <p className="muted">No users match.</p>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email address</th>
                  <th>Roles</th>
                  <th>Status</th>
                  <th>Last sign-in</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((user) => (
                  <tr key={user.id}>
                    <td>
                      <Link to={`/users/${user.id}`}>{user.displayName}</Link>
                      <div className="muted">{user.username}</div>
                    </td>
                    <td>{user.email}</td>
                    <td>{user.roles.map(roleName).join(', ')}</td>
                    <td>
                      <StatusBadge status={user.status} />
                    </td>
                    <td className="nowrap">{user.lastSignInAt ? formatTime(user.lastSignInAt) : <span className="muted">Never</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {data.total > PAGE && (
            <div className="actions">
              <button disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>
                Previous
              </button>
              <button disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>
                Next
              </button>
              <span className="muted">
                {offset + 1} to {Math.min(offset + PAGE, data.total)} of {data.total}
              </span>
            </div>
          )}
        </>
      )}
      {creating && <NewUserDialog onClose={() => setCreating(false)} onCreated={(user) => navigate(`/users/${user.id}`)} />}
    </>
  )
}

function NewUserDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (user: User) => void }) {
  const [form, setForm] = useState({ displayName: '', username: '', email: '' })
  const [created, setCreated] = useState<TemporaryPassword>()
  const { busy, error, run } = useAction()
  if (created) {
    return <TemporaryPasswordDialog name={created.user.displayName} password={created.temporaryPassword} onClose={() => onCreated(created.user)} />
  }
  return (
    <Dialog title="New user" onClose={onClose}>
      <Form onSubmit={() => run(async () => setCreated(await api('POST', '/users', form)))}>
        <ErrorNotice error={error} />
        <DetailFields form={form} setForm={setForm} fields={error?.fields} />
        <div className="actions end">
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={busy}>
            Create user
          </button>
        </div>
      </Form>
    </Dialog>
  )
}

type Details = { displayName: string; username: string; email: string }
function DetailFields(props: { form: Details; setForm: (form: Details) => void; fields?: Record<string, string>; disabled?: boolean }) {
  const { form, setForm, fields, disabled } = props
  return (
    <>
      <Field label="Full name" value={form.displayName} onChange={(displayName) => setForm({ ...form, displayName })} error={fields?.displayName} disabled={disabled} autoComplete="off" />
      <Field label="Username" value={form.username} onChange={(username) => setForm({ ...form, username })} error={fields?.username} disabled={disabled} autoComplete="off" autoCapitalize="none" spellCheck={false} />
      <Field label="Email address" type="email" value={form.email} onChange={(email) => setForm({ ...form, email })} error={fields?.email} disabled={disabled} autoComplete="off" />
    </>
  )
}

export function UserPage() {
  const { id = '' } = useParams()
  const { data: user, error, reload } = useLoad(() => api<User>('GET', `/users/${id}`), [id])
  useTitle(user?.displayName ?? 'User')
  return (
    <>
      <p className="back">
        <Link to="/users">Users</Link>
      </p>
      <ErrorNotice error={error} />
      {!user ? !error && <Loading /> : <UserView key={user.id} user={user} reload={reload} />}
    </>
  )
}

function UserView({ user, reload }: { user: User; reload: () => Promise<void> }) {
  const session = useSession()
  const isSelf = session.user.id === user.id
  // The server enforces the same rule: only owners may change accounts that hold a role.
  const canEdit = session.can('MANAGE_USERS') && (user.roles.length === 0 || session.can('MANAGE_ROLES'))
  const [dialog, setDialog] = useState<'reset' | 'status' | null>(null)
  const [password, setPassword] = useState<string>()
  const [activity, setActivity] = useState(0)
  const changed = async () => {
    await reload()
    if (isSelf) await session.refresh()
    setActivity((n) => n + 1)
  }
  const active = user.status === 'ACTIVE'
  return (
    <>
      <div className="title-row">
        <h1>
          {user.displayName} <StatusBadge status={user.status} />
        </h1>
        {canEdit && !isSelf && (
          <div className="actions">
            <button onClick={() => setDialog('reset')}>Reset password</button>
            <button className={active ? 'danger-text' : ''} onClick={() => setDialog('status')}>
              {active ? 'Disable' : 'Enable'}
            </button>
          </div>
        )}
      </div>
      {session.can('MANAGE_USERS') && !canEdit && <Notice kind="info">This person holds an administrator role, so only an owner can change the account.</Notice>}
      {user.mustChangePassword && <Notice kind="info">This person still has a temporary password. They choose their own at the next sign-in.</Notice>}
      <div className="columns">
        <DetailsSection user={user} editable={canEdit} onSaved={changed} />
        <RolesSection user={user} editable={session.can('MANAGE_ROLES')} onSaved={changed} />
        <GroupsSection userId={user.id} />
      </div>
      {session.can('READ_AUDIT') && (
        <section>
          <h2>Recent activity</h2>
          <AuditList key={activity} query={`target=${user.id}`} compact />
        </section>
      )}
      {dialog === 'reset' && (
        <ConfirmDialog
          title={`Reset the password of ${user.displayName}?`}
          confirm="Reset password"
          onClose={() => setDialog(null)}
          action={async () => {
            setPassword((await api<TemporaryPassword>('POST', `/users/${user.id}/reset-password`)).temporaryPassword)
            await changed()
          }}
        >
          They are signed out everywhere and get a temporary password, which you pass on to them.
        </ConfirmDialog>
      )}
      {dialog === 'status' && (
        <ConfirmDialog
          title={`${active ? 'Disable' : 'Enable'} ${user.displayName}?`}
          confirm={active ? 'Disable account' : 'Enable account'}
          danger={active}
          onClose={() => setDialog(null)}
          action={async () => {
            await api('POST', `/users/${user.id}/${active ? 'disable' : 'enable'}`)
            await changed()
          }}
        >
          {active
            ? 'They are signed out at once and cannot sign in. Their details, groups and history are kept.'
            : 'They can sign in again with the password they had before.'}
        </ConfirmDialog>
      )}
      {password && <TemporaryPasswordDialog name={user.displayName} password={password} onClose={() => setPassword(undefined)} />}
    </>
  )
}

function DetailsSection({ user, editable, onSaved }: { user: User; editable: boolean; onSaved: () => Promise<void> }) {
  const saved: Details = { displayName: user.displayName, username: user.username, email: user.email }
  const [form, setForm] = useState(saved)
  const { busy, error, run } = useAction()
  const dirty = JSON.stringify(form) !== JSON.stringify(saved)
  return (
    <section>
      <h2>Details</h2>
      <Form
        onSubmit={() =>
          run(async () => {
            const { displayName, username, email } = await api<User>('PUT', `/users/${user.id}`, form)
            setForm({ displayName, username, email })
            await onSaved()
          })
        }
      >
        <ErrorNotice error={error} />
        <DetailFields form={form} setForm={setForm} fields={error?.fields} disabled={!editable} />
        {editable && (
          <button className="primary" disabled={busy || !dirty}>
            Save details
          </button>
        )}
      </Form>
      <p className="muted">Added {formatTime(user.createdAt)}</p>
    </section>
  )
}

function RolesSection({ user, editable, onSaved }: { user: User; editable: boolean; onSaved: () => Promise<void> }) {
  const [roles, setRoles] = useState<Role[]>(user.roles)
  useEffect(() => setRoles(user.roles), [user.roles])
  const { busy, error, run } = useAction()
  const dirty = roles.length !== user.roles.length || roles.some((r) => !user.roles.includes(r))
  return (
    <section>
      <h2>Administrator roles</h2>
      {!editable && user.roles.length === 0 && <p className="muted">None</p>}
      {ROLES.filter((r) => editable || user.roles.includes(r.role)).map(({ role, name, description }) => (
        <label className="choice" key={role}>
          <input
            type="checkbox"
            checked={roles.includes(role)}
            disabled={!editable}
            onChange={(e) => setRoles(e.target.checked ? [...roles, role] : roles.filter((r) => r !== role))}
          />
          <span>
            {name}
            <span className="hint">{description}</span>
          </span>
        </label>
      ))}
      <ErrorNotice error={error} />
      {editable && (
        <button
          className="primary"
          disabled={busy || !dirty}
          onClick={() =>
            run(async () => {
              await api('PUT', `/users/${user.id}/roles`, { roles })
              await onSaved()
            })
          }
        >
          Save roles
        </button>
      )}
    </section>
  )
}

function GroupsSection({ userId }: { userId: string }) {
  const { data, error } = useLoad(() => api<UserGroup[]>('GET', `/users/${userId}/groups`), [userId])
  return (
    <section>
      <h2>Groups</h2>
      <ErrorNotice error={error} />
      {data?.length === 0 && <p className="muted">Not in any group. Add people from the group's page.</p>}
      <ul className="plain">
        {data?.map((group) => (
          <li key={group.id}>
            <Link to={`/groups/${group.id}`}>{group.name}</Link>
            {!group.direct && <span className="muted"> through another group</span>}
          </li>
        ))}
      </ul>
    </section>
  )
}
