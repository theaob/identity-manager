import { useDeferredValue, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { api, type GroupDetail, type GroupRef, type GroupSummary, type User } from '../api'
import { useSession } from '../App'
import { ConfirmDialog, Dialog, ErrorNotice, Field, Form, Loading, StatusBadge, useAction, useLoad, useTitle } from '../ui'

export function GroupsPage() {
  useTitle('Groups')
  const { can } = useSession()
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [creating, setCreating] = useState(false)
  const q = useDeferredValue(text)
  const { data, error } = useLoad(() => api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`), [q])
  return (
    <>
      <div className="title-row">
        <h1>Groups</h1>
        {can('MANAGE_USERS') && (
          <button className="primary" onClick={() => setCreating(true)}>
            New group
          </button>
        )}
      </div>
      <div className="filters">
        <input type="search" aria-label="Search groups" placeholder="Search by name or description" value={text} onChange={(e) => setText(e.target.value)} />
      </div>
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.length === 0 ? (
        <p className="muted">{q ? 'No groups match.' : 'No groups yet. Groups will decide which applications people can open.'}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Description</th>
                <th className="number">Users</th>
                <th className="number">Groups inside</th>
              </tr>
            </thead>
            <tbody>
              {data.map((group) => (
                <tr key={group.id}>
                  <td>
                    <Link to={`/groups/${group.id}`}>{group.name}</Link>
                  </td>
                  <td className="wrap">{group.description}</td>
                  <td className="number">{group.userCount}</td>
                  <td className="number">{group.childCount}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && (
        <GroupDialog title="New group" button="Create group" initial={{ name: '', description: '' }} onClose={() => setCreating(false)}
          save={async (form) => navigate(`/groups/${(await api<GroupSummary>('POST', '/groups', form)).id}`)} />
      )}
    </>
  )
}

type GroupForm = { name: string; description: string }
function GroupDialog(props: { title: string; button: string; initial: GroupForm; save: (form: GroupForm) => Promise<unknown>; onClose: () => void }) {
  const [form, setForm] = useState(props.initial)
  const { busy, error, run } = useAction()
  return (
    <Dialog title={props.title} onClose={props.onClose}>
      <Form onSubmit={() => run(() => props.save(form))}>
        <ErrorNotice error={error} />
        <Field label="Name" value={form.name} onChange={(name) => setForm({ ...form, name })} error={error?.fields.name} autoComplete="off" />
        <Field label="Description (optional)" value={form.description} onChange={(description) => setForm({ ...form, description })} error={error?.fields.description} autoComplete="off" />
        <div className="actions end">
          <button type="button" onClick={props.onClose}>
            Cancel
          </button>
          <button className="primary" disabled={busy}>
            {props.button}
          </button>
        </div>
      </Form>
    </Dialog>
  )
}

export function GroupPage() {
  const { id = '' } = useParams()
  const { can } = useSession()
  const navigate = useNavigate()
  const { data, error, reload } = useLoad(() => api<GroupDetail>('GET', `/groups/${id}`), [id])
  const [dialog, setDialog] = useState<'edit' | 'delete' | null>(null)
  const removal = useAction()
  useTitle(data?.group.name ?? 'Group')
  const back = (
    <p className="back">
      <Link to="/groups">Groups</Link>
    </p>
  )
  if (!data) return <>{back}{error ? <ErrorNotice error={error} /> : <Loading />}</>

  const { group, users, children, parents } = data
  const editable = can('MANAGE_USERS')
  const change = async (method: 'PUT' | 'DELETE', path: string) => {
    await api(method, `/groups/${id}/${path}`)
    await reload()
  }
  return (
    <>
      {back}
      <div className="title-row">
        <h1>{group.name}</h1>
        {editable && (
          <div className="actions">
            <button onClick={() => setDialog('edit')}>Edit</button>
            <button className="danger-text" onClick={() => setDialog('delete')}>
              Delete
            </button>
          </div>
        )}
      </div>
      {group.description && <p>{group.description}</p>}
      <ErrorNotice error={error ?? removal.error} />
      <div className="columns">
        <section>
          <h2>Users</h2>
          {editable && (
            <Picker
              label="Add a user"
              search={async (q) => (await api<{ items: User[] }>('GET', `/users?${new URLSearchParams({ q, limit: '8', status: 'ACTIVE' })}`)).items.map((u) => ({ id: u.id, name: `${u.displayName} (${u.username})` }))}
              exclude={users.map((u) => u.id)}
              onPick={(userId) => change('PUT', `users/${userId}`)}
            />
          )}
          {users.length === 0 && <p className="muted">No users in this group.</p>}
          <ul className="plain rows">
            {users.map((user) => (
              <li key={user.id}>
                <span>
                  <Link to={`/users/${user.id}`}>{user.displayName}</Link> <span className="muted">{user.username}</span>{' '}
                  {user.status === 'DISABLED' && <StatusBadge status={user.status} />}
                </span>
                {editable && (
                  <button className="quiet" aria-label={`Remove ${user.displayName}`} disabled={removal.busy} onClick={() => removal.run(() => change('DELETE', `users/${user.id}`))}>
                    Remove
                  </button>
                )}
              </li>
            ))}
          </ul>
        </section>
        <section>
          <h2>Groups inside this one</h2>
          <p className="muted">Their users count as members of {group.name} too.</p>
          {editable && (
            <Picker
              label="Add a group"
              search={async (q) => (await api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`)).slice(0, 8)}
              exclude={[id, ...children.map((c) => c.id)]}
              onPick={(childId) => change('PUT', `groups/${childId}`)}
            />
          )}
          <ul className="plain rows">
            {children.map((child) => (
              <li key={child.id}>
                <Link to={`/groups/${child.id}`}>{child.name}</Link>
                {editable && (
                  <button className="quiet" aria-label={`Remove ${child.name}`} disabled={removal.busy} onClick={() => removal.run(() => change('DELETE', `groups/${child.id}`))}>
                    Remove
                  </button>
                )}
              </li>
            ))}
          </ul>
          {parents.length > 0 && (
            <>
              <h3>Part of</h3>
              <ul className="plain">
                {parents.map((parent) => (
                  <li key={parent.id}>
                    <Link to={`/groups/${parent.id}`}>{parent.name}</Link>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      </div>
      {dialog === 'edit' && (
        <GroupDialog title="Edit group" button="Save" initial={{ name: group.name, description: group.description }} onClose={() => setDialog(null)}
          save={async (form) => {
            await api('PUT', `/groups/${id}`, form)
            await reload()
            setDialog(null)
          }} />
      )}
      {dialog === 'delete' && (
        <ConfirmDialog title={`Delete ${group.name}?`} confirm="Delete group" danger onClose={() => setDialog(null)}
          action={async () => {
            await api('DELETE', `/groups/${id}`)
            navigate('/groups')
          }}>
          The users and groups inside it are kept, but lose this membership. This cannot be undone.
        </ConfirmDialog>
      )}
    </>
  )
}

/** A search box that adds the chosen result. */
function Picker(props: { label: string; search: (q: string) => Promise<GroupRef[]>; exclude: string[]; onPick: (id: string) => Promise<unknown> }) {
  const [text, setText] = useState('')
  const q = useDeferredValue(text.trim())
  const { data, error } = useLoad(async () => (q ? props.search(q) : []), [q])
  const pick = useAction()
  const results = data?.filter((item) => !props.exclude.includes(item.id)) ?? []
  return (
    <div className="picker">
      <Field label={props.label} type="search" placeholder="Type a name" value={text} onChange={setText} autoComplete="off" />
      <ErrorNotice error={error ?? pick.error} />
      {q && data && (
        <ul className="plain results">
          {results.map((item) => (
            <li key={item.id}>
              <button type="button" disabled={pick.busy} onClick={async () => (await pick.run(() => props.onPick(item.id))) && setText('')}>
                {item.name}
              </button>
            </li>
          ))}
          {results.length === 0 && <li className="muted">Nothing else matches.</li>}
        </ul>
      )}
    </div>
  )
}
