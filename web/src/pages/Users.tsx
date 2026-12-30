import AddIcon from '@mui/icons-material/Add'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Checkbox from '@mui/material/Checkbox'
import FormControlLabel from '@mui/material/FormControlLabel'
import MenuItem from '@mui/material/MenuItem'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TablePagination from '@mui/material/TablePagination'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import { useDeferredValue, useEffect, useState } from 'react'
import { Link as RouterLink, useNavigate, useParams } from 'react-router'
import { api, type LinkDelivery, type Role, type Status, type User, type UserGroup, type UserWithLink } from '../api'
import { useSession } from '../App'
import {
  Columns, ConfirmDialog, ErrorNotice, Facts, Field, Form, FormDialog, formatTime, LinkDialog, Loading, Muted, PageLink, PageTitle, roleName, ROLES,
  SearchField, Section, StatusChip, useAction, useLoad, useMessage, useTitle,
} from '../ui'
import { AuditList } from './Audit'

const WIDE_ONLY = { display: { xs: 'none', md: 'table-cell' } }

export function UsersPage() {
  useTitle('Users')
  const { can } = useSession()
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [status, setStatus] = useState<Status | 'ANY'>('ANY')
  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(50)
  const [creating, setCreating] = useState(false)
  const q = useDeferredValue(text)
  const { data, error } = useLoad(
    () =>
      api<{ items: User[]; total: number }>(
        'GET',
        `/users?${new URLSearchParams({ q, ...(status !== 'ANY' && { status }), limit: `${pageSize}`, offset: `${page * pageSize}` })}`,
      ),
    [q, status, page, pageSize],
  )
  return (
    <>
      <PageTitle title="Users">
        {can('MANAGE_USERS') && (
          <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>
            New user
          </Button>
        )}
      </PageTitle>
      <Stack sx={{ flexDirection: 'row', gap: 1.5 }}>
        <SearchField
          label="Search users"
          value={text}
          onChange={(value) => {
            setText(value)
            setPage(0)
          }}
        />
        <TextField
          select
          label="Status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as Status | 'ANY')
            setPage(0)
          }}
          sx={{ width: 140, flexShrink: 0 }}
        >
          <MenuItem value="ANY">Any</MenuItem>
          <MenuItem value="ACTIVE">Active</MenuItem>
          <MenuItem value="DISABLED">Disabled</MenuItem>
        </TextField>
      </Stack>
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.items.length === 0 ? (
        <Muted>No users match.</Muted>
      ) : (
        <Paper variant="outlined">
          <TableContainer>
            <Table aria-label="Users">
              <TableHead>
                <TableRow>
                  <TableCell>Name</TableCell>
                  <TableCell sx={WIDE_ONLY}>Email address</TableCell>
                  <TableCell sx={WIDE_ONLY}>Roles</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell sx={WIDE_ONLY}>Last sign-in</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {data.items.map((user) => (
                  <TableRow key={user.id} hover>
                    <TableCell>
                      <PageLink to={`/users/${user.id}`}>{user.displayName}</PageLink>
                      <Muted>{user.username}</Muted>
                    </TableCell>
                    <TableCell sx={WIDE_ONLY}>{user.email}</TableCell>
                    <TableCell sx={WIDE_ONLY}>{user.roles.map(roleName).join(', ')}</TableCell>
                    <TableCell>
                      <StatusChip user={user} />
                    </TableCell>
                    <TableCell sx={WIDE_ONLY}>{user.lastSignInAt ? formatTime(user.lastSignInAt) : <Muted>Never</Muted>}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
          {data.total > 10 && (
            <TablePagination
              component="div"
              count={data.total}
              page={page}
              rowsPerPage={pageSize}
              rowsPerPageOptions={[10, 50, 100]}
              onPageChange={(_, next) => setPage(next)}
              onRowsPerPageChange={(e) => {
                setPageSize(Number(e.target.value))
                setPage(0)
              }}
            />
          )}
        </Paper>
      )}
      {creating && <NewUserDialog onClose={() => setCreating(false)} onCreated={(user) => navigate(`/users/${user.id}`)} />}
    </>
  )
}

function NewUserDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (user: User) => void }) {
  const [form, setForm] = useState({ displayName: '', username: '', email: '' })
  const [created, setCreated] = useState<UserWithLink>()
  const { busy, error, run } = useAction()
  const showMessage = useMessage()
  const { settings } = useSession()
  if (created) return <LinkDialog name={created.user.displayName} link={created.link} onClose={() => onCreated(created.user)} />
  const create = () =>
    run(async () => {
      const result = await api<UserWithLink>('POST', '/users', form)
      if (result.link.token) return setCreated(result)
      showMessage(`Invitation sent to ${result.link.emailedTo}.`)
      onCreated(result.user)
    })
  return (
    <FormDialog title="New user" confirm="Create user" busy={busy} onClose={onClose} onSubmit={create}>
      <ErrorNotice error={error} />
      <DetailFields form={form} setForm={setForm} fields={error?.fields} autoFocus />
      <Muted>{settings.mail ? 'They get an email with a link to choose their own password.' : 'Next, you get a link to pass on, with which they choose their own password.'}</Muted>
    </FormDialog>
  )
}

type Details = { displayName: string; username: string; email: string }
function DetailFields({ form, setForm, fields, autoFocus }: { form: Details; setForm: (form: Details) => void; fields?: Record<string, string>; autoFocus?: boolean }) {
  return (
    <>
      <Field label="Full name" value={form.displayName} onChange={(displayName) => setForm({ ...form, displayName })} error={fields?.displayName} autoComplete="off" autoFocus={autoFocus} />
      <Field
        label="Username"
        value={form.username}
        onChange={(username) => setForm({ ...form, username })}
        error={fields?.username}
        autoComplete="off"
        slotProps={{ htmlInput: { autoCapitalize: 'none', spellCheck: false } }}
      />
      <Field label="Email address" type="email" value={form.email} onChange={(email) => setForm({ ...form, email })} error={fields?.email} autoComplete="off" />
    </>
  )
}

export function UserPage() {
  const { id = '' } = useParams()
  const { data: user, error, reload } = useLoad(() => api<User>('GET', `/users/${id}`), [id])
  useTitle(user?.displayName ?? 'User')
  return (
    <>
      <Button component={RouterLink} to="/users" startIcon={<ArrowBackIcon />} sx={{ justifySelf: 'start', mb: -1.5, ml: -1 }}>
        All users
      </Button>
      <ErrorNotice error={error} />
      {!user ? !error && <Loading /> : <UserView key={user.id} user={user} reload={reload} />}
    </>
  )
}

function UserView({ user, reload }: { user: User; reload: () => Promise<void> }) {
  const session = useSession()
  const showMessage = useMessage()
  const isSelf = session.user.id === user.id
  // The server enforces the same rule: only owners may change accounts that hold a role.
  const canEdit = session.can('MANAGE_USERS') && (user.roles.length === 0 || session.can('MANAGE_ROLES'))
  const [dialog, setDialog] = useState<'reset' | 'status' | 'factor' | null>(null)
  const [link, setLink] = useState<LinkDelivery>()
  const [byEmail, setByEmail] = useState(session.settings.mail)
  const invited = !user.lastSignInAt
  const [activity, setActivity] = useState(0)
  const changed = async (message?: string) => {
    await reload()
    if (isSelf) await session.refresh()
    setActivity((n) => n + 1)
    if (message) showMessage(message)
  }
  const active = user.status === 'ACTIVE'
  return (
    <>
      <PageTitle
        title={
          <>
            {user.displayName} <StatusChip user={user} />
          </>
        }
      >
        {canEdit && !isSelf && (
          <>
            {active && (
              <Button variant="outlined" onClick={() => setDialog('reset')}>
                {invited ? 'New invitation' : 'Reset password'}
              </Button>
            )}
            {user.hasSecondFactor && (
              <Button variant="outlined" onClick={() => setDialog('factor')}>
                Remove second factor
              </Button>
            )}
            <Button variant="outlined" color={active ? 'error' : 'primary'} onClick={() => setDialog('status')}>
              {active ? 'Disable' : 'Enable'}
            </Button>
          </>
        )}
      </PageTitle>
      {session.can('MANAGE_USERS') && !canEdit && <Alert severity="info">This person holds an administrator role, so only an owner can change the account.</Alert>}
      {user.waiting && active && (
        <Alert severity="info">
          {invited ? 'This person has not chosen a password yet. Invitations work for 7 days.' : 'This person must choose a new password before they can sign in. Password links work for 24 hours.'}
        </Alert>
      )}
      <Columns>
        <DetailsSection user={user} editable={canEdit} onSaved={() => changed('Details saved.')} />
        <RolesSection user={user} editable={session.can('MANAGE_ROLES')} onSaved={() => changed('Roles saved.')} />
        <GroupsSection userId={user.id} />
      </Columns>
      {session.can('READ_AUDIT') && (
        <Section title="Recent activity">
          <AuditList key={activity} query={`target=${user.id}`} compact />
        </Section>
      )}
      {dialog === 'reset' && (
        <ConfirmDialog
          title={invited ? `Invite ${user.displayName} again?` : `Reset the password of ${user.displayName}?`}
          confirm={invited ? 'Create invitation' : 'Reset password'}
          onClose={() => setDialog(null)}
          action={async () => {
            const { link } = await api<UserWithLink>('POST', `/users/${user.id}/reset-password`, { email: byEmail })
            if (link.token) setLink(link)
            await changed(link.token ? undefined : `Link sent to ${link.emailedTo}.`)
          }}
          options={
            session.settings.mail && (
              <FormControlLabel control={<Checkbox checked={byEmail} onChange={(e) => setByEmail(e.target.checked)} />} label={`Send the link to ${user.email}`} />
            )
          }
        >
          {invited
            ? 'They get a new link to choose their own password. Earlier links stop working.'
            : 'Their password stops working and they are signed out everywhere. They get a link to choose a new one.'}
        </ConfirmDialog>
      )}
      {dialog === 'factor' && (
        <ConfirmDialog
          title={`Remove the second factor of ${user.displayName}?`}
          confirm="Remove second factor"
          danger
          onClose={() => setDialog(null)}
          action={async () => {
            await api('POST', `/users/${user.id}/remove-second-factor`)
            await changed('Second factor removed.')
          }}
        >
          Do this when they lost their phone or passkey. Their authenticator app, passkeys and recovery codes stop working, and they are signed out everywhere. Make sure it is really them who asks.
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
            await changed(active ? 'Account disabled.' : 'Account enabled.')
          }}
        >
          {active
            ? 'They are signed out at once and cannot sign in. Their details, groups and history are kept.'
            : user.waiting
              ? 'They need a new link before they can sign in.'
              : 'They can sign in again with the password they had before.'}
        </ConfirmDialog>
      )}
      {link && <LinkDialog name={user.displayName} link={link} onClose={() => setLink(undefined)} />}
    </>
  )
}

function DetailsSection({ user, editable, onSaved }: { user: User; editable: boolean; onSaved: () => Promise<void> }) {
  const saved: Details = { displayName: user.displayName, username: user.username, email: user.email }
  const [form, setForm] = useState(saved)
  const { busy, error, run } = useAction()
  const dirty = JSON.stringify(form) !== JSON.stringify(saved)
  const added = `Added ${formatTime(user.createdAt)}`
  if (!editable) {
    return (
      <Section title="Details">
        <Facts items={[['Full name', user.displayName], ['Username', user.username], ['Email address', user.email]]} />
        <Muted>{added}</Muted>
      </Section>
    )
  }
  const save = () =>
    run(async () => {
      const { displayName, username, email } = await api<User>('PUT', `/users/${user.id}`, form)
      setForm({ displayName, username, email })
      await onSaved()
    })
  return (
    <Section title="Details">
      <Form onSubmit={save}>
        <ErrorNotice error={error} />
        <DetailFields form={form} setForm={setForm} fields={error?.fields} />
        <Button type="submit" variant="contained" disabled={!dirty} loading={busy} sx={{ alignSelf: 'start' }}>
          Save details
        </Button>
      </Form>
      <Muted>{added}</Muted>
    </Section>
  )
}

function RolesSection({ user, editable, onSaved }: { user: User; editable: boolean; onSaved: () => Promise<void> }) {
  const [roles, setRoles] = useState<Role[]>(user.roles)
  useEffect(() => setRoles(user.roles), [user.roles])
  const { busy, error, run } = useAction()
  const dirty = roles.length !== user.roles.length || roles.some((r) => !user.roles.includes(r))
  const label = (name: string, description: string) => (
    <>
      <Typography component="span" variant="body2" sx={{ display: 'block', fontWeight: 500 }}>
        {name}
      </Typography>
      <Muted>{description}</Muted>
    </>
  )
  if (!editable) {
    const held = ROLES.filter((r) => user.roles.includes(r.role))
    return (
      <Section title="Administrator roles">
        {held.length === 0 && <Muted>None</Muted>}
        {held.map(({ role, name, description }) => (
          <div key={role}>{label(name, description)}</div>
        ))}
      </Section>
    )
  }
  const save = () =>
    run(async () => {
      await api('PUT', `/users/${user.id}/roles`, { roles })
      await onSaved()
    })
  return (
    <Section title="Administrator roles">
      <Stack sx={{ gap: 1.5 }}>
        {ROLES.map(({ role, name, description }) => (
          <FormControlLabel
            key={role}
            label={label(name, description)}
            sx={{ alignItems: 'flex-start', mr: 0 }}
            control={
              <Checkbox size="small" checked={roles.includes(role)} onChange={(e) => setRoles(e.target.checked ? [...roles, role] : roles.filter((r) => r !== role))} sx={{ py: 0 }} />
            }
          />
        ))}
      </Stack>
      {user.waiting && user.roles.length === 0 && dirty && <Alert severity="info">The first role cancels the open link of this person. Create a new one afterwards.</Alert>}
      <ErrorNotice error={error} />
      <Button variant="contained" disabled={!dirty} loading={busy} onClick={save} sx={{ alignSelf: 'start' }}>
        Save roles
      </Button>
    </Section>
  )
}

function GroupsSection({ userId }: { userId: string }) {
  const { data, error } = useLoad(() => api<UserGroup[]>('GET', `/users/${userId}/groups`), [userId])
  return (
    <Section title="Groups">
      <ErrorNotice error={error} />
      {data?.length === 0 && <Muted>Not in any group. Add people from the group's page.</Muted>}
      {data && data.length > 0 && (
        <Box component="ul" sx={{ m: 0, p: 0, listStyle: 'none', display: 'grid', gap: 1 }}>
          {data.map((group) => (
            <li key={group.id}>
              <Typography variant="body2" component="span">
                <PageLink to={`/groups/${group.id}`}>{group.name}</PageLink>
              </Typography>
              {!group.direct && (
                <Typography variant="body2" component="span" sx={{ color: 'text.secondary' }}>
                  {' '}
                  through another group
                </Typography>
              )}
            </li>
          ))}
        </Box>
      )}
    </Section>
  )
}
