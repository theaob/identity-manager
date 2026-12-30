import AddIcon from '@mui/icons-material/Add'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import CloseIcon from '@mui/icons-material/Close'
import Autocomplete from '@mui/material/Autocomplete'
import Button from '@mui/material/Button'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import Paper from '@mui/material/Paper'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { useDeferredValue, useState } from 'react'
import { Link as RouterLink, useNavigate, useParams } from 'react-router'
import { api, type GroupDetail, type GroupRef, type GroupSummary, type User } from '../api'
import { useSession } from '../App'
import {
  Columns, ConfirmDialog, ErrorNotice, Field, FormDialog, Loading, Muted, PageLink, PageTitle, SearchField, Section, StatusChip,
  useAction, useLoad, useMessage, useTitle,
} from '../ui'

const WIDE_ONLY = { display: { xs: 'none', sm: 'table-cell' } }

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
      <PageTitle title="Groups">
        {can('MANAGE_USERS') && (
          <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>
            New group
          </Button>
        )}
      </PageTitle>
      <SearchField label="Search groups" value={text} onChange={setText} />
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.length === 0 ? (
        <Muted>{q ? 'No groups match.' : 'No groups yet. Groups will decide which applications people can open.'}</Muted>
      ) : (
        <TableContainer component={Paper} variant="outlined">
          <Table aria-label="Groups">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell sx={WIDE_ONLY}>Description</TableCell>
                <TableCell align="right">Users</TableCell>
                <TableCell align="right">Groups inside</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {data.map((group) => (
                <TableRow key={group.id} hover>
                  <TableCell>
                    <PageLink to={`/groups/${group.id}`}>{group.name}</PageLink>
                  </TableCell>
                  <TableCell sx={{ ...WIDE_ONLY, overflowWrap: 'anywhere' }}>{group.description}</TableCell>
                  <TableCell align="right">{group.userCount}</TableCell>
                  <TableCell align="right">{group.childCount}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {creating && (
        <GroupDialog
          title="New group"
          confirm="Create group"
          initial={{ name: '', description: '' }}
          onClose={() => setCreating(false)}
          save={async (form) => navigate(`/groups/${(await api<GroupSummary>('POST', '/groups', form)).id}`)}
        />
      )}
    </>
  )
}

type GroupForm = { name: string; description: string }
function GroupDialog(props: { title: string; confirm: string; initial: GroupForm; save: (form: GroupForm) => Promise<unknown>; onClose: () => void }) {
  const [form, setForm] = useState(props.initial)
  const { busy, error, run } = useAction()
  return (
    <FormDialog title={props.title} confirm={props.confirm} busy={busy} onClose={props.onClose} onSubmit={() => run(() => props.save(form))}>
      <ErrorNotice error={error} />
      <Field label="Name" value={form.name} onChange={(name) => setForm({ ...form, name })} error={error?.fields.name} autoComplete="off" autoFocus />
      <Field label="Description (optional)" value={form.description} onChange={(description) => setForm({ ...form, description })} error={error?.fields.description} autoComplete="off" />
    </FormDialog>
  )
}

export function GroupPage() {
  const { id = '' } = useParams()
  const { can } = useSession()
  const navigate = useNavigate()
  const showMessage = useMessage()
  const { data, error, reload } = useLoad(() => api<GroupDetail>('GET', `/groups/${id}`), [id])
  const [dialog, setDialog] = useState<'edit' | 'delete' | null>(null)
  const removal = useAction()
  useTitle(data?.group.name ?? 'Group')
  const back = (
    <Button component={RouterLink} to="/groups" startIcon={<ArrowBackIcon />} sx={{ justifySelf: 'start', mb: -1.5, ml: -1 }}>
      All groups
    </Button>
  )
  if (!data) return <>{back}{error ? <ErrorNotice error={error} /> : <Loading />}</>

  const { group, users, children, parents } = data
  const editable = can('MANAGE_USERS')
  const change = async (method: 'PUT' | 'DELETE', path: string) => {
    await api(method, `/groups/${id}/${path}`)
    await reload()
  }
  const removeButton = (name: string, path: string) =>
    editable && (
      <Tooltip title={`Remove ${name}`}>
        <span>
          <IconButton size="small" edge="end" aria-label={`Remove ${name}`} disabled={removal.busy} onClick={() => removal.run(() => change('DELETE', path))}>
            <CloseIcon fontSize="small" />
          </IconButton>
        </span>
      </Tooltip>
    )
  return (
    <>
      {back}
      <PageTitle title={group.name}>
        {editable && (
          <>
            <Button variant="outlined" onClick={() => setDialog('edit')}>
              Edit
            </Button>
            <Button variant="outlined" color="error" onClick={() => setDialog('delete')}>
              Delete
            </Button>
          </>
        )}
      </PageTitle>
      {group.description && <Typography>{group.description}</Typography>}
      <ErrorNotice error={error ?? removal.error} />
      <Columns>
        <Section title="Users">
          {editable && (
            <Picker
              label="Add a user"
              search={async (q) => {
                const found = await api<{ items: User[] }>('GET', `/users?${new URLSearchParams({ q, limit: '20', status: 'ACTIVE' })}`)
                return found.items.map((u) => ({ id: u.id, name: `${u.displayName} (${u.username})` }))
              }}
              exclude={users.map((u) => u.id)}
              onPick={(userId) => change('PUT', `users/${userId}`)}
            />
          )}
          {users.length === 0 && <Muted>No users in this group.</Muted>}
          <List dense disablePadding>
            {users.map((user) => (
              <ListItem key={user.id} divider disableGutters secondaryAction={removeButton(user.displayName, `users/${user.id}`)}>
                <ListItemText primary={<PageLink to={`/users/${user.id}`}>{user.displayName}</PageLink>} secondary={user.username} />
                {user.status === 'DISABLED' && <StatusChip status={user.status} />}
              </ListItem>
            ))}
          </List>
        </Section>
        <Section title="Groups inside this one">
          {editable && (
            <Picker
              label="Add a group"
              search={(q) => api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`)}
              exclude={[id, ...children.map((c) => c.id)]}
              onPick={(childId) => change('PUT', `groups/${childId}`)}
            />
          )}
          <Muted>Users of these groups count as members of {group.name} too.</Muted>
          <List dense disablePadding>
            {children.map((child) => (
              <ListItem key={child.id} divider disableGutters secondaryAction={removeButton(child.name, `groups/${child.id}`)}>
                <ListItemText primary={<PageLink to={`/groups/${child.id}`}>{child.name}</PageLink>} />
              </ListItem>
            ))}
          </List>
          {parents.length > 0 && (
            <div>
              <Typography variant="h3">Part of</Typography>
              <List dense disablePadding>
                {parents.map((parent) => (
                  <ListItem key={parent.id} disableGutters>
                    <ListItemText primary={<PageLink to={`/groups/${parent.id}`}>{parent.name}</PageLink>} />
                  </ListItem>
                ))}
              </List>
            </div>
          )}
        </Section>
      </Columns>
      {dialog === 'edit' && (
        <GroupDialog
          title="Edit group"
          confirm="Save"
          initial={{ name: group.name, description: group.description }}
          onClose={() => setDialog(null)}
          save={async (form) => {
            await api('PUT', `/groups/${id}`, form)
            await reload()
            setDialog(null)
            showMessage('Group saved.')
          }}
        />
      )}
      {dialog === 'delete' && (
        <ConfirmDialog
          title={`Delete ${group.name}?`}
          confirm="Delete group"
          danger
          onClose={() => setDialog(null)}
          action={async () => {
            await api('DELETE', `/groups/${id}`)
            showMessage(`${group.name} deleted.`)
            navigate('/groups')
          }}
        >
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
  const { data, error } = useLoad(async () => ({ q, items: q ? await props.search(q) : [] }), [q])
  const pick = useAction()
  const loading = q !== '' && data?.q !== q
  return (
    <>
      <Autocomplete
        value={null}
        inputValue={text}
        onInputChange={(_, value, reason) => reason !== 'reset' && setText(value)}
        onChange={async (_, choice) => {
          if (choice && (await pick.run(() => props.onPick(choice.id)))) setText('')
        }}
        options={loading ? [] : (data?.items ?? []).filter((item) => !props.exclude.includes(item.id))}
        getOptionLabel={(option) => option.name}
        getOptionKey={(option) => option.id}
        // The server has already filtered them.
        filterOptions={(options) => options}
        loading={loading}
        noOptionsText={q ? 'Nothing else matches.' : 'Type a name'}
        disabled={pick.busy}
        forcePopupIcon={false}
        size="small"
        renderInput={(params) => <TextField {...params} label={props.label} />}
      />
      <ErrorNotice error={error ?? pick.error} />
    </>
  )
}
