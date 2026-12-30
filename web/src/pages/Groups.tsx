import AddIcon from '@mui/icons-material/Add'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import CloseIcon from '@mui/icons-material/Close'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import SubdirectoryArrowRightIcon from '@mui/icons-material/SubdirectoryArrowRight'
import Autocomplete from '@mui/material/Autocomplete'
import Box from '@mui/material/Box'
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
import visuallyHidden from '@mui/utils/visuallyHidden'
import { Fragment, useDeferredValue, useMemo, useState, type ReactNode } from 'react'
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
  const { data, error } = useLoad(
    async () => ({ searched: q.trim() !== '', groups: await api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`) }),
    [q],
  )
  const tree = useGroupTree(data?.groups)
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
      ) : data.groups.length === 0 ? (
        <Muted>{data.searched ? 'No groups match.' : 'No groups yet. Groups decide which applications people can open.'}</Muted>
      ) : (
        <TableContainer component={Paper} variant="outlined">
          <Table aria-label="Groups">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell sx={WIDE_ONLY}>Description</TableCell>
                <TableCell align="right">Users</TableCell>
                <TableCell align="right" sx={WIDE_ONLY}>Groups inside</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {data.searched
                ? data.groups.map((group) => (
                    <GroupRow key={group.id} group={group}>
                      <PageLink to={`/groups/${group.id}`}>{group.name}</PageLink>
                      <Inside parents={group.parents} />
                    </GroupRow>
                  ))
                : tree.rows.map((row) => <TreeRow key={row.path} row={row} onToggle={() => tree.toggle(row.path)} />)}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {creating && (
        <NewGroupDialog inside={[]} onClose={() => setCreating(false)} onCreated={(group) => navigate(`/groups/${group.id}`)} />
      )}
    </>
  )
}

interface GroupTreeRow {
  group: GroupSummary
  /** The ids from the top down to this group. A group inside several others has one row, and so one path, in each. */
  path: string
  depth: number
  parent?: GroupSummary
  open: boolean
}

const NO_GROUPS: GroupSummary[] = []

/** Puts each group below the groups that contain it. */
function useGroupTree(groups: GroupSummary[] = NO_GROUPS) {
  const [toggled, setToggled] = useState<ReadonlySet<string>>(new Set())
  const toggle = (path: string) =>
    setToggled((old) => {
      const next = new Set(old)
      if (!next.delete(path)) next.add(path)
      return next
    })
  const rows = useMemo(() => {
    const children = new Map<string, GroupSummary[]>()
    for (const group of groups) for (const parent of group.parents) children.set(parent.id, [...(children.get(parent.id) ?? []), group])
    const top = groups.filter((group) => group.parents.length === 0)

    // Everything starts unfolded, but a group that appears again further down starts folded.
    // Otherwise many shared groups could multiply into an endless list.
    const firstPath = new Map<string, string>()
    const findFirst = (group: GroupSummary, path: string) => {
      if (firstPath.has(group.id)) return
      firstPath.set(group.id, path)
      children.get(group.id)?.forEach((child) => findFirst(child, `${path}/${child.id}`))
    }
    top.forEach((group) => findFirst(group, group.id))

    const result: GroupTreeRow[] = []
    const add = (group: GroupSummary, path: string, depth: number, parent?: GroupSummary) => {
      const open = (firstPath.get(group.id) === path) !== toggled.has(path)
      result.push({ group, path, depth, parent, open })
      if (open) children.get(group.id)?.forEach((child) => add(child, `${path}/${child.id}`, depth + 1, group))
    }
    top.forEach((group) => add(group, group.id, 0))
    return result
  }, [groups, toggled])
  return { rows, toggle }
}

function TreeRow({ row: { group, depth, parent, open }, onToggle }: { row: GroupTreeRow; onToggle: () => void }) {
  const elsewhere = group.parents.filter((p) => p.id !== parent?.id)
  return (
    <GroupRow group={group} nested={depth > 0}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, pl: { xs: `${depth * 16}px`, sm: `${depth * 28}px` } }}>
        {depth > 0 && <SubdirectoryArrowRightIcon fontSize="small" sx={{ color: 'text.secondary' }} />}
        <Box sx={{ width: 30, flexShrink: 0 }}>
          {group.childCount > 0 && (
            <IconButton size="small" aria-expanded={open} aria-label={`Groups inside ${group.name}`} onClick={onToggle}>
              {open ? <ExpandMoreIcon fontSize="small" /> : <ChevronRightIcon fontSize="small" />}
            </IconButton>
          )}
        </Box>
        <div>
          <Box component="span" sx={{ fontWeight: depth === 0 ? 700 : 400, fontSize: depth === 0 ? '0.9375rem' : undefined }}>
            <PageLink to={`/groups/${group.id}`}>{group.name}</PageLink>
          </Box>
          {/* The indentation says this to people who can see it. */}
          {parent && <Box component="span" sx={visuallyHidden}>{` inside ${parent.name}`}</Box>}
          {elsewhere.length > 0 && <Muted>Also inside {elsewhere.map((p) => p.name).join(', ')}</Muted>}
        </div>
      </Box>
    </GroupRow>
  )
}

function GroupRow({ group, nested = false, children }: { group: GroupSummary; nested?: boolean; children: ReactNode }) {
  return (
    <TableRow hover sx={{ bgcolor: nested ? 'action.hover' : undefined }}>
      <TableCell sx={{ py: 1.25 }}>{children}</TableCell>
      <TableCell sx={{ ...WIDE_ONLY, overflowWrap: 'anywhere' }}>{group.description}</TableCell>
      <TableCell align="right">{group.userCount}</TableCell>
      <TableCell align="right" sx={WIDE_ONLY}>{group.childCount}</TableCell>
    </TableRow>
  )
}

/** Says where a group is in the hierarchy. */
function Inside({ parents }: { parents: GroupRef[] }) {
  if (parents.length === 0) return <Muted>Top-level group</Muted>
  return (
    <Muted>
      Inside{' '}
      {parents.map((parent, i) => (
        <Fragment key={parent.id}>
          {i > 0 && ', '}
          <PageLink to={`/groups/${parent.id}`}>{parent.name}</PageLink>
        </Fragment>
      ))}
    </Muted>
  )
}

type GroupForm = { name: string; description: string }
function GroupDialog(props: {
  title: string
  confirm: string
  initial: GroupForm
  save: (form: GroupForm) => Promise<unknown>
  onClose: () => void
  children?: ReactNode
}) {
  const [form, setForm] = useState(props.initial)
  const { busy, error, run } = useAction()
  return (
    <FormDialog title={props.title} confirm={props.confirm} busy={busy} onClose={props.onClose} onSubmit={() => run(() => props.save(form))}>
      <ErrorNotice error={error} />
      <Field label="Name" value={form.name} onChange={(name) => setForm({ ...form, name })} error={error?.fields.name} autoComplete="off" autoFocus />
      <Field label="Description (optional)" value={form.description} onChange={(description) => setForm({ ...form, description })} error={error?.fields.description} autoComplete="off" />
      {props.children}
    </FormDialog>
  )
}

function NewGroupDialog(props: { inside: GroupRef[]; onCreated: (group: GroupSummary) => unknown; onClose: () => void }) {
  const [parents, setParents] = useState(props.inside)
  return (
    <GroupDialog
      title="New group"
      confirm="Create group"
      initial={{ name: '', description: '' }}
      onClose={props.onClose}
      save={async (form) => props.onCreated(await api<GroupSummary>('POST', '/groups', { ...form, parentIds: parents.map((p) => p.id) }))}
    >
      <GroupsField label="Inside (optional)" hint="Its users also count as members of these groups. Leave this empty for a top-level group." value={parents} onChange={setParents} />
    </GroupDialog>
  )
}

/** Chooses several groups. */
export function GroupsField({ label, hint, value, onChange }: { label: string; hint: string; value: GroupRef[]; onChange: (value: GroupRef[]) => void }) {
  const { data, error } = useLoad(() => api<GroupSummary[]>('GET', '/groups'), [])
  return (
    <>
      <Autocomplete<GroupRef, true>
        multiple
        value={value}
        onChange={(_, chosen) => onChange(chosen)}
        options={data ?? []}
        getOptionLabel={(group) => group.name}
        getOptionKey={(group) => group.id}
        isOptionEqualToValue={(a, b) => a.id === b.id}
        filterSelectedOptions
        loading={!data && !error}
        noOptionsText="No other groups match."
        size="small"
        renderInput={(params) => <TextField {...params} label={label} helperText={hint} />}
      />
      <ErrorNotice error={error} />
    </>
  )
}

export function GroupPage() {
  const { id = '' } = useParams()
  const { can } = useSession()
  const navigate = useNavigate()
  const showMessage = useMessage()
  const { data, error, reload } = useLoad(() => api<GroupDetail>('GET', `/groups/${id}`), [id])
  const [dialog, setDialog] = useState<'edit' | 'delete' | 'new' | null>(null)
  const removal = useAction()
  useTitle(data?.group.name ?? 'Group')
  const back = (
    <Button component={RouterLink} to="/groups" startIcon={<ArrowBackIcon />} sx={{ justifySelf: 'start', mb: -1.5, ml: -1 }}>
      All groups
    </Button>
  )
  if (!data) return <>{back}{error ? <ErrorNotice error={error} /> : <Loading />}</>

  const { group, users, children, applications } = data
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
      <Box sx={{ mt: -1.5 }}>
        <Inside parents={group.parents} />
      </Box>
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
                {user.status === 'DISABLED' && <StatusChip user={user} />}
              </ListItem>
            ))}
          </List>
        </Section>
        <Section title="Groups inside this one">
          {editable && (
            <Picker
              label="Add a group"
              search={async (q) => {
                const found = await api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`)
                return found.map((g) => ({ id: g.id, name: g.parents.length > 0 ? `${g.name} (inside ${g.parents.map((p) => p.name).join(', ')})` : g.name }))
              }}
              exclude={[id, ...children.map((c) => c.id)]}
              onPick={(childId) => change('PUT', `groups/${childId}`)}
            />
          )}
          {editable && (
            <Button startIcon={<AddIcon />} onClick={() => setDialog('new')} sx={{ justifySelf: 'start', alignSelf: 'start' }}>
              New group
            </Button>
          )}
          <Muted>Users of these groups count as members of {group.name} too.</Muted>
          <List dense disablePadding>
            {children.map((child) => (
              <ListItem key={child.id} divider disableGutters secondaryAction={removeButton(child.name, `groups/${child.id}`)}>
                <ListItemText primary={<PageLink to={`/groups/${child.id}`}>{child.name}</PageLink>} />
              </ListItem>
            ))}
          </List>
        </Section>
        <Section title="Applications">
          <Muted>{applications.length > 0 ? `Members of ${group.name} can open these, and they see who is in it.` : 'This group is not assigned to any application.'}</Muted>
          <List dense disablePadding>
            {applications.map((app) => (
              <ListItem key={app.id} divider disableGutters>
                <ListItemText primary={<PageLink to={`/applications/${app.id}`}>{app.name}</PageLink>} />
              </ListItem>
            ))}
          </List>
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
        >
          {applications.length > 0 && <Muted>{applications.map((a) => a.name).join(', ')} may know this group by its name. Check the rights there after renaming it.</Muted>}
        </GroupDialog>
      )}
      {dialog === 'new' && (
        <NewGroupDialog
          inside={[group]}
          onClose={() => setDialog(null)}
          onCreated={async (created) => {
            await reload()
            setDialog(null)
            showMessage(`${created.name} created.`)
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
          The users and groups inside it are kept, but lose this membership{applications.length > 0 && ` and with it their access to ${applications.map((a) => a.name).join(', ')}`}. This cannot be undone.
        </ConfirmDialog>
      )}
    </>
  )
}

/** A search box that adds the chosen result. */
export function Picker(props: { label: string; search: (q: string) => Promise<GroupRef[]>; exclude: string[]; onPick: (id: string) => Promise<unknown> }) {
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
