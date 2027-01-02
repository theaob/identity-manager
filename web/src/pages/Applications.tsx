import AddIcon from '@mui/icons-material/Add'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import CloseIcon from '@mui/icons-material/Close'
import OpenInNewIcon from '@mui/icons-material/OpenInNew'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Checkbox from '@mui/material/Checkbox'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogContentText from '@mui/material/DialogContentText'
import DialogTitle from '@mui/material/DialogTitle'
import FormControl from '@mui/material/FormControl'
import FormControlLabel from '@mui/material/FormControlLabel'
import FormHelperText from '@mui/material/FormHelperText'
import FormLabel from '@mui/material/FormLabel'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListItemText from '@mui/material/ListItemText'
import Paper from '@mui/material/Paper'
import Radio from '@mui/material/Radio'
import RadioGroup from '@mui/material/RadioGroup'
import Stack from '@mui/material/Stack'
import Switch from '@mui/material/Switch'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import { useDeferredValue, useId, useState, type ReactNode } from 'react'
import { Link as RouterLink, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, type ApiError, type Application, type ApplicationKind, type ApplicationSettings, type ApplicationWithSecret, type CurrentUser, type GroupRef, type GroupSummary } from '../api'
import { useSession } from '../App'
import {
  Columns, ConfirmDialog, CopyBox, ErrorNotice, Facts, Field, FormDialog, formatTime, Loading, Muted, PageLink, PageTitle, SearchField, Section,
  useAction, useLoad, useMessage, useTitle,
} from '../ui'
import { EntryLayout } from './Entry'
import { GroupsField, Picker } from './Groups'

const KINDS: { kind: ApplicationKind; name: string; description: string }[] = [
  { kind: 'WEB', name: 'Web application', description: 'Runs on a server, which keeps a secret. Most applications are of this kind.' },
  { kind: 'BROWSER', name: 'Browser or mobile app', description: 'Runs only on the person’s device, where a secret would not stay secret.' },
  { kind: 'SERVICE', name: 'Service', description: 'A program that signs in as itself, without a person.' },
]
const kindName = (kind: ApplicationKind) => KINDS.find((k) => k.kind === kind)!.name

const WIDE_ONLY = { display: { xs: 'none', sm: 'table-cell' } }

function whoCanOpen(app: Application) {
  if (app.kind === 'SERVICE') return 'No people'
  if (app.forEveryone) return 'Everyone'
  return app.groups.map((g) => g.name).join(', ') || 'Nobody yet'
}

export function ApplicationsPage() {
  useTitle('Applications')
  const { can } = useSession()
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<ApplicationWithSecret>()
  const q = useDeferredValue(text)
  const { data, error } = useLoad(async () => ({ searched: q.trim() !== '', apps: await api<Application[]>('GET', `/applications?${new URLSearchParams({ q })}`) }), [q])
  const open = (app: Application) => navigate(`/applications/${app.id}`)
  return (
    <>
      <PageTitle title="Applications">
        {can('MANAGE_APPLICATIONS') && (
          <Button variant="contained" startIcon={<AddIcon />} onClick={() => setCreating(true)}>
            New application
          </Button>
        )}
      </PageTitle>
      <SearchField label="Search applications" value={text} onChange={setText} />
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.apps.length === 0 ? (
        <Muted>{data.searched ? 'No applications match.' : 'No applications yet. Add the ones that people should sign in to through Identity Manager.'}</Muted>
      ) : (
        <TableContainer component={Paper} variant="outlined">
          <Table aria-label="Applications">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell sx={WIDE_ONLY}>Kind</TableCell>
                <TableCell>Who can open it</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {data.apps.map((app) => (
                <TableRow key={app.id} hover>
                  <TableCell>
                    <PageLink to={`/applications/${app.id}`}>{app.name}</PageLink>
                  </TableCell>
                  <TableCell sx={WIDE_ONLY}>{kindName(app.kind)}</TableCell>
                  <TableCell>{whoCanOpen(app)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {creating && (
        <NewApplicationDialog
          onClose={() => setCreating(false)}
          onCreated={(result) => {
            setCreating(false)
            if (result.secret) setCreated(result)
            else open(result.application)
          }}
        />
      )}
      {created && <SecretDialog result={created} onClose={() => open(created.application)} />}
    </>
  )
}

const lines = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)

/** Several addresses, one in each line. */
function AddressesField({ label, hint, value, onChange, error }: { label: string; hint: string; value: string; onChange: (value: string) => void; error?: string }) {
  return <Field label={label} hint={hint} value={value} onChange={onChange} error={error} multiline minRows={2} maxRows={8} slotProps={{ htmlInput: { spellCheck: false, autoCapitalize: 'none' } }} />
}

interface SettingsText extends Omit<ApplicationSettings, 'redirectUris' | 'signOutUris'> {
  redirectUris: string
  signOutUris: string
}
/** Only what can be changed. The server refuses anything else. */
const settingsOf = ({ name, homeUrl, redirectUris, signOutUris, signOutNoticeUri, forEveryone, requirePkce }: ApplicationSettings) => ({
  name, homeUrl, redirectUris, signOutUris, signOutNoticeUri, forEveryone, requirePkce,
})
const toSettings = (text: SettingsText): ApplicationSettings => ({ ...text, redirectUris: lines(text.redirectUris), signOutUris: lines(text.signOutUris) })

function BasicFields({ kind, value, onChange, error }: { kind: ApplicationKind; value: SettingsText; onChange: (value: SettingsText) => void; error?: ApiError }) {
  return (
    <>
      <Field label="Name" value={value.name} onChange={(name) => onChange({ ...value, name })} error={error?.fields.name} autoComplete="off" autoFocus />
      {kind !== 'SERVICE' && (
        <>
          <AddressesField
            label="Sign-in addresses"
            hint="Where people return after signing in. The application’s documentation calls this a redirect or callback URL. One in each line."
            value={value.redirectUris}
            onChange={(redirectUris) => onChange({ ...value, redirectUris })}
            error={error?.fields.redirectUris}
          />
          <Field
            label="Address to open (optional)"
            hint="Its start page, for people’s list of applications."
            type="url"
            value={value.homeUrl}
            onChange={(homeUrl) => onChange({ ...value, homeUrl })}
            error={error?.fields.homeUrl}
            autoComplete="off"
          />
          <AddressesField
            label="Sign-out addresses (optional)"
            hint="Where the application may send people after they sign out. One in each line."
            value={value.signOutUris}
            onChange={(signOutUris) => onChange({ ...value, signOutUris })}
            error={error?.fields.signOutUris}
          />
        </>
      )}
      {kind === 'WEB' && (
        <Field
          label="Address for sign-out notices (optional)"
          hint="Identity Manager tells the application here when someone’s sign-in ends. Its documentation calls this a back-channel logout URL."
          type="url"
          value={value.signOutNoticeUri}
          onChange={(signOutNoticeUri) => onChange({ ...value, signOutNoticeUri })}
          error={error?.fields.signOutNoticeUri}
          autoComplete="off"
        />
      )}
    </>
  )
}

function NewApplicationDialog({ onCreated, onClose }: { onCreated: (result: ApplicationWithSecret) => void; onClose: () => void }) {
  const [kind, setKind] = useState<ApplicationKind>('WEB')
  const [text, setText] = useState<SettingsText>({ name: '', homeUrl: '', redirectUris: '', signOutUris: '', signOutNoticeUri: '', forEveryone: false, requirePkce: true })
  const [groups, setGroups] = useState<GroupRef[]>([])
  const { busy, error, run } = useAction()
  const id = useId()
  const save = async () =>
    onCreated(
      await api<ApplicationWithSecret>('POST', '/applications', {
        kind,
        groupIds: kind === 'SERVICE' || text.forEveryone ? [] : groups.map((g) => g.id),
        settings: toSettings(text),
      }),
    )
  return (
    <FormDialog title="New application" confirm="Create application" busy={busy} onClose={onClose} onSubmit={() => run(save)}>
      <ErrorNotice error={error} />
      <FormControl>
        <FormLabel id={id}>Kind</FormLabel>
        <RadioGroup aria-labelledby={id} value={kind} onChange={(e) => setKind(e.target.value as ApplicationKind)}>
          {KINDS.map((k) => (
            <FormControlLabel
              key={k.kind}
              value={k.kind}
              control={<Radio size="small" />}
              sx={{ alignItems: 'start', mt: 1, '& .MuiRadio-root': { py: 0.25 } }}
              label={
                <>
                  {k.name}
                  <Muted>{k.description}</Muted>
                </>
              }
            />
          ))}
        </RadioGroup>
      </FormControl>
      <BasicFields kind={kind} value={text} onChange={setText} error={error} />
      {kind !== 'SERVICE' && (
        <div>
          {!text.forEveryone && <GroupsField label="Groups that can open it" hint="Members of other groups are turned away. You can also choose groups later." value={groups} onChange={setGroups} />}
          <FormControlLabel control={<Checkbox checked={text.forEveryone} onChange={(e) => setText({ ...text, forEveryone: e.target.checked })} />} label="Everyone can open it" />
        </div>
      )}
    </FormDialog>
  )
}

function EditApplicationDialog({ app, onSaved, onClose }: { app: Application; onSaved: () => Promise<unknown>; onClose: () => void }) {
  const [text, setText] = useState<SettingsText>({ ...settingsOf(app), redirectUris: app.redirectUris.join('\n'), signOutUris: app.signOutUris.join('\n') })
  const { busy, error, run } = useAction()
  const save = async () => {
    await api('PUT', `/applications/${app.id}`, toSettings(text))
    await onSaved()
  }
  return (
    <FormDialog title="Edit application" confirm="Save" busy={busy} onClose={onClose} onSubmit={() => run(save)}>
      <ErrorNotice error={error} />
      {!app.setBySettings && <BasicFields kind={app.kind} value={text} onChange={setText} error={error} />}
      {app.kind === 'WEB' && (
        <FormControl>
          <FormControlLabel control={<Switch checked={text.requirePkce} onChange={(e) => setText({ ...text, requirePkce: e.target.checked })} />} label="Require PKCE" />
          <FormHelperText sx={{ mx: 0 }}>It protects the sign-in. Switch it off only for an older application that cannot use it.</FormHelperText>
        </FormControl>
      )}
    </FormDialog>
  )
}

/** Closes only with its button, because the secret cannot be shown again. */
function SecretDialog({ result: { application, secret }, onClose }: { result: ApplicationWithSecret; onClose: () => void }) {
  const id = useId()
  return (
    <Dialog open aria-labelledby={id} maxWidth="sm" fullWidth>
      <DialogTitle id={id}>Secret of {application.name}</DialogTitle>
      <DialogContent>
        <Stack sx={{ gap: 2 }}>
          <DialogContentText>Enter both values in the settings of the application. The secret is not shown again. If it gets lost, make a new one.</DialogContentText>
          <Setting name="Client ID" value={application.clientId} />
          <Setting name="Client secret" value={secret!} />
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5 }}>
        <Button variant="contained" onClick={onClose}>
          Done
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** A value that the application needs. */
function Setting({ name, value }: { name: string; value: string }) {
  return (
    <Box component="section" aria-label={name}>
      <Muted>{name}</Muted>
      <CopyBox text={value} />
    </Box>
  )
}

export function ApplicationPage() {
  const { id = '' } = useParams()
  const { can, settings } = useSession()
  const navigate = useNavigate()
  const showMessage = useMessage()
  const { data: app, error, reload } = useLoad(() => api<Application>('GET', `/applications/${id}`), [id])
  const [dialog, setDialog] = useState<'edit' | 'delete' | 'secret' | null>(null)
  const [replaced, setReplaced] = useState<ApplicationWithSecret>()
  const change = useAction()
  useTitle(app?.name ?? 'Application')
  const back = (
    <Button component={RouterLink} to="/applications" startIcon={<ArrowBackIcon />} sx={{ justifySelf: 'start', mb: -1.5, ml: -1 }}>
      All applications
    </Button>
  )
  if (!app) return <>{back}{error ? <ErrorNotice error={error} /> : <Loading />}</>

  const editable = can('MANAGE_APPLICATIONS')
  const service = app.kind === 'SERVICE'
  const unprotected = app.redirectUris.some((uri) => /^http:\/\/(?!(localhost|127\.0\.0\.1|\[::1\])([:/]|$))/i.test(uri))
  const addresses = (uris: string[]): ReactNode => (uris.length === 0 ? '–' : uris.map((uri) => <div key={uri}>{uri}</div>))
  const setForEveryone = async (forEveryone: boolean) => {
    // Starts from the newest settings, so that it does not undo what somebody else changed.
    const now = await api<Application>('GET', `/applications/${id}`)
    await api('PUT', `/applications/${id}`, { ...settingsOf(now), forEveryone })
    await reload()
  }
  const changeGroup = async (method: 'PUT' | 'DELETE', groupId: string) => {
    await api(method, `/applications/${id}/groups/${groupId}`)
    await reload()
  }
  return (
    <>
      {back}
      <PageTitle title={app.name}>
        {editable && (
          <>
            {(!app.setBySettings || app.kind === 'WEB') && (
              <Button variant="outlined" onClick={() => setDialog('edit')}>
                Edit
              </Button>
            )}
            {app.secretCreatedAt && !app.setBySettings && (
              <Button variant="outlined" onClick={() => setDialog('secret')}>
                New secret
              </Button>
            )}
            {!app.setBySettings && (
              <Button variant="outlined" color="error" onClick={() => setDialog('delete')}>
                Delete
              </Button>
            )}
          </>
        )}
      </PageTitle>
      <ErrorNotice error={error ?? change.error} />
      {app.setBySettings && (
        <Alert severity="info">
          This application comes from the settings of the server (IDM_APPLICATIONS). {service ? 'It can only be changed there.' : `Here you can change who can open it${app.kind === 'WEB' ? ' and whether PKCE is required' : ''}. Everything else is changed there.`}
        </Alert>
      )}
      {unprotected && <Alert severity="warning">A sign-in address starts with http, so others in the network could read the sign-in. Use https if the application offers it.</Alert>}
      <Columns>
        {!service && (
          <Section title="Who can open it">
            <FormControlLabel
              control={<Switch checked={app.forEveryone} disabled={!editable || change.busy} onChange={(e) => change.run(() => setForEveryone(e.target.checked))} />}
              label="Everyone with an account"
            />
            {editable && (
              <Picker
                label="Add a group"
                search={(q) => api<GroupSummary[]>('GET', `/groups?${new URLSearchParams({ q })}`)}
                exclude={app.groups.map((g) => g.id)}
                onPick={(groupId) => changeGroup('PUT', groupId)}
              />
            )}
            <Muted>
              {app.forEveryone
                ? 'The application is told who is in these groups. They do not limit who can open it.'
                : app.groups.length === 0
                  ? 'Nobody can open it until you add a group.'
                  : 'Members of these groups can open it, and the application is told who is in them.'}
            </Muted>
            <List dense disablePadding>
              {app.groups.map((group) => (
                <ListItem
                  key={group.id}
                  divider
                  disableGutters
                  secondaryAction={
                    editable && (
                      <Tooltip title={`Remove ${group.name}`}>
                        <span>
                          <IconButton size="small" edge="end" aria-label={`Remove ${group.name}`} disabled={change.busy} onClick={() => change.run(() => changeGroup('DELETE', group.id))}>
                            <CloseIcon fontSize="small" />
                          </IconButton>
                        </span>
                      </Tooltip>
                    )
                  }
                >
                  <ListItemText primary={<PageLink to={`/groups/${group.id}`}>{group.name}</PageLink>} />
                </ListItem>
              ))}
            </List>
          </Section>
        )}
        <Section title="Values for its settings">
          <Setting name="Client ID" value={app.clientId} />
          {/* Applications name this differently, and some want one form and some the other. */}
          <Setting name="Issuer" value={settings.origin} />
          <Setting name="Discovery address" value={`${settings.origin}/.well-known/openid-configuration`} />
          {service && <Setting name="Token address" value={`${settings.origin}/oauth2/token`} />}
          <Muted>{service ? 'It signs in with the grant type client_credentials.' : 'The application must use OpenID Connect. Scopes it can ask for: openid, profile, email and groups.'}</Muted>
        </Section>
      </Columns>
      <Section title="Details">
        <Facts
          items={[
            ['Kind', kindName(app.kind)],
            ...(service
              ? []
              : ([
                  ['Address to open', app.homeUrl || '–'],
                  ['Sign-in addresses', addresses(app.redirectUris)],
                  ['Sign-out addresses', addresses(app.signOutUris)],
                  ...(app.kind === 'WEB' ? [['Address for sign-out notices', app.signOutNoticeUri || '–'] satisfies [string, ReactNode]] : []),
                  ['PKCE', app.requirePkce ? 'Required' : 'Not required'],
                ] satisfies [string, ReactNode][])),
            ['Secret', app.secretCreatedAt ? `Made ${formatTime(app.secretCreatedAt)}` : 'None'],
            ['Created', formatTime(app.createdAt)],
          ]}
        />
      </Section>
      {dialog === 'edit' && (
        <EditApplicationDialog
          app={app}
          onClose={() => setDialog(null)}
          onSaved={async () => {
            await reload()
            setDialog(null)
            showMessage('Application saved.')
          }}
        />
      )}
      {dialog === 'secret' && (
        <ConfirmDialog
          title={`New secret for ${app.name}?`}
          confirm="Make new secret"
          onClose={() => setDialog(null)}
          action={async () => {
            setReplaced(await api<ApplicationWithSecret>('POST', `/applications/${id}/secret`))
            await reload()
          }}
        >
          The old secret stops working at once. {service ? 'The service cannot sign in' : 'Nobody can sign in to the application'} until it has the new one.
        </ConfirmDialog>
      )}
      {replaced && <SecretDialog result={replaced} onClose={() => setReplaced(undefined)} />}
      {dialog === 'delete' && (
        <ConfirmDialog
          title={`Delete ${app.name}?`}
          confirm="Delete application"
          danger
          onClose={() => setDialog(null)}
          action={async () => {
            await api('DELETE', `/applications/${id}`)
            showMessage(`${app.name} deleted.`)
            navigate('/applications')
          }}
        >
          {service ? 'The service can no longer sign in.' : 'Nobody can sign in to it through Identity Manager any more.'} To undo this, you would have to create it again with new values.
        </ConfirmDialog>
      )}
    </>
  )
}

export function MyApplicationsPage() {
  useTitle('My applications')
  const { data, error } = useLoad(() => api<{ id: string; name: string; homeUrl: string }[]>('GET', '/me/applications'), [])
  return (
    <>
      <PageTitle title="My applications" />
      <ErrorNotice error={error} />
      {!data ? (
        !error && <Loading />
      ) : data.length === 0 ? (
        <Muted>There are no applications for you yet. Is one missing? Ask an administrator.</Muted>
      ) : (
        <Paper variant="outlined" sx={{ maxWidth: 640 }}>
          <List disablePadding>
            {data.map((app, i) => (
              <ListItem key={app.id} disablePadding divider={i < data.length - 1}>
                {app.homeUrl ? (
                  <ListItemButton component="a" href={app.homeUrl} target="_blank" rel="noopener" sx={{ py: 1.5 }}>
                    <ListItemText primary={app.name} secondary={app.homeUrl.replace(/^https?:\/\//, '').replace(/\/$/, '')} sx={{ overflowWrap: 'anywhere' }} />
                    <OpenInNewIcon fontSize="small" sx={{ color: 'text.secondary', ml: 2 }} />
                  </ListItemButton>
                ) : (
                  <ListItemText primary={app.name} secondary="Open it as usual, then sign in there." sx={{ px: 2, py: 0.75 }} />
                )}
              </ListItem>
            ))}
          </List>
        </Paper>
      )}
    </>
  )
}

/** What to tell an administrator when an application sent a request that does not work. */
const PROBLEMS: Record<string, string> = {
  client_id: 'its client ID is not known here',
  redirect_uri: 'its sign-in address is not in its settings here',
  response_type: 'it asked for a kind of sign-in that is not offered (response_type)',
  scope: 'it asked for something it may not have (scope)',
}

/** Shown when people come from an application and cannot return to it. */
export function CannotOpenPage({ user, onSignOut }: { user?: CurrentUser; onSignOut: () => void }) {
  const [query] = useSearchParams()
  const clientId = query.get('app') ?? ''
  const reason = query.get('reason') ?? ''
  const { data } = useLoad(() => api<{ name: string | null }>('GET', `/session/application?${new URLSearchParams({ clientId })}`), [clientId])
  const name = data?.name ?? 'the application'
  useTitle(`Cannot open ${name}`)
  return (
    <EntryLayout title={`You cannot open ${name}`}>
      {reason === 'no_access' ? (
        <>
          <Typography variant="body2">Your account has no access to it. If you need it, ask an administrator.</Typography>
          {user && (
            <Muted>
              You are signed in as {user.displayName} ({user.username}).
            </Muted>
          )}
        </>
      ) : (
        <Typography variant="body2">
          This is a problem with its settings, not with your account. Please tell an administrator{PROBLEMS[reason] ? `: ${PROBLEMS[reason]}.` : '.'}
        </Typography>
      )}
      <Button variant="contained" component={RouterLink} to={user ? '/my-applications' : '/'}>
        {user ? 'My applications' : 'Go to sign in'}
      </Button>
      {user && reason === 'no_access' && <Button onClick={onSignOut}>Sign out</Button>}
    </EntryLayout>
  )
}

/** An application asked to sign the person out, but not in a way that proves it is about them. So they decide. */
export function SignOutPage({ user, onSignOut }: { user?: CurrentUser; onSignOut?: () => void }) {
  useTitle('Sign out')
  if (!user) {
    return (
      <EntryLayout title="You are signed out">
        <Button variant="contained" component={RouterLink} to="/">
          Sign in again
        </Button>
      </EntryLayout>
    )
  }
  return (
    <EntryLayout title="Sign out?">
      <Typography variant="body2">You are signed in as {user.displayName}. Some applications that you opened in this browser may keep you signed in for a while.</Typography>
      <Button variant="contained" onClick={onSignOut}>
        Sign out
      </Button>
      <Button component={RouterLink} to="/">
        Stay signed in
      </Button>
    </EntryLayout>
  )
}
