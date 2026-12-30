import VisibilityIcon from '@mui/icons-material/Visibility'
import VisibilityOffIcon from '@mui/icons-material/VisibilityOff'
import SearchIcon from '@mui/icons-material/Search'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogContentText from '@mui/material/DialogContentText'
import DialogTitle from '@mui/material/DialogTitle'
import IconButton from '@mui/material/IconButton'
import InputAdornment from '@mui/material/InputAdornment'
import Link from '@mui/material/Link'
import Paper from '@mui/material/Paper'
import Snackbar from '@mui/material/Snackbar'
import Stack from '@mui/material/Stack'
import TextField, { type TextFieldProps } from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Link as RouterLink } from 'react-router'
import { ApiError, type LinkDelivery, type Role, type User } from './api'

export const ROLES: { role: Role; name: string; description: string }[] = [
  { role: 'OWNER', name: 'Owner', description: 'Can do everything, including choosing other administrators.' },
  { role: 'USER_ADMIN', name: 'User administrator', description: 'Manages users and groups, except accounts that hold a role.' },
  { role: 'APP_ADMIN', name: 'Application administrator', description: 'Manages applications and who can open them. Can view users and groups.' },
  { role: 'AUDITOR', name: 'Auditor', description: 'Can view users, groups, applications and the audit log, but change nothing.' },
]
export const roleName = (role: Role) => ROLES.find((r) => r.role === role)!.name

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
export const formatTime = (value: string) => dateTime.format(new Date(value))

/** Turns what a browser says about itself into words, such as "Chrome on Windows". Order matters, because browsers name each other. */
export function deviceName(userAgent: string | null) {
  const match = (names: [RegExp, string][]) => names.find(([pattern]) => pattern.test(userAgent ?? ''))?.[1]
  const browser = match([[/Edg/, 'Edge'], [/OPR\//, 'Opera'], [/SamsungBrowser/, 'Samsung Internet'], [/Firefox|FxiOS/, 'Firefox'], [/Chrome|CriOS/, 'Chrome'], [/Safari/, 'Safari']])
  const system = match([[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'], [/Mac OS X/, 'Mac'], [/CrOS/, 'ChromeOS'], [/Linux/, 'Linux']])
  return `${browser ?? 'Unknown browser'}${system ? ` on ${system}` : ''}`
}

/** Loads data and offers a way to load it again. Answers that arrive late are ignored. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<ApiError>()
  const latest = useRef(0)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async () => {
    const ticket = ++latest.current
    try {
      const result = await load()
      if (ticket === latest.current) {
        setData(result)
        setError(undefined)
      }
    } catch (e) {
      if (ticket === latest.current) setError(e as ApiError)
    }
  }, deps)
  useEffect(() => {
    void reload()
    return () => void latest.current++
  }, [reload])
  return { data, error, reload }
}

/** Runs one action at a time and keeps its error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(undefined)
    try {
      await action()
      return true
    } catch (e) {
      setError(e as ApiError)
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · Identity Manager`
  }, [title])
}

const MessageContext = createContext<(text: string) => void>(() => {})
/** Shows a short confirmation at the bottom of the window. */
export const useMessage = () => useContext(MessageContext)
export function MessageProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState({ text: '', id: 0 })
  const [open, setOpen] = useState(false)
  const show = useCallback((text: string) => {
    setMessage((last) => ({ text, id: last.id + 1 }))
    setOpen(true)
  }, [])
  return (
    <MessageContext value={show}>
      {children}
      <Snackbar
        key={message.id}
        open={open}
        message={message.text}
        autoHideDuration={5000}
        onClose={(_, reason) => reason !== 'clickaway' && setOpen(false)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      />
    </MessageContext>
  )
}

/** The general message of an error. Problems with single fields are shown at the field instead. */
export function ErrorNotice({ error }: { error?: ApiError }) {
  if (!error || error.code === 'dismissed' || Object.keys(error.fields).length > 0) return null
  return <Alert severity="error">{error.message}</Alert>
}

type FieldProps = Omit<TextFieldProps, 'onChange' | 'error' | 'helperText'> & {
  value: string
  onChange: (value: string) => void
  hint?: string
  error?: string
}
export function Field({ onChange, hint, error, ...props }: FieldProps) {
  return <TextField onChange={(e) => onChange(e.target.value)} error={!!error} helperText={error ?? hint} {...props} />
}

export function PasswordField(props: FieldProps) {
  const [visible, setVisible] = useState(false)
  return (
    <Field
      {...props}
      type={visible ? 'text' : 'password'}
      slotProps={{
        htmlInput: { autoCapitalize: 'none', spellCheck: false },
        input: {
          endAdornment: (
            <InputAdornment position="end">
              <IconButton edge="end" size="small" aria-label={visible ? 'Hide characters' : 'Show characters'} onClick={() => setVisible(!visible)}>
                {visible ? <VisibilityOffIcon fontSize="small" /> : <VisibilityIcon fontSize="small" />}
              </IconButton>
            </InputAdornment>
          ),
        },
      }}
    />
  )
}

export function SearchField({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <TextField
      type="search"
      placeholder={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      sx={{ maxWidth: 420 }}
      slotProps={{
        htmlInput: { 'aria-label': label },
        input: {
          startAdornment: (
            <InputAdornment position="start">
              <SearchIcon fontSize="small" />
            </InputAdornment>
          ),
        },
      }}
    />
  )
}

export function Form({ onSubmit, children }: { onSubmit: () => void; children: ReactNode }) {
  const submit = (e: FormEvent) => {
    e.preventDefault()
    onSubmit()
  }
  return (
    <Stack component="form" onSubmit={submit} noValidate sx={{ gap: 2.5 }}>
      {children}
    </Stack>
  )
}

/** A dialog around a form. Fields go in `children`, with the buttons below them. */
export function FormDialog(props: { title: string; confirm: string; busy: boolean; onSubmit: () => void; onClose: () => void; children: ReactNode }) {
  const id = useId()
  return (
    <Dialog open onClose={props.onClose} aria-labelledby={id} maxWidth="xs" fullWidth>
      <Form onSubmit={props.onSubmit}>
        <DialogTitle id={id} sx={{ pb: 0 }}>
          {props.title}
        </DialogTitle>
        <DialogContent sx={{ py: 0 }}>
          {/* The space at the top leaves room for the label of the first field. */}
          <Stack sx={{ gap: 2.5, pt: 1 }}>{props.children}</Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2.5, pt: 0 }}>
          <Button onClick={props.onClose}>Cancel</Button>
          <Button type="submit" variant="contained" loading={props.busy}>
            {props.confirm}
          </Button>
        </DialogActions>
      </Form>
    </Dialog>
  )
}

export function ConfirmDialog(props: { title: string; children: ReactNode; confirm: string; danger?: boolean; options?: ReactNode; action: () => Promise<unknown>; onClose: () => void }) {
  const { busy, error, run } = useAction()
  const id = useId()
  return (
    <Dialog open onClose={props.onClose} aria-labelledby={id} aria-describedby={`${id}-text`} maxWidth="xs" fullWidth>
      <DialogTitle id={id}>{props.title}</DialogTitle>
      <DialogContent>
        <DialogContentText id={`${id}-text`} sx={{ mb: error ? 2 : 0 }}>
          {props.children}
        </DialogContentText>
        {props.options}
        <ErrorNotice error={error} />
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5 }}>
        <Button onClick={props.onClose}>Cancel</Button>
        <Button
          variant="contained"
          color={props.danger ? 'error' : 'primary'}
          loading={busy}
          onClick={async () => (await run(props.action)) && props.onClose()}
        >
          {props.confirm}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/** Text to copy, such as a link. The clipboard only works over HTTPS or on localhost. Elsewhere people select the text. */
export function CopyBox({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  const copy = navigator.clipboard && (() => navigator.clipboard.writeText(text).then(() => setCopied(true)))
  return (
    <Paper variant="outlined" sx={{ px: 2, py: 1.5, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
      <Box component="code" sx={{ userSelect: 'all', overflowWrap: 'anywhere', minWidth: 0, whiteSpace: 'pre-wrap' }}>
        {text}
      </Box>
      {copy && <Button onClick={copy}>{copied ? 'Copied' : 'Copy'}</Button>}
    </Paper>
  )
}

/** Closes only with its button, because the link cannot be shown again. */
export function LinkDialog({ name, link, onClose }: { name: string; link: LinkDelivery; onClose: () => void }) {
  const id = useId()
  const invitation = link.purpose === 'INVITATION'
  // The administrator's own address is known to work. See AccountLinks.address for why the token comes after #.
  const { origin, hostname } = window.location
  return (
    <Dialog open aria-labelledby={id} maxWidth="sm" fullWidth>
      <DialogTitle id={id}>{invitation ? `Invitation for ${name}` : `Password link for ${name}`}</DialogTitle>
      <DialogContent>
        <Stack sx={{ gap: 2 }}>
          {link.mailFailed && <Alert severity="warning">The email could not be sent. The reason is in the server log.</Alert>}
          <DialogContentText>
            Give this link only to them, in person or over a private channel. They choose their own password with it. It works once, until {formatTime(link.expiresAt)}, and is not shown again.
          </DialogContentText>
          <CopyBox text={`${origin}/link#${link.token}`} />
          {['localhost', '127.0.0.1', '[::1]'].includes(hostname) && (
            <Muted>This address only works on this computer. To invite people on other computers, open Identity Manager at its network address first.</Muted>
          )}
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

export function StatusChip({ user }: { user: Pick<User, 'status'> & Partial<Pick<User, 'waiting' | 'lastSignInAt'>> }) {
  if (user.status === 'DISABLED') return <Chip label="Disabled" size="small" />
  if (user.waiting) return <Chip label={user.lastSignInAt ? 'Password reset' : 'Invited'} size="small" color="info" variant="outlined" />
  return <Chip label="Active" size="small" color="success" variant="outlined" />
}

export function Loading() {
  return (
    <Box sx={{ display: 'grid', placeItems: 'center', p: 6 }}>
      <CircularProgress aria-label="Loading" />
    </Box>
  )
}

export function Muted({ children }: { children: ReactNode }) {
  return (
    <Typography variant="body2" sx={{ color: 'text.secondary' }}>
      {children}
    </Typography>
  )
}

export function PageTitle({ title, children }: { title: ReactNode; children?: ReactNode }) {
  return (
    <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
      <Typography variant="h1" sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1.5, overflowWrap: 'anywhere' }}>
        {title}
      </Typography>
      {children && <Stack sx={{ flexDirection: 'row', flexWrap: 'wrap', gap: 1 }}>{children}</Stack>}
    </Box>
  )
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Paper component="section" variant="outlined" sx={{ p: 2.5, minWidth: 0 }}>
      <Stack sx={{ gap: 2 }}>
        <Typography variant="h2">{title}</Typography>
        {children}
      </Stack>
    </Paper>
  )
}

/** Sections next to each other while there is room. */
export function Columns({ children }: { children: ReactNode }) {
  return <Box sx={{ display: 'grid', gap: 2.5, gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))' }}>{children}</Box>
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <Box component="dl" sx={{ m: 0, display: 'grid', gridTemplateColumns: 'max-content 1fr', columnGap: 3, rowGap: 1 }}>
      {items.map(([name, value]) => (
        <Box key={name} sx={{ display: 'contents' }}>
          <Typography component="dt" variant="body2" sx={{ color: 'text.secondary' }}>
            {name}
          </Typography>
          <Typography component="dd" variant="body2" sx={{ m: 0, overflowWrap: 'anywhere' }}>
            {value}
          </Typography>
        </Box>
      ))}
    </Box>
  )
}

export function PageLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link component={RouterLink} to={to}>
      {children}
    </Link>
  )
}
