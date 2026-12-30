import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { useState, type ReactNode } from 'react'
import { api, type CurrentUser } from '../api'
import { ErrorNotice, Field, Form, Muted, PasswordField, useAction, useTitle } from '../ui'

type Done = (user: CurrentUser) => void
type SessionView = { user: CurrentUser }
const PASSWORD_HINT = 'At least 12 characters. A few unrelated words work well.'
const PLAIN = { htmlInput: { autoCapitalize: 'none', spellCheck: false } }

/** The frame of the pages people see before they are signed in. */
export function EntryLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Box component="main" sx={{ minHeight: '100dvh', display: 'grid', placeItems: { xs: 'start center', sm: 'center' }, p: 2 }}>
      <Paper variant="outlined" sx={{ width: '100%', maxWidth: 420, p: { xs: 2.5, sm: 4 } }}>
        <Stack sx={{ gap: 2.5 }}>
          <div>
            <Muted>Identity manager</Muted>
            <Typography variant="h1">{title}</Typography>
          </div>
          {children}
        </Stack>
      </Paper>
    </Box>
  )
}

export function SignInPage({ onDone }: { onDone: Done }) {
  useTitle('Sign in')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const { busy, error, run } = useAction()
  const submit = () => run(async () => onDone((await api<SessionView>('POST', '/session', { username, password })).user))
  return (
    <EntryLayout title="Sign in">
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Username or email address" value={username} onChange={setUsername} error={error?.fields.username} autoComplete="username" slotProps={PLAIN} autoFocus />
        <PasswordField label="Password" value={password} onChange={setPassword} error={error?.fields.password} autoComplete="current-password" />
        <Button type="submit" variant="contained" size="large" loading={busy}>
          Sign in
        </Button>
      </Form>
      <Muted>Forgotten your password? Ask an administrator to reset it.</Muted>
    </EntryLayout>
  )
}

export function SetupPage({ onDone }: { onDone: Done }) {
  useTitle('Set up')
  const [form, setForm] = useState({ code: '', displayName: '', username: '', email: '', password: '' })
  const { busy, error, run } = useAction()
  const field = (name: keyof typeof form) => ({
    value: form[name],
    onChange: (value: string) => setForm((f) => ({ ...f, [name]: value })),
    error: error?.fields[name],
  })
  const submit = () => run(async () => onDone((await api<SessionView>('POST', '/setup', form)).user))
  return (
    <EntryLayout title="Create the first owner">
      <Typography variant="body2">Owners can do everything, including adding other administrators.</Typography>
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Setup code" hint="Printed in the server log when it starts." {...field('code')} autoComplete="off" slotProps={PLAIN} autoFocus />
        <Field label="Full name" {...field('displayName')} autoComplete="name" />
        <Field label="Username" {...field('username')} autoComplete="username" slotProps={PLAIN} />
        <Field label="Email address" type="email" {...field('email')} autoComplete="email" />
        <PasswordField label="Password" hint={PASSWORD_HINT} {...field('password')} autoComplete="new-password" />
        <Button type="submit" variant="contained" size="large" loading={busy}>
          Create owner account
        </Button>
      </Form>
    </EntryLayout>
  )
}

/** Shown after signing in with a temporary password. */
export function NewPasswordPage({ user, onDone, onSignOut }: { user: CurrentUser; onDone: Done; onSignOut: () => Promise<void> }) {
  useTitle('Choose a password')
  return (
    <EntryLayout title="Choose your password">
      <Alert severity="info">Welcome, {user.displayName}. Replace your temporary password to continue.</Alert>
      <PasswordForm currentLabel="Temporary password" onDone={onDone} />
      <Button onClick={() => void api('DELETE', '/session').then(onSignOut, onSignOut)}>Sign out</Button>
    </EntryLayout>
  )
}

export function PasswordForm({ currentLabel, onDone }: { currentLabel: string; onDone: Done }) {
  const [currentPassword, setCurrent] = useState('')
  const [newPassword, setNew] = useState('')
  const [repeated, setRepeated] = useState('')
  const [mismatch, setMismatch] = useState(false)
  const { busy, error, run } = useAction()
  const submit = async () => {
    setMismatch(newPassword !== repeated)
    if (newPassword !== repeated) return
    const saved = await run(async () => onDone((await api<SessionView>('POST', '/me/password', { currentPassword, newPassword })).user))
    if (saved) [setCurrent, setNew, setRepeated].forEach((clear) => clear(''))
  }
  return (
    <Form onSubmit={submit}>
      <ErrorNotice error={error} />
      <PasswordField label={currentLabel} value={currentPassword} onChange={setCurrent} error={error?.fields.currentPassword} autoComplete="current-password" />
      <PasswordField label="New password" hint={PASSWORD_HINT} value={newPassword} onChange={setNew} error={error?.fields.newPassword} autoComplete="new-password" />
      <PasswordField label="New password again" value={repeated} onChange={setRepeated} error={mismatch ? 'The two passwords are different.' : undefined} autoComplete="new-password" />
      <Button type="submit" variant="contained" loading={busy}>
        Change password
      </Button>
    </Form>
  )
}
