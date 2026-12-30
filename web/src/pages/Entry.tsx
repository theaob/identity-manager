import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Divider from '@mui/material/Divider'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { useState, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { api, type CurrentUser, type FactorAdded, type LinkPurpose, type SessionView, type Settings } from '../api'
import { Brand } from '../Brand'
import { createPasskey, getPasskey, passkeysWork } from '../passkeys'
import { deviceName, ErrorNotice, Field, Form, Loading, Muted, PasswordField, useAction, useLoad, useTitle } from '../ui'
import { CodesText, type Guard } from './Security'

type Done = (view: SessionView) => void
const PASSWORD_HINT = 'At least 12 characters. A few unrelated words work well.'
const PLAIN = { htmlInput: { autoCapitalize: 'none', spellCheck: false } }

/** The frame of the pages people see before they are signed in. */
export function EntryLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Box component="main" sx={{ minHeight: '100dvh', display: 'grid', placeItems: { xs: 'start center', sm: 'center' }, p: 2 }}>
      <Paper variant="outlined" sx={{ width: '100%', maxWidth: 420, p: { xs: 2.5, sm: 4 } }}>
        <Stack sx={{ gap: 2.5 }}>
          <Brand />
          <Typography variant="h1">{title}</Typography>
          {children}
        </Stack>
      </Paper>
    </Box>
  )
}

/** `application` is where people go afterwards, if another application sent them here. */
export function SignInPage({ settings, application, again = false, onDone }: { settings: Settings; application?: string; again?: boolean; onDone: Done }) {
  useTitle('Sign in')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [forgot, setForgot] = useState(false)
  const { busy, error, run } = useAction()
  const submit = () => run(async () => onDone(await api<SessionView>('POST', '/session', { username, password })))
  if (forgot) return <ForgotPage login={username} onBack={() => setForgot(false)} />
  return (
    <EntryLayout title={again ? 'Sign in again' : 'Sign in'}>
      {application && (
        <Typography variant="body2">
          {again ? 'This is needed to continue to ' : 'Continue to '}
          <strong>{application}</strong>.
        </Typography>
      )}
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Username or email address" value={username} onChange={setUsername} error={error?.fields.username} autoComplete="username" slotProps={PLAIN} autoFocus />
        <PasswordField label="Password" value={password} onChange={setPassword} error={error?.fields.password} autoComplete="current-password" />
        <Button type="submit" variant="contained" size="large" loading={busy}>
          Sign in
        </Button>
      </Form>
      {passkeysWork(settings) && (
        <Button variant="outlined" disabled={busy} onClick={() => run(async () => onDone(await signInWithPasskey()))}>
          Sign in with a passkey
        </Button>
      )}
      {settings.mail ? (
        <Button onClick={() => setForgot(true)}>Forgot password?</Button>
      ) : (
        <Muted>Forgot your password? Ask an administrator for a link to choose a new one.</Muted>
      )}
    </EntryLayout>
  )
}

async function signInWithPasskey() {
  const credential = await getPasskey(await api('POST', '/session/passkey/options'))
  return api<SessionView>('POST', '/session/passkey', { credential })
}

/** Shown when the password was right and the account has a second factor. */
export function SecondStepPage({ choice, settings, onDone, onCancel }: { choice: { app: boolean; passkey: boolean }; settings: Settings; onDone: Done; onCancel: () => void }) {
  useTitle('Sign in')
  const passkey = choice.passkey && passkeysWork(settings)
  const [recovery, setRecovery] = useState(!choice.app && !passkey)
  const [code, setCode] = useState('')
  const { busy, error, run } = useAction()
  const showsCode = recovery || choice.app
  return (
    <EntryLayout title="Second step">
      <ErrorNotice error={error} />
      {passkey && !recovery && (
        <Button variant={choice.app ? 'outlined' : 'contained'} size="large" disabled={busy} onClick={() => run(async () => onDone(await signInWithPasskey()))}>
          Use your passkey
        </Button>
      )}
      {showsCode && (
        <Form onSubmit={() => run(async () => onDone(await api<SessionView>('POST', '/session/code', { code })))}>
          <Field
            key={`${recovery}`}
            label={recovery ? 'Recovery code' : 'Code from your authenticator app'}
            hint={recovery ? 'One of the codes you saved when you set up your second factor.' : undefined}
            value={code}
            onChange={setCode}
            error={error?.fields.code}
            autoFocus
            slotProps={recovery ? { htmlInput: { autoCapitalize: 'none', spellCheck: false, autoComplete: 'off' } } : { htmlInput: { inputMode: 'numeric', autoComplete: 'one-time-code' } }}
          />
          <Button type="submit" variant="contained" size="large" loading={busy}>
            Continue
          </Button>
        </Form>
      )}
      {recovery ? (
        <Muted>No code left? Ask an administrator to remove your second factor.</Muted>
      ) : (
        <Button
          onClick={() => {
            setRecovery(true)
            setCode('')
          }}
        >
          Use a recovery code
        </Button>
      )}
      <Button onClick={onCancel}>Back to sign in</Button>
    </EntryLayout>
  )
}

function ForgotPage({ login: initial, onBack }: { login: string; onBack: () => void }) {
  useTitle('Forgot password')
  const [login, setLogin] = useState(initial)
  const [sent, setSent] = useState(false)
  const { busy, error, run } = useAction()
  const submit = () =>
    run(async () => {
      await api('POST', '/links/forgot', { login })
      setSent(true)
    })
  return (
    <EntryLayout title={sent ? 'Check your email' : 'Forgot password'}>
      {sent ? (
        <Typography variant="body2" role="status">
          If there is an account for <strong>{login}</strong>, a link to choose a new password is on its way to its email address. It works for an hour. Nothing arrived? Ask an administrator.
        </Typography>
      ) : (
        <Form onSubmit={submit}>
          <Typography variant="body2">We send a link to the email address of your account.</Typography>
          <ErrorNotice error={error} />
          <Field label="Username or email address" value={login} onChange={setLogin} error={error?.fields.login} autoComplete="username" slotProps={PLAIN} autoFocus />
          <Button type="submit" variant="contained" size="large" loading={busy}>
            Send link
          </Button>
        </Form>
      )}
      <Button onClick={onBack}>Back to sign in</Button>
    </EntryLayout>
  )
}

/** Opened with a one-time link. The token is the part of the address after #. */
export function LinkPage({ settings, onDone, onLeave }: { settings: Settings; onDone: Done; onLeave: () => void }) {
  useTitle('Choose a password')
  const token = useLocation().hash.slice(1)
  const link = useLoad(() => api<{ purpose: LinkPurpose; username: string; displayName: string; canUsePasskey: boolean }>('POST', '/links/check', { token }), [token])
  const [password, setPassword] = useState('')
  const [repeated, setRepeated] = useState('')
  const [mismatch, setMismatch] = useState(false)
  const [added, setAdded] = useState<FactorAdded>()
  const { busy, error, run } = useAction()
  const submit = async () => {
    setMismatch(password !== repeated)
    if (password === repeated) await run(async () => onDone(await api<SessionView>('POST', '/links/password', { token, password })))
  }
  const usePasskey = () =>
    run(async () => {
      const credential = await createPasskey(await api('POST', '/links/passkey/options', { token }))
      setAdded(await api<FactorAdded>('POST', '/links/passkey', { token, name: deviceName(navigator.userAgent), credential }))
    })
  if (added) {
    return (
      <EntryLayout title="Save your recovery codes">
        <CodesText codes={added.recoveryCodes!} />
        <Button variant="contained" size="large" onClick={() => onDone(added.session)}>
          I have saved them
        </Button>
      </EntryLayout>
    )
  }
  const problem = link.error ?? (error?.code === 'link_unusable' ? error : undefined)
  if (problem) {
    return (
      <EntryLayout title={problem.code === 'link_unusable' ? 'This link does not work' : 'Not available'}>
        <ErrorNotice error={problem} />
        <Button onClick={onLeave}>Go to sign in</Button>
      </EntryLayout>
    )
  }
  if (!link.data) return <Loading />
  const { purpose, username, displayName, canUsePasskey } = link.data
  return (
    <EntryLayout title="Choose your password">
      <Typography variant="body2">{purpose === 'INVITATION' ? `Welcome, ${displayName}. This password is for your new account.` : `Hello, ${displayName}. You are signed out everywhere else when you save.`}</Typography>
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Username" value={username} onChange={() => {}} autoComplete="username" slotProps={{ input: { readOnly: true } }} />
        <PasswordField label="Password" hint={PASSWORD_HINT} value={password} onChange={setPassword} error={error?.fields.password} autoComplete="new-password" autoFocus />
        <PasswordField label="Password again" value={repeated} onChange={setRepeated} error={mismatch ? 'The two passwords are different.' : undefined} autoComplete="new-password" />
        <Button type="submit" variant="contained" size="large" loading={busy}>
          Save password
        </Button>
      </Form>
      {canUsePasskey && passkeysWork(settings) && (
        <>
          <Divider>or</Divider>
          <Button variant="outlined" disabled={busy} onClick={usePasskey}>
            Use a passkey instead
          </Button>
          <Muted>You then sign in with your fingerprint, face or PIN, without a password.</Muted>
        </>
      )}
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
  const submit = () => run(async () => onDone(await api<SessionView>('POST', '/setup', form)))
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
export function NewPasswordPage({ user, onDone, onSignOut }: { user: CurrentUser; onDone: Done; onSignOut: () => void }) {
  useTitle('Choose a password')
  return (
    <EntryLayout title="Choose your password">
      <Alert severity="info">Welcome, {user.displayName}. Replace your temporary password to continue.</Alert>
      <PasswordForm currentLabel="Temporary password" onDone={onDone} />
      <Button onClick={onSignOut}>Sign out</Button>
    </EntryLayout>
  )
}

export function PasswordForm({ currentLabel, guard = (action) => action(), onDone }: { currentLabel?: string; guard?: Guard; onDone: Done }) {
  const [currentPassword, setCurrent] = useState('')
  const [newPassword, setNew] = useState('')
  const [repeated, setRepeated] = useState('')
  const [mismatch, setMismatch] = useState(false)
  const { busy, error, run } = useAction()
  const submit = async () => {
    setMismatch(newPassword !== repeated)
    if (newPassword !== repeated) return
    const saved = await run(async () => onDone(await guard(() => api<SessionView>('POST', '/me/password', { currentPassword, newPassword }))))
    if (saved) [setCurrent, setNew, setRepeated].forEach((clear) => clear(''))
  }
  return (
    <Form onSubmit={submit}>
      <ErrorNotice error={error} />
      {currentLabel && <PasswordField label={currentLabel} value={currentPassword} onChange={setCurrent} error={error?.fields.currentPassword} autoComplete="current-password" />}
      <PasswordField label="New password" hint={PASSWORD_HINT} value={newPassword} onChange={setNew} error={error?.fields.newPassword} autoComplete="new-password" />
      <PasswordField label="New password again" value={repeated} onChange={setRepeated} error={mismatch ? 'The two passwords are different.' : undefined} autoComplete="new-password" />
      <Button type="submit" variant="contained" loading={busy}>
        {currentLabel ? 'Change password' : 'Add password'}
      </Button>
    </Form>
  )
}
