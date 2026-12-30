import { useState } from 'react'
import { api, type CurrentUser } from '../api'
import { ErrorNotice, Field, Form, Notice, useAction, useTitle } from '../ui'

type Done = (user: CurrentUser) => void
type SessionView = { user: CurrentUser }
export const PASSWORD_HINT = 'At least 12 characters. A few unrelated words work well.'

export function SignInPage({ onDone }: { onDone: Done }) {
  useTitle('Sign in')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const { busy, error, run } = useAction()
  const submit = () => run(async () => onDone((await api<SessionView>('POST', '/session', { username, password })).user))
  return (
    <main className="entry">
      <h1>Sign in</h1>
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Username or email address" value={username} onChange={setUsername} error={error?.fields.username} autoComplete="username" autoCapitalize="none" autoFocus />
        <Field label="Password" type="password" value={password} onChange={setPassword} error={error?.fields.password} autoComplete="current-password" />
        <button className="primary wide" disabled={busy}>
          Sign in
        </button>
      </Form>
      <p className="muted">Forgotten your password? Ask an administrator to reset it.</p>
    </main>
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
    <main className="entry">
      <h1>Set up Identity manager</h1>
      <p>Create the first owner account. Owners can do everything, including adding other administrators.</p>
      <Form onSubmit={submit}>
        <ErrorNotice error={error} />
        <Field label="Setup code" hint="Printed in the server log when it starts." {...field('code')} autoComplete="off" autoCapitalize="none" spellCheck={false} autoFocus />
        <Field label="Full name" {...field('displayName')} autoComplete="name" />
        <Field label="Username" {...field('username')} autoComplete="username" autoCapitalize="none" />
        <Field label="Email address" type="email" {...field('email')} autoComplete="email" />
        <Field label="Password" type="password" hint={PASSWORD_HINT} {...field('password')} autoComplete="new-password" />
        <button className="primary wide" disabled={busy}>
          Create owner account
        </button>
      </Form>
    </main>
  )
}

/** Shown after signing in with a temporary password. */
export function NewPasswordPage({ user, onDone, onSignOut }: { user: CurrentUser; onDone: Done; onSignOut: () => Promise<void> }) {
  useTitle('Choose a password')
  return (
    <main className="entry">
      <h1>Choose your password</h1>
      <Notice kind="info">Welcome, {user.displayName}. Replace your temporary password to continue.</Notice>
      <PasswordForm currentLabel="Temporary password" onDone={onDone} />
      <button className="quiet" onClick={() => void api('DELETE', '/session').then(onSignOut, onSignOut)}>
        Sign out
      </button>
    </main>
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
      <Field label={currentLabel} type="password" value={currentPassword} onChange={setCurrent} error={error?.fields.currentPassword} autoComplete="current-password" />
      <Field label="New password" hint={PASSWORD_HINT} type="password" value={newPassword} onChange={setNew} error={error?.fields.newPassword} autoComplete="new-password" />
      <Field label="New password again" type="password" value={repeated} onChange={setRepeated} error={mismatch ? 'The two passwords are different.' : undefined} autoComplete="new-password" />
      <button className="primary" disabled={busy}>
        Change password
      </button>
    </Form>
  )
}
