import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import Divider from '@mui/material/Divider'
import Link from '@mui/material/Link'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { useId, useState, type ReactNode } from 'react'
import { encode } from 'uqr'
import { api, ApiError, type FactorAdded, type Passkey, type Security, type SessionView, type Settings } from '../api'
import { useSession } from '../App'
import { createPasskey, getPasskey, passkeysWork } from '../passkeys'
import { ConfirmDialog, CopyBox, deviceName, ErrorNotice, Field, Form, FormDialog, formatTime, Muted, PasswordField, Section, useAction, useLoad, useMessage, useTitle } from '../ui'
import { EntryLayout } from './Entry'

type Added = (result: FactorAdded) => void
type AppKey = { key: string; uri: string }
const CODE = { htmlInput: { inputMode: 'numeric', autoComplete: 'one-time-code', maxLength: 7 } } as const

const addPasskey = async (name: string) => {
  const credential = await createPasskey(await api('POST', '/me/passkeys/options'))
  return api<FactorAdded>('POST', '/me/passkeys', { name, credential })
}

/** Asks an administrator for a second factor before anything else. */
export function SecondFactorPage({ settings, onDone, onSignOut }: { settings: Settings; onDone: (view: SessionView) => void; onSignOut: () => void }) {
  useTitle('Protect your account')
  const [step, setStep] = useState<AppKey>()
  const [added, setAdded] = useState<FactorAdded>()
  const { busy, error, run } = useAction()
  // The server allows this only shortly after signing in, so a page left open for long needs a new sign-in.
  const expired = error?.code === 'confirm_required'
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
  if (step) {
    return (
      <EntryLayout title="Authenticator app">
        <AppForm setup={step} confirm="Continue" onAdded={setAdded} />
        <Button onClick={() => setStep(undefined)}>Back</Button>
      </EntryLayout>
    )
  }
  return (
    <EntryLayout title="Protect your account">
      <Typography variant="body2">Administrators sign in with a second factor, so that a stolen password is not enough. Choose one:</Typography>
      {expired ? <Alert severity="info">You signed in a while ago. Sign out and in again to continue.</Alert> : <ErrorNotice error={error} />}
      {passkeysWork(settings) && (
        <Choice text="This device confirms that it is you, with your fingerprint, face or PIN. You can then also sign in without a password.">
          <Button variant="contained" loading={busy} onClick={() => run(async () => setAdded(await addPasskey(deviceName(navigator.userAgent))))}>
            Use a passkey
          </Button>
        </Choice>
      )}
      <Choice text="An app on your phone, such as Google Authenticator or Microsoft Authenticator, shows a new code every 30 seconds.">
        <Button variant={passkeysWork(settings) ? 'outlined' : 'contained'} disabled={busy} onClick={() => run(async () => setStep(await api('POST', '/me/app/start')))}>
          Use an authenticator app
        </Button>
      </Choice>
      <Button onClick={onSignOut}>Sign out</Button>
    </EntryLayout>
  )
}

function Choice({ text, children }: { text: string; children: ReactNode }) {
  return (
    <Stack sx={{ gap: 1 }}>
      {children}
      <Muted>{text}</Muted>
    </Stack>
  )
}

/** Shows the key as a QR code and asks for the first code, which proves that the app has it. */
function AppForm({ setup, confirm, onAdded }: { setup: AppKey; confirm: string; onAdded: Added }) {
  const [code, setCode] = useState('')
  const [manual, setManual] = useState(false)
  const { busy, error, run } = useAction()
  return (
    <Form onSubmit={() => run(async () => onAdded(await api('POST', '/me/app', { code })))}>
      <Typography variant="body2">Scan this with your authenticator app. Then enter the code it shows.</Typography>
      <QrCode text={setup.uri} />
      {manual ? (
        <>
          <Muted>Enter this key in the app as a time-based account, or <Link href={setup.uri}>open it on this device</Link>.</Muted>
          <CopyBox text={setup.key.match(/.{1,4}/g)!.join(' ')} />
        </>
      ) : (
        <Button size="small" onClick={() => setManual(true)} sx={{ alignSelf: 'center' }}>
          I cannot scan it
        </Button>
      )}
      <ErrorNotice error={error} />
      <Field label="Code" value={code} onChange={setCode} error={error?.fields.code} slotProps={CODE} />
      <Button type="submit" variant="contained" loading={busy}>
        {confirm}
      </Button>
    </Form>
  )
}

function QrCode({ text }: { text: string }) {
  const { data, size } = encode(text, { border: 2 })
  const path = data.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : ''))).join('')
  return (
    <Box component="svg" role="img" aria-label="QR code for the authenticator app" viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges" sx={{ width: 200, alignSelf: 'center', bgcolor: '#fff', borderRadius: 1 }}>
      <path d={path} fill="#000" />
    </Box>
  )
}

export function CodesText({ codes }: { codes: string[] }) {
  return (
    <>
      <Typography variant="body2">
        If you lose your phone or passkey, sign in with your password and one of these codes instead. If you have no password, get a password link first. Each code works once. Print them or keep them in a password manager. They are not shown again.
      </Typography>
      <CopyBox text={codes.join('\n')} />
    </>
  )
}

/** Closes only with its button, because the codes cannot be shown again. */
function CodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const id = useId()
  return (
    <Dialog open aria-labelledby={id} maxWidth="xs" fullWidth>
      <DialogTitle id={id}>Save your recovery codes</DialogTitle>
      <DialogContent>
        <Stack sx={{ gap: 2 }}>
          <CodesText codes={codes} />
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5 }}>
        <Button variant="contained" onClick={onClose}>
          I have saved them
        </Button>
      </DialogActions>
    </Dialog>
  )
}

export type Guard = <T>(action: () => Promise<T>) => Promise<T>

/** Runs actions the server only allows shortly after someone proved who they are. If needed, it asks and then tries again. */
export function useProof(security?: Security): [Guard, ReactNode] {
  const [waiting, setWaiting] = useState<{ resolve: () => void; reject: (e: ApiError) => void }>()
  const guard: Guard = async (action) => {
    try {
      return await action()
    } catch (e) {
      if ((e as ApiError).code !== 'confirm_required') throw e
      await new Promise<void>((resolve, reject) => setWaiting({ resolve, reject }))
      return action()
    }
  }
  const settle = (then: () => void) => {
    setWaiting(undefined)
    then()
  }
  const dialog = waiting && security && (
    <ProofDialog
      security={security}
      onDone={() => settle(waiting.resolve)}
      onClose={() => settle(() => waiting.reject(new ApiError(0, 'dismissed', '')))}
    />
  )
  return [guard, dialog]
}

function ProofDialog({ security, onDone, onClose }: { security: Security; onDone: () => void; onClose: () => void }) {
  const { settings } = useSession()
  const [password, setPassword] = useState('')
  const { busy, error, run } = useAction()
  const withPasskey = async () => {
    const credential = await getPasskey(await api('POST', '/session/passkey/options'))
    await api('POST', '/me/confirm/passkey', { credential })
    onDone()
  }
  const withPassword = async () => {
    await api('POST', '/me/confirm/password', { password })
    onDone()
  }
  const passkey = security.passkeys.length > 0 && passkeysWork(settings)
  return (
    <FormDialog title="Is it you?" confirm={security.hasPassword ? 'Continue' : 'Use your passkey'} busy={busy} onClose={onClose} onSubmit={() => run(security.hasPassword ? withPassword : withPasskey)}>
      <Muted>You signed in a while ago. {security.hasPassword ? 'Enter your password' : 'Use your passkey'} to continue.</Muted>
      <ErrorNotice error={error} />
      {security.hasPassword && <PasswordField label="Password" value={password} onChange={setPassword} error={error?.fields.password} autoComplete="current-password" autoFocus />}
      {security.hasPassword && passkey && (
        <Button disabled={busy} onClick={() => run(withPasskey)}>
          Use a passkey instead
        </Button>
      )}
    </FormDialog>
  )
}

/** The second factors on the My account page. */
export function SecondFactorSection({ security, reload }: { security: Security; reload: () => Promise<void> }) {
  const { settings, refresh } = useSession()
  const showMessage = useMessage()
  const [guard, proof] = useProof(security)
  const { busy, error, run } = useAction()
  const [appKey, setAppKey] = useState<AppKey>()
  const [codes, setCodes] = useState<string[]>()
  const [naming, setNaming] = useState(false)
  const [removing, setRemoving] = useState<Passkey | 'app'>()
  const works = passkeysWork(settings)

  const changed = async (message: string) => {
    showMessage(message)
    await Promise.all([reload(), refresh()])
  }
  const added = async (result: FactorAdded, message: string) => {
    setAppKey(undefined)
    setNaming(false)
    if (result.recoveryCodes) setCodes(result.recoveryCodes)
    await changed(message)
  }
  const remove = async () => {
    await guard(() => api('DELETE', removing === 'app' ? '/me/app' : `/me/passkeys/${removing!.id}`))
    await changed(removing === 'app' ? 'Authenticator app removed.' : 'Passkey removed.')
  }
  return (
    <Section title="Second factor">
      <ErrorNotice error={error} />
      <Typography variant="h3">Passkeys</Typography>
      {security.passkeys.length === 0 && <Muted>Sign in with your fingerprint, face or PIN instead of a password.</Muted>}
      {security.passkeys.length > 0 && (
        <List disablePadding>
          {security.passkeys.map((passkey) => (
            <ListItem
              key={passkey.id}
              disableGutters
              secondaryAction={
                <Button size="small" aria-label={`Remove ${passkey.name}`} onClick={() => setRemoving(passkey)}>
                  Remove
                </Button>
              }
            >
              <ListItemText primary={passkey.name} secondary={passkey.lastUsedAt ? `Last used ${formatTime(passkey.lastUsedAt)}` : `Added ${formatTime(passkey.createdAt)}`} sx={{ pr: 6, overflowWrap: 'anywhere' }} />
            </ListItem>
          ))}
        </List>
      )}
      {works ? (
        <Button variant="outlined" disabled={busy} onClick={() => setNaming(true)} sx={{ alignSelf: 'start' }}>
          Add a passkey
        </Button>
      ) : (
        <Muted>{settings.passkeyOrigin ? `Passkeys only work when you open this page at ${settings.passkeyOrigin}.` : 'Passkeys need HTTPS and a server name. Ask an administrator to set them up.'}</Muted>
      )}

      <Divider />
      <Typography variant="h3">Authenticator app</Typography>
      <Muted>{security.appAddedAt ? `Added ${formatTime(security.appAddedAt)}` : 'Codes from an app on your phone, in addition to your password.'}</Muted>
      <Stack sx={{ flexDirection: 'row', flexWrap: 'wrap', gap: 1 }}>
        <Button variant="outlined" disabled={busy} onClick={() => run(async () => setAppKey(await guard(() => api('POST', '/me/app/start'))))}>
          {security.appAddedAt ? 'Move to another phone' : 'Set up an app'}
        </Button>
        {security.appAddedAt && <Button onClick={() => setRemoving('app')}>Remove app</Button>}
      </Stack>

      {(security.appAddedAt || security.passkeys.length > 0) && (
        <>
          <Divider />
          <Typography variant="h3">Recovery codes</Typography>
          {security.recoveryCodesLeft <= 3 ? <Alert severity="warning">Only {security.recoveryCodesLeft} left. Make new ones.</Alert> : <Muted>{security.recoveryCodesLeft} of 10 left</Muted>}
          <Button
            variant="outlined"
            disabled={busy}
            sx={{ alignSelf: 'start' }}
            onClick={() =>
              run(async () => {
                await added(await guard(() => api<FactorAdded>('POST', '/me/recovery-codes')), 'The earlier codes stopped working. You are signed out everywhere else.')
              })
            }
          >
            Make new codes
          </Button>
        </>
      )}

      {naming && <NewPasskeyDialog onClose={() => setNaming(false)} create={(name) => guard(() => addPasskey(name)).then((result) => added(result, 'Passkey added.'))} />}
      {appKey && (
        <Dialog open onClose={() => setAppKey(undefined)} maxWidth="xs" fullWidth aria-label="Authenticator app">
          <DialogTitle>Authenticator app</DialogTitle>
          <DialogContent>
            <AppForm setup={appKey} confirm="Turn on" onAdded={(result) => void added(result, 'Your authenticator app is set up.')} />
          </DialogContent>
          <DialogActions sx={{ px: 3, pb: 2.5 }}>
            <Button onClick={() => setAppKey(undefined)}>Cancel</Button>
          </DialogActions>
        </Dialog>
      )}
      {removing && (
        <ConfirmDialog title={removing === 'app' ? 'Remove the authenticator app?' : `Remove ${removing.name}?`} confirm="Remove" danger onClose={() => setRemoving(undefined)} action={remove}>
          You cannot sign in with it any more, and you are signed out everywhere else.
        </ConfirmDialog>
      )}
      {codes && <CodesDialog codes={codes} onClose={() => setCodes(undefined)} />}
      {proof}
    </Section>
  )
}

function NewPasskeyDialog({ create, onClose }: { create: (name: string) => Promise<void>; onClose: () => void }) {
  const [name, setName] = useState(() => deviceName(navigator.userAgent))
  const { busy, error, run } = useAction()
  return (
    <FormDialog title="Add a passkey" confirm="Continue" busy={busy} onClose={onClose} onSubmit={() => run(() => create(name))}>
      <Muted>Your browser asks next where to keep the passkey: on this device, on your phone or on a security key.</Muted>
      <ErrorNotice error={error} />
      <Field label="Name" hint="To tell your passkeys apart." value={name} onChange={setName} error={error?.fields.name} />
    </FormDialog>
  )
}

/** The section and what it needs, loaded together with the password form. */
export const useSecurity = () => useLoad(() => api<Security>('GET', '/me/security'), [])
