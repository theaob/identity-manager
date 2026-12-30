import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import { api, type MySession } from '../api'
import { useSession } from '../App'
import { Columns, ErrorNotice, Facts, formatTime, Loading, Muted, PageTitle, roleName, Section, useAction, useLoad, useMessage, useTitle } from '../ui'
import { PasswordForm } from './Entry'

export function AccountPage() {
  useTitle('My account')
  const { user, refresh } = useSession()
  const showMessage = useMessage()
  return (
    <>
      <PageTitle title="My account" />
      <Columns>
        <Section title="Details">
          <Facts
            items={[
              ['Full name', user.displayName],
              ['Username', user.username],
              ['Email address', user.email],
              ...(user.roles.length > 0 ? [['Roles', user.roles.map(roleName).join(', ')] as [string, string]] : []),
            ]}
          />
          <Muted>Ask an administrator if any of this is wrong.</Muted>
        </Section>
        <Section title="Password">
          <PasswordForm
            currentLabel="Current password"
            onDone={() => {
              showMessage('Your password is changed. You are signed out everywhere else.')
              void refresh()
            }}
          />
        </Section>
        <SessionsSection />
      </Columns>
    </>
  )
}

/** Turns what a browser says about itself into words, such as "Chrome on Windows". Order matters, because browsers name each other. */
export function deviceName(userAgent: string | null) {
  const match = (names: [RegExp, string][]) => names.find(([pattern]) => pattern.test(userAgent ?? ''))?.[1]
  const browser = match([[/Edg/, 'Edge'], [/OPR\//, 'Opera'], [/SamsungBrowser/, 'Samsung Internet'], [/Firefox|FxiOS/, 'Firefox'], [/Chrome|CriOS/, 'Chrome'], [/Safari/, 'Safari']])
  const system = match([[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'], [/Mac OS X/, 'Mac'], [/CrOS/, 'ChromeOS'], [/Linux/, 'Linux']])
  return `${browser ?? 'Unknown browser'}${system ? ` on ${system}` : ''}`
}

function SessionsSection() {
  const showMessage = useMessage()
  const { data, error, reload } = useLoad(() => api<MySession[]>('GET', '/me/sessions'), [])
  const { busy, error: failure, run } = useAction()
  const end = (path: string, message: string) =>
    run(async () => {
      await api('DELETE', path)
      showMessage(message)
      await reload()
    })
  return (
    <Section title="Where you are signed in">
      <ErrorNotice error={error ?? failure} />
      {!data && !error && <Loading />}
      {data && (
        <List disablePadding>
          {data.map((session) => {
            const device = deviceName(session.userAgent)
            return (
              <ListItem
                key={session.id}
                disableGutters
                divider
                secondaryAction={
                  session.current ? (
                    <Chip label="This one" size="small" color="success" variant="outlined" />
                  ) : (
                    <Button size="small" disabled={busy} aria-label={`Sign out ${device}`} onClick={() => end(`/me/sessions/${session.id}`, 'Session ended.')}>
                      Sign out
                    </Button>
                  )
                }
              >
                <ListItemText primary={device} secondary={`${session.ip} · last used ${formatTime(session.lastUsedAt)}`} sx={{ pr: 6 }} />
              </ListItem>
            )
          })}
        </List>
      )}
      {data && data.length > 1 && (
        <Box>
          <Button variant="outlined" loading={busy} onClick={() => end('/me/sessions', 'You are signed out everywhere else.')}>
            Sign out everywhere else
          </Button>
        </Box>
      )}
      <Muted>Do you see one you do not recognise? Sign it out and change your password.</Muted>
    </Section>
  )
}
