import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemText from '@mui/material/ListItemText'
import Stack from '@mui/material/Stack'
import { useState } from 'react'
import { api, type MySession } from '../api'
import { useSession } from '../App'
import { Columns, deviceName, ErrorNotice, Facts, formatTime, Loading, Muted, PageTitle, roleName, Section, useAction, useLoad, useMessage, useTitle } from '../ui'
import { PasswordForm } from './Entry'
import { SecondFactorSection, useProof, useSecurity } from './Security'

export function AccountPage() {
  useTitle('My account')
  const { user, refresh } = useSession()
  const showMessage = useMessage()
  const { data: security, error, reload } = useSecurity()
  // Changes to passwords and second factors end the other sessions, so the list has to load again.
  const [changes, setChanges] = useState(0)
  const [guard, proof] = useProof(security)
  const changed = async () => {
    setChanges((n) => n + 1)
    await reload()
  }
  return (
    <>
      <PageTitle title="My account" />
      <ErrorNotice error={error} />
      <Columns>
        <Stack sx={{ gap: 2.5, alignContent: 'start' }}>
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
          <SessionsSection key={changes} />
        </Stack>
        {!security && !error && <Loading />}
        {security && (
          <Section title="Password">
            {!security.hasPassword && <Muted>You sign in with a passkey only. You can add a password as another way.</Muted>}
            <PasswordForm
              guard={guard}
              currentLabel={security.hasPassword ? 'Current password' : undefined}
              onDone={() => {
                showMessage('Your password is changed. You are signed out everywhere else.')
                void Promise.all([refresh(), changed()])
              }}
            />
          </Section>
        )}
        {proof}
        {security && <SecondFactorSection security={security} reload={changed} />}
      </Columns>
    </>
  )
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
                <ListItemText primary={device} secondary={`${session.ip ? `${session.ip} · ` : ''}last used ${formatTime(session.lastUsedAt)}`} sx={{ pr: 6 }} />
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
