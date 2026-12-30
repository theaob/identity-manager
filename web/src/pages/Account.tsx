import { useSession } from '../App'
import { Columns, Facts, Muted, PageTitle, roleName, Section, useMessage, useTitle } from '../ui'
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
      </Columns>
    </>
  )
}
