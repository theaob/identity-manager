import { useState } from 'react'
import { useSession } from '../App'
import { Notice, roleName, useTitle } from '../ui'
import { PasswordForm } from './Entry'

export function AccountPage() {
  useTitle('My account')
  const { user, refresh } = useSession()
  const [changed, setChanged] = useState(false)
  return (
    <>
      <h1>My account</h1>
      <section>
        <h2>Details</h2>
        <dl>
          <dt>Name</dt>
          <dd>{user.displayName}</dd>
          <dt>Username</dt>
          <dd>{user.username}</dd>
          <dt>Email address</dt>
          <dd>{user.email}</dd>
          {user.roles.length > 0 && (
            <>
              <dt>Roles</dt>
              <dd>{user.roles.map(roleName).join(', ')}</dd>
            </>
          )}
        </dl>
        <p className="muted">Ask an administrator if any of this is wrong.</p>
      </section>
      <section className="narrow">
        <h2>Password</h2>
        {changed && <Notice kind="success">Your password is changed. You are signed out everywhere else.</Notice>}
        <PasswordForm
          currentLabel="Current password"
          onDone={() => {
            setChanged(true)
            void refresh()
          }}
        />
      </section>
    </>
  )
}
