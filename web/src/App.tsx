import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { Navigate, NavLink, Route, Routes, useNavigate } from 'react-router'
import { api, ApiError, setSessionListener, type CurrentUser, type Permission } from './api'
import { AccountPage } from './pages/Account'
import { AuditLogPage } from './pages/Audit'
import { NewPasswordPage, SetupPage, SignInPage } from './pages/Entry'
import { GroupPage, GroupsPage } from './pages/Groups'
import { UserPage, UsersPage } from './pages/Users'
import { Loading, Notice } from './ui'

interface Session {
  user: CurrentUser
  can: (permission: Permission) => boolean
  refresh: () => Promise<void>
}
const SessionContext = createContext<Session | null>(null)
export const useSession = () => useContext(SessionContext)!

type State = { step: 'loading' | 'setup' | 'signed-out' } | { step: 'failed'; error: ApiError } | { step: 'signed-in'; user: CurrentUser }

export function App() {
  const [state, setState] = useState<State>({ step: 'loading' })

  const enter = useCallback((user: CurrentUser) => setState({ step: 'signed-in', user }), [])
  const refresh = useCallback(async () => {
    try {
      const { user } = await api<{ user: CurrentUser | null }>('GET', '/session')
      if (user) return enter(user)
      const { required } = await api<{ required: boolean }>('GET', '/setup')
      setState({ step: required ? 'setup' : 'signed-out' })
    } catch (e) {
      setState({ step: 'failed', error: e as ApiError })
    }
  }, [enter])

  useEffect(() => {
    setSessionListener(() => void refresh())
    void refresh()
  }, [refresh])

  switch (state.step) {
    case 'loading':
      return <Loading />
    case 'failed':
      return (
        <main className="entry">
          <Notice>{state.error.message}</Notice>
          <button onClick={() => void refresh()}>Try again</button>
        </main>
      )
    case 'setup':
      return <SetupPage onDone={enter} />
    case 'signed-out':
      return <SignInPage onDone={enter} />
    case 'signed-in':
      if (state.user.mustChangePassword) return <NewPasswordPage user={state.user} onDone={enter} onSignOut={refresh} />
      return (
        <SessionContext value={{ user: state.user, can: (p) => state.user.permissions.includes(p), refresh }}>
          <Console />
        </SessionContext>
      )
  }
}

function Console() {
  const { user, can, refresh } = useSession()
  const navigate = useNavigate()
  const signOut = async () => {
    await api('DELETE', '/session').catch(() => {})
    navigate('/')
    await refresh()
  }
  const home = can('READ_DIRECTORY') ? '/users' : '/account'
  return (
    <div className="console">
      <header>
        <p className="product">Identity manager</p>
        <nav aria-label="Main">
          {can('READ_DIRECTORY') && <NavLink to="/users">Users</NavLink>}
          {can('READ_DIRECTORY') && <NavLink to="/groups">Groups</NavLink>}
          {can('READ_AUDIT') && <NavLink to="/audit">Audit log</NavLink>}
          <NavLink to="/account">My account</NavLink>
        </nav>
        <div className="who">
          <span title={user.username}>{user.displayName}</span>
          <button className="quiet" onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>
      <main>
        <Routes>
          {can('READ_DIRECTORY') && (
            <>
              <Route path="/users" element={<UsersPage />} />
              <Route path="/users/:id" element={<UserPage />} />
              <Route path="/groups" element={<GroupsPage />} />
              <Route path="/groups/:id" element={<GroupPage />} />
            </>
          )}
          {can('READ_AUDIT') && <Route path="/audit" element={<AuditLogPage />} />}
          <Route path="/account" element={<AccountPage />} />
          <Route path="*" element={<Navigate to={home} replace />} />
        </Routes>
      </main>
    </div>
  )
}
