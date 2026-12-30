import AccountCircleIcon from '@mui/icons-material/AccountCircle'
import GroupsIcon from '@mui/icons-material/Groups'
import AppsIcon from '@mui/icons-material/Apps'
import HistoryIcon from '@mui/icons-material/History'
import LogoutIcon from '@mui/icons-material/Logout'
import MenuIcon from '@mui/icons-material/Menu'
import PersonIcon from '@mui/icons-material/Person'
import Alert from '@mui/material/Alert'
import AppBar from '@mui/material/AppBar'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Divider from '@mui/material/Divider'
import Drawer from '@mui/material/Drawer'
import IconButton from '@mui/material/IconButton'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Menu from '@mui/material/Menu'
import MenuItem from '@mui/material/MenuItem'
import Toolbar from '@mui/material/Toolbar'
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { Link as RouterLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router'
import { api, ApiError, setSessionListener, type CurrentUser, type Permission, type SessionView, type Settings } from './api'
import { Brand } from './Brand'
import { AccountPage } from './pages/Account'
import { ApplicationPage, ApplicationsPage, CannotOpenPage, MyApplicationsPage, SignOutPage } from './pages/Applications'
import { AuditLogPage } from './pages/Audit'
import { EntryLayout, LinkPage, NewPasswordPage, SecondStepPage, SetupPage, SignInPage } from './pages/Entry'
import { GroupPage, GroupsPage } from './pages/Groups'
import { SecondFactorPage } from './pages/Security'
import { UserPage, UsersPage } from './pages/Users'
import { Loading, useLoad } from './ui'

interface Session {
  user: CurrentUser
  can: (permission: Permission) => boolean
  settings: Settings
  refresh: () => Promise<void>
}
const SessionContext = createContext<Session | null>(null)
export const useSession = () => useContext(SessionContext)!

type State = { step: 'loading' | 'setup' | 'signed-out' } | { step: 'second-factor'; choice: NonNullable<SessionView['secondFactor']> } | { step: 'failed'; error: ApiError } | { step: 'signed-in'; user: CurrentUser }

export function App() {
  const [state, setState] = useState<State>({ step: 'loading' })
  const [settings, setSettings] = useState<Settings>({ mail: false, passkeyOrigin: null, origin: '' })
  const { pathname, search } = useLocation()
  const navigate = useNavigate()
  const waiting = useWaitingApplication(pathname, search)
  const [justSignedIn, setJustSignedIn] = useState(false)

  const enter = useCallback(({ user, secondFactor }: SessionView) => {
    setState(user ? { step: 'signed-in', user } : secondFactor ? { step: 'second-factor', choice: secondFactor } : { step: 'signed-out' })
  }, [])
  const refresh = useCallback(async () => {
    try {
      const [view, settings] = await Promise.all([api<SessionView>('GET', '/session'), api<Settings>('GET', '/settings')])
      setSettings(settings)
      if (view.user || view.secondFactor) return enter(view)
      const { required } = await api<{ required: boolean }>('GET', '/setup')
      setState({ step: required ? 'setup' : 'signed-out' })
    } catch (e) {
      setState({ step: 'failed', error: e as ApiError })
    }
  }, [enter])

  const done = (view: SessionView) => {
    setJustSignedIn(true)
    enter(view)
  }

  const signOut = useCallback(() => void api('DELETE', '/session').then(refresh, refresh), [refresh])

  useEffect(() => {
    setSessionListener(() => void refresh())
    void refresh()
  }, [refresh])

  // One-time links work for everyone, also in a browser where someone is signed in.
  if (pathname === '/link' && !['loading', 'failed', 'setup'].includes(state.step)) {
    const leave = () => void navigate('/', { replace: true })
    return (
      <LinkPage
        settings={settings}
        onDone={(view) => {
          done(view)
          leave()
        }}
        onLeave={leave}
      />
    )
  }
  const signIn = <SignInPage settings={settings} application={waiting?.name} again={waiting?.again && state.step === 'signed-in'} onDone={done} />
  if (pathname === '/cannot-open') return <CannotOpenPage user={state.step === 'signed-in' ? state.user : undefined} onSignOut={signOut} />
  switch (state.step) {
    case 'loading':
      return <Loading />
    case 'failed':
      return (
        <EntryLayout title="Not available">
          <Alert severity="error">{state.error.message}</Alert>
          <Button variant="contained" onClick={() => void refresh()}>
            Try again
          </Button>
        </EntryLayout>
      )
    case 'setup':
      return <SetupPage onDone={done} />
    case 'signed-out':
      return pathname === '/sign-out' ? <SignOutPage /> : signIn
    case 'second-factor':
      return <SecondStepPage choice={state.choice} settings={settings} onDone={done} onCancel={signOut} />
    case 'signed-in':
      if (state.user.mustChangePassword) return <NewPasswordPage user={state.user} onDone={done} onSignOut={signOut} />
      if (state.user.mustAddSecondFactor) return <SecondFactorPage settings={settings} onDone={done} onSignOut={signOut} />
      if (pathname === '/sign-out') return <SignOutPage user={state.user} onSignOut={signOut} />
      if (waiting) return waiting.again && !justSignedIn ? signIn : <Continue to={waiting.next} />
      return (
        <SessionContext value={{ user: state.user, can: (p) => state.user.permissions.includes(p), settings, refresh }}>
          <Console />
        </SessionContext>
      )
  }
}

/** Another application sent the person here to sign in. `next` leads back to it. */
function useWaitingApplication(pathname: string, search: string) {
  const query = new URLSearchParams(search)
  const next = query.get('next') ?? ''
  // Nothing else may use this page to send people somewhere.
  const valid = pathname === '/sign-in' && next.startsWith('/oauth2/authorize?')
  const clientId = valid ? new URLSearchParams(next.slice(next.indexOf('?'))).get('client_id') : null
  const { data } = useLoad(async () => (clientId ? api<{ name: string | null }>('GET', `/session/application?${new URLSearchParams({ clientId })}`) : null), [clientId])
  return valid ? { next, again: query.has('again'), name: data?.name ?? undefined } : undefined
}

/** The server decides where the way goes on from here, so this leaves the web interface. */
function Continue({ to }: { to: string }) {
  useEffect(() => window.location.replace(to), [to])
  return <Loading />
}

const DRAWER_WIDTH = 232

function Console() {
  const { can } = useSession()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const pages: [string, string, ReactNode][] = []
  if (can('READ_DIRECTORY')) pages.push(['/users', 'Users', <PersonIcon />], ['/groups', 'Groups', <GroupsIcon />], ['/applications', 'Applications', <AppsIcon />])
  if (can('READ_AUDIT')) pages.push(['/audit', 'Audit log', <HistoryIcon />])
  // People without a role only have their own pages, which are in the menu at the top.
  const hasPages = pages.length > 0
  const navigation = <Navigation pages={pages} onChoose={() => setDrawerOpen(false)} />
  const paper = { sx: { width: DRAWER_WIDTH, boxSizing: 'border-box' } }
  return (
    <Box sx={{ display: 'flex' }}>
      <AppBar color="inherit" elevation={0} sx={{ zIndex: 'drawer', borderBottom: 1, borderColor: 'divider' }}>
        <Toolbar sx={{ gap: 1 }}>
          {hasPages && (
            <IconButton edge="start" aria-label="Open navigation" onClick={() => setDrawerOpen(true)} sx={{ display: { md: 'none' } }}>
              <MenuIcon />
            </IconButton>
          )}
          <Box sx={{ flexGrow: 1 }}>
            <Brand />
          </Box>
          <AccountMenu />
        </Toolbar>
      </AppBar>
      {hasPages && (
        <>
          <Drawer variant="temporary" open={drawerOpen} onClose={() => setDrawerOpen(false)} slotProps={{ paper }} sx={{ display: { md: 'none' } }}>
            <Toolbar>
              <Brand />
            </Toolbar>
            {navigation}
          </Drawer>
          <Drawer variant="permanent" slotProps={{ paper }} sx={{ width: DRAWER_WIDTH, flexShrink: 0, display: { xs: 'none', md: 'block' }, '& .MuiDrawer-paper': { zIndex: 1 } }}>
            <Toolbar />
            {navigation}
          </Drawer>
        </>
      )}
      <Box component="main" sx={{ flexGrow: 1, minWidth: 0 }}>
        <Toolbar />
        <Box sx={{ maxWidth: 1240, p: { xs: 2, sm: 4 }, display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 2.5 }}>
          <Pages />
        </Box>
      </Box>
    </Box>
  )
}

function Navigation({ pages, onChoose }: { pages: [string, string, ReactNode][]; onChoose: () => void }) {
  const { pathname } = useLocation()
  return (
    <Box component="nav" aria-label="Main" sx={{ p: 1 }}>
      <List disablePadding>
        {pages.map(([path, name, icon]) => {
          const selected = pathname.startsWith(path)
          return (
            <ListItem key={path} disablePadding sx={{ mb: 0.5 }}>
              <ListItemButton component={RouterLink} to={path} selected={selected} aria-current={selected ? 'page' : undefined} onClick={onChoose} sx={{ borderRadius: 1 }}>
                <ListItemIcon sx={{ color: selected ? 'primary.main' : undefined }}>{icon}</ListItemIcon>
                <ListItemText primary={name} slotProps={{ primary: { sx: { fontWeight: selected ? 600 : 400 } } }} />
              </ListItemButton>
            </ListItem>
          )
        })}
      </List>
    </Box>
  )
}

function AccountMenu() {
  const { user, refresh } = useSession()
  const navigate = useNavigate()
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const signOut = async () => {
    await api('DELETE', '/session').catch(() => {})
    navigate('/')
    await refresh()
  }
  return (
    <>
      <Button
        color="inherit"
        startIcon={<AccountCircleIcon />}
        aria-haspopup="menu"
        aria-expanded={!!anchor}
        onClick={(e) => setAnchor(e.currentTarget)}
        sx={{ maxWidth: '55vw' }}
      >
        <Box component="span" sx={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {user.displayName}
        </Box>
      </Button>
      <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)} anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }} transformOrigin={{ vertical: 'top', horizontal: 'right' }}>
        <MenuItem component={RouterLink} to="/my-applications" onClick={() => setAnchor(null)}>
          <ListItemIcon>
            <AppsIcon fontSize="small" />
          </ListItemIcon>
          My applications
        </MenuItem>
        <MenuItem component={RouterLink} to="/account" onClick={() => setAnchor(null)}>
          <ListItemIcon>
            <PersonIcon fontSize="small" />
          </ListItemIcon>
          My account
        </MenuItem>
        <Divider />
        <MenuItem onClick={signOut}>
          <ListItemIcon>
            <LogoutIcon fontSize="small" />
          </ListItemIcon>
          Sign out
        </MenuItem>
      </Menu>
    </>
  )
}

function Pages() {
  const { can } = useSession()
  return (
    <Routes>
      {can('READ_DIRECTORY') && (
        <>
          <Route path="/users" element={<UsersPage />} />
          <Route path="/users/:id" element={<UserPage />} />
          <Route path="/groups" element={<GroupsPage />} />
          <Route path="/groups/:id" element={<GroupPage />} />
          <Route path="/applications" element={<ApplicationsPage />} />
          <Route path="/applications/:id" element={<ApplicationPage />} />
        </>
      )}
      {can('READ_AUDIT') && <Route path="/audit" element={<AuditLogPage />} />}
      <Route path="/my-applications" element={<MyApplicationsPage />} />
      <Route path="/account" element={<AccountPage />} />
      <Route path="*" element={<Navigate to={can('READ_DIRECTORY') ? '/users' : '/my-applications'} replace />} />
    </Routes>
  )
}
