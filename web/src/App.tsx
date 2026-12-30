import AccountCircleIcon from '@mui/icons-material/AccountCircle'
import GroupsIcon from '@mui/icons-material/Groups'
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
import { AuditLogPage } from './pages/Audit'
import { EntryLayout, LinkPage, NewPasswordPage, SecondStepPage, SetupPage, SignInPage } from './pages/Entry'
import { GroupPage, GroupsPage } from './pages/Groups'
import { SecondFactorPage } from './pages/Security'
import { UserPage, UsersPage } from './pages/Users'
import { Loading } from './ui'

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
  const [settings, setSettings] = useState<Settings>({ mail: false, passkeyOrigin: null })
  const { pathname } = useLocation()
  const navigate = useNavigate()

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
          enter(view)
          leave()
        }}
        onLeave={leave}
      />
    )
  }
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
      return <SetupPage onDone={enter} />
    case 'signed-out':
      return <SignInPage settings={settings} onDone={enter} />
    case 'second-factor':
      return <SecondStepPage choice={state.choice} settings={settings} onDone={enter} onCancel={signOut} />
    case 'signed-in':
      if (state.user.mustChangePassword) return <NewPasswordPage user={state.user} onDone={enter} onSignOut={signOut} />
      if (state.user.mustAddSecondFactor) return <SecondFactorPage settings={settings} onDone={enter} onSignOut={signOut} />
      return (
        <SessionContext value={{ user: state.user, can: (p) => state.user.permissions.includes(p), settings, refresh }}>
          <Console />
        </SessionContext>
      )
  }
}

const DRAWER_WIDTH = 232

function Console() {
  const { can } = useSession()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const pages: [string, string, ReactNode][] = []
  if (can('READ_DIRECTORY')) pages.push(['/users', 'Users', <PersonIcon />], ['/groups', 'Groups', <GroupsIcon />])
  if (can('READ_AUDIT')) pages.push(['/audit', 'Audit log', <HistoryIcon />])
  // People without a role only have their own account, which is in the menu at the top.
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
        </>
      )}
      {can('READ_AUDIT') && <Route path="/audit" element={<AuditLogPage />} />}
      <Route path="/account" element={<AccountPage />} />
      <Route path="*" element={<Navigate to={can('READ_DIRECTORY') ? '/users' : '/account'} replace />} />
    </Routes>
  )
}
