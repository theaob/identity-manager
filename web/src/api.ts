export type Role = 'OWNER' | 'USER_ADMIN' | 'APP_ADMIN' | 'AUDITOR'
export type Permission = 'READ_DIRECTORY' | 'MANAGE_USERS' | 'MANAGE_ROLES' | 'READ_AUDIT'
export type Status = 'ACTIVE' | 'DISABLED'

export interface CurrentUser {
  id: string
  username: string
  email: string
  displayName: string
  roles: Role[]
  permissions: Permission[]
  mustChangePassword: boolean
}
export interface User {
  id: string
  username: string
  email: string
  displayName: string
  status: Status
  roles: Role[]
  /** Still has to choose a password. */
  waiting: boolean
  lastSignInAt: string | null
  createdAt: string
}
export interface GroupSummary {
  id: string
  name: string
  description: string
  userCount: number
  childCount: number
  parents: GroupRef[]
}
export interface GroupRef {
  id: string
  name: string
}
export interface GroupDetail {
  group: GroupSummary
  users: { id: string; username: string; displayName: string; status: Status }[]
  children: GroupRef[]
}
export interface UserGroup extends GroupRef {
  direct: boolean
}
export interface AuditEvent {
  id: number
  at: string
  action: string
  succeeded: boolean
  actorId: string | null
  actorName: string | null
  targetType: 'user' | 'group' | null
  targetId: string | null
  targetName: string | null
  ip: string | null
  details: Record<string, unknown>
}
export interface AuditPage {
  items: AuditEvent[]
  nextBefore: number | null
}
export type LinkPurpose = 'INVITATION' | 'RESET' | 'RECOVERY'
export interface LinkDelivery {
  purpose: LinkPurpose
  expiresAt: string
  /** Only set when the administrator has to pass the link on. */
  token: string | null
  emailedTo: string | null
  mailFailed: boolean
}
export interface UserWithLink {
  user: User
  link: LinkDelivery
}
export interface MySession {
  id: string
  current: boolean
  signedInAt: string
  lastUsedAt: string
  ip: string | null
  userAgent: string | null
}
export interface Settings {
  mail: boolean
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly fields: Record<string, string> = {},
  ) {
    super(message)
  }
}

/** Called when the server says the session is over, or that a new password is needed first. */
let onSessionChange = () => {}
export function setSessionListener(listener: () => void) {
  onSessionChange = listener
}

function csrfToken() {
  const cookie = document.cookie.split('; ').find((c) => c.startsWith('XSRF-TOKEN='))
  return cookie ? decodeURIComponent(cookie.slice('XSRF-TOKEN='.length)) : ''
}

export async function api<T = void>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: {
        Accept: 'application/json',
        ...(body !== undefined && { 'Content-Type': 'application/json' }),
        ...(method !== 'GET' && { 'X-XSRF-TOKEN': csrfToken() }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'offline', 'The server cannot be reached. Check your connection and try again.')
  }
  if (response.status === 204) return undefined as T
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    if (data?.code === 'signed_out' || data?.code === 'password_change_required') onSessionChange()
    throw new ApiError(response.status, data?.code ?? 'unknown', data?.message ?? 'Something went wrong on the server.', data?.fields)
  }
  return data as T
}
