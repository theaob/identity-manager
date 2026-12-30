import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type InputHTMLAttributes, type ReactNode } from 'react'
import { ApiError, type Role, type Status } from './api'

export const ROLES: { role: Role; name: string; description: string }[] = [
  { role: 'OWNER', name: 'Owner', description: 'Can do everything, including choosing other administrators.' },
  { role: 'USER_ADMIN', name: 'User administrator', description: 'Manages users and groups, except accounts that hold a role.' },
  { role: 'APP_ADMIN', name: 'Application administrator', description: 'Can view users and groups. Application settings arrive in a later version.' },
  { role: 'AUDITOR', name: 'Auditor', description: 'Can view users, groups and the audit log, but change nothing.' },
]
export const roleName = (role: Role) => ROLES.find((r) => r.role === role)!.name

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
export const formatTime = (value: string) => dateTime.format(new Date(value))

/** Loads data and offers a way to load it again. Answers that arrive late are ignored. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<ApiError>()
  const latest = useRef(0)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async () => {
    const ticket = ++latest.current
    try {
      const result = await load()
      if (ticket === latest.current) {
        setData(result)
        setError(undefined)
      }
    } catch (e) {
      if (ticket === latest.current) setError(e as ApiError)
    }
  }, deps)
  useEffect(() => {
    void reload()
    return () => void latest.current++
  }, [reload])
  return { data, error, reload }
}

/** Runs one action at a time and keeps its error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(undefined)
    try {
      await action()
      return true
    } catch (e) {
      setError(e as ApiError)
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run, clear: () => setError(undefined) }
}

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · Identity manager`
  }, [title])
}

export function Notice({ kind = 'error', children }: { kind?: 'error' | 'info' | 'success'; children: ReactNode }) {
  return (
    <div className={`notice ${kind}`} role={kind === 'error' ? 'alert' : 'status'}>
      {children}
    </div>
  )
}

/** The general message of an error. Problems with single fields are shown at the field instead. */
export function ErrorNotice({ error }: { error?: ApiError }) {
  if (!error || Object.keys(error.fields).length > 0) return null
  return <Notice>{error.message}</Notice>
}

interface FieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange'> {
  label: string
  value: string
  onChange: (value: string) => void
  hint?: string
  error?: string
}
export function Field({ label, hint, error, onChange, ...input }: FieldProps) {
  const id = useId()
  const describedBy = [hint && `${id}-hint`, error && `${id}-error`].filter(Boolean).join(' ') || undefined
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {hint && (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      )}
      <input id={id} aria-invalid={!!error} aria-describedby={describedBy} onChange={(e) => onChange(e.target.value)} {...input} />
      {error && (
        <p className="field-error" id={`${id}-error`}>
          {error}
        </p>
      )}
    </div>
  )
}

export function Form({ onSubmit, children, className }: { onSubmit: () => void; children: ReactNode; className?: string }) {
  const submit = (e: FormEvent) => {
    e.preventDefault()
    onSubmit()
  }
  return (
    <form className={className} onSubmit={submit} noValidate>
      {children}
    </form>
  )
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
    >
      <h2 id={id}>{title}</h2>
      {children}
    </dialog>
  )
}

export function ConfirmDialog(props: {
  title: string
  children: ReactNode
  confirm: string
  danger?: boolean
  action: () => Promise<unknown>
  onClose: () => void
}) {
  const { busy, error, run } = useAction()
  return (
    <Dialog title={props.title} onClose={props.onClose}>
      <p>{props.children}</p>
      <ErrorNotice error={error} />
      <div className="actions end">
        <button type="button" onClick={props.onClose}>
          Cancel
        </button>
        <button
          type="button"
          className={props.danger ? 'danger' : 'primary'}
          disabled={busy}
          onClick={async () => (await run(props.action)) && props.onClose()}
        >
          {props.confirm}
        </button>
      </div>
    </Dialog>
  )
}

export function TemporaryPasswordDialog({ name, password, onClose }: { name: string; password: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false)
  // The clipboard only works over HTTPS or on localhost. Elsewhere people select the text.
  const copy = navigator.clipboard && (() => navigator.clipboard.writeText(password).then(() => setCopied(true)))
  return (
    <Dialog title={`Temporary password for ${name}`} onClose={onClose}>
      <p>Give this to them in person or over a private channel. It is shown only once, and they must replace it when they first sign in.</p>
      <div className="secret">
        <code>{password}</code>
        {copy && (
          <button type="button" onClick={copy}>
            {copied ? 'Copied' : 'Copy'}
          </button>
        )}
      </div>
      <div className="actions end">
        <button type="button" className="primary" onClick={onClose}>
          Done
        </button>
      </div>
    </Dialog>
  )
}

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`badge ${status === 'ACTIVE' ? 'good' : 'off'}`}>{status === 'ACTIVE' ? 'Active' : 'Disabled'}</span>
}

export function Loading() {
  return (
    <p className="muted" role="status">
      Loading…
    </p>
  )
}
