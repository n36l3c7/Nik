import { useCallback, useEffect, useState } from 'react'
import { Globe } from 'lucide-react'
import { api } from '../../../services/api.js'
import { Badge, Button, Wait } from '../../ui/index.js'
import { useAuth } from '../../../context/AuthContext.jsx'
import { settingsPath } from '../../../domain/settingsNav.js'
import { setPath } from '../../../lib/location.js'
import ListPicker from '../ListPicker.jsx'
import CommandGuardDialog from './CommandGuardDialog.jsx'

/*
 * Automation → Network and data (admins).
 *
 * The hosts every playbook shares: any "listed hosts only" playbook may reach
 * them besides its own (a list: this section says which one is read, and
 * Settings → Lists edits it). What one playbook may reach or send beyond that
 * is chosen on the playbook itself (its Settings tab), behind a double check.
 *
 * What a command may send: the classes of the data guard that the commands
 * typed in the War Room or the Playground, and the queries an integration
 * runs, may carry out of Nik. Each is closed until an administrator opens it
 * behind the double check (CommandGuardDialog); closing does not ask.
 *
 * Until 5.1 the SMTP server of the e-mail node was set here. Mail is a
 * connector now, and a server is set on one of its instances.
 */

function CommandGuard({ canManage, actor }) {
  const [classes, setClasses] = useState(null)
  const [asking, setAsking] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  const reload = useCallback(() => {
    api
      .get('/playground/guard')
      .then((found) => setClasses(found.guard ?? []))
      .catch((failure) => setError(failure.message))
  }, [])
  useEffect(() => reload(), [reload])

  const close = async (item) => {
    setBusy(item.id)
    setError(null)
    try {
      await api.put('/playground/guard', { class: item.id, allow: false })
      reload()
    } catch (failure) {
      setError(failure.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div role="region" aria-label="What a command may send" className="max-w-xl space-y-2">
      <h3 className="font-mono text-[11px] uppercase tracking-wider text-fg-muted">What a command may send</h3>
      <p className="text-sm text-fg-muted">
        A command typed in the War Room or the Playground, and a query an integration runs, passes the data guard like a
        node of a playbook. A value that carries one of these classes is held and the command fails saying so, until the
        class is opened here. A playbook keeps to what was opened for it, in its Settings tab. Whole messages, files,
        samples and TLP:RED data are never sent by a command.
      </p>
      {!classes && !error && <Wait>Loading…</Wait>}
      {classes && (
        <ul aria-label="Classes of data a command may send" className="divide-y divide-line-soft border border-line">
          {classes.map((item) => (
            <li key={item.id} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
              <span className="min-w-0 text-fg">
                {item.label}
                <span className="block text-xs text-fg-muted">{item.warning}</span>
              </span>
              <span className="flex shrink-0 items-center gap-2">
                {item.open ? <Badge color="amber">may leave</Badge> : <Badge>closed</Badge>}
                {canManage && (
                  <Button
                    variant="secondary"
                    size="xs"
                    waiting={busy === item.id}
                    disabled={Boolean(busy)}
                    aria-label={item.open ? `Close: ${item.label}` : `Open: ${item.label}`}
                    onClick={() => (item.open ? close(item) : setAsking(item))}
                  >
                    {item.open ? 'Close' : 'Open…'}
                  </Button>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="text-xs text-high">
          {error}
        </p>
      )}
      <CommandGuardDialog
        item={asking}
        actor={actor}
        onClose={() => setAsking(null)}
        onConfirm={async (check) => {
          await api.put('/playground/guard', { class: asking.id, allow: true, ...check })
          setAsking(null)
          reload()
        }}
      />
    </div>
  )
}

export default function AutomationNetworkSection() {
  const { can, currentUser } = useAuth()
  const [settings, setSettings] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let alive = true
    api
      .get('/automation/settings')
      .then((found) => alive && setSettings(found))
      .catch((failure) => alive && setError(failure.message))
    return () => {
      alive = false
    }
  }, [])

  return (
    <section className="space-y-6">
      <div>
        <div className="flex items-center gap-2">
          <Globe className="h-5 w-5 text-accent" aria-hidden="true" />
          <h2 className="text-base font-semibold text-fg">Network and data</h2>
        </div>
        <p className="mt-1 max-w-prose text-sm text-fg-muted">
          The hosts every playbook may reach, and what a command may send. What one playbook may reach or send beyond
          this is chosen on that playbook, in its Settings tab.
        </p>
      </div>

      {error && (
        <p role="alert" className="max-w-xl border border-high-line bg-high-soft px-3 py-2 text-sm text-high">
          {error}
        </p>
      )}
      {!settings && !error && <Wait>Loading…</Wait>}

      {settings && (
        <>
          <div className="max-w-xl space-y-3">
            <h3 className="font-mono text-[11px] uppercase tracking-wider text-fg-muted">
              Hosts every playbook may reach
            </h3>
            <p className="text-sm text-fg-muted">
              A playbook set to “Listed hosts only” reaches these and its own. Addresses inside the server’s own network
              are refused whatever is listed.
            </p>
            <ListPicker
              setting="state.hosts"
              label="Hosts"
              hint="A host is a name or an address, with a port if needed: api.example.org or api.example.org:8443."
            />
            <p className="text-xs text-fg-muted">
              It holds:{' '}
              {settings.hosts.length ? (
                <span className="font-mono text-fg">{settings.hosts.join(', ')}</span>
              ) : (
                <em>no host yet</em>
              )}
            </p>
          </div>

          <CommandGuard canManage={can('admin')} actor={currentUser?.username ?? ''} />

          <div className="max-w-xl space-y-2">
            <h3 className="font-mono text-[11px] uppercase tracking-wider text-fg-muted">Sending e-mail</h3>
            <p className="text-sm text-fg-muted">
              Mail is a connector: the server to send through, and the mailbox to read, are set on an instance of{' '}
              <em>Mail listener / sender</em>, under Connectors. The SMTP server that was set here until 5.1 became such
              an instance.
            </p>
            <Button variant="secondary" onClick={() => setPath(settingsPath('connectors'))}>
              Open Connectors
            </Button>
          </div>
        </>
      )}
    </section>
  )
}
