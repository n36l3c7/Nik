import { useState, useSyncExternalStore } from 'react'
import { Eye, EyeOff, FileArchive } from 'lucide-react'
import { Button, Modal } from '../ui/index.js'
import { RAR, defaultZipChoice, zipChoices } from '../../domain/zip.js'
import { pickedSize } from '../../domain/transfers.js'
import { subscribeZipQuestion, zipQuestion } from '../../lib/zipQuestion.js'

/*
 * What a zip (or a RAR archive) is, asked every time one is sent (lib/zipQuestion.js): unzip it and analyse each file inside, treat
 * it as a collection of host evidence, or keep it whole as a sample. The answer that fits the page is chosen
 * beforehand. When the zip is protected and the password "infected" does not open it, the same host asks for the
 * password. Drawn once by the app.
 */
export default function ZipHost() {
  const question = useSyncExternalStore(subscribeZipQuestion, zipQuestion)
  if (!question) return null
  return question.kind === 'password' ? (
    <PasswordDialog key={question.file.name + question.wrong} question={question} />
  ) : (
    <ChoiceDialog key={question.file.name} question={question} />
  )
}

const FILE_LINE = 'flex items-start gap-3 border border-line bg-canvas p-3'

function FileLine({ file, children }) {
  return (
    <div className={FILE_LINE}>
      <FileArchive className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
      <div className="min-w-0">
        <p className="break-all font-mono text-sm text-fg">{file.name}</p>
        <p className="text-xs text-fg-muted">
          {pickedSize(file.size)}
          {children}
        </p>
      </div>
    </div>
  )
}

function ChoiceDialog({ question }) {
  const { file, incidentName, prefer, archive, answer } = question
  const rar = archive === RAR
  const choices = zipChoices({ size: file.size, hasIncident: Boolean(incidentName), kind: archive })
  const [chosen, setChosen] = useState(() => defaultZipChoice(choices, prefer))
  const submit = (event) => {
    event.preventDefault()
    if (chosen) answer(chosen)
  }
  return (
    <Modal
      open
      front
      onClose={() => answer(null)}
      title={rar ? 'This is a RAR archive: what should Nik do with it?' : 'This is a zip: what should Nik do with it?'}
      maxWidth="max-w-xl"
      footer={
        <>
          <Button variant="secondary" onClick={() => answer(null)}>
            Cancel
          </Button>
          <Button type="submit" form="form-zip-choice" disabled={!chosen}>
            Continue
          </Button>
        </>
      }
    >
      <form id="form-zip-choice" onSubmit={submit} className="space-y-3">
        <FileLine file={file}>{incidentName ? ` · incident ${incidentName}` : ' · no incident open'}</FileLine>
        <fieldset className="space-y-2">
          <legend className="sr-only">What to do with the {rar ? 'archive' : 'zip'}</legend>
          {choices.map((choice) => (
            <label
              key={choice.id}
              className={[
                'grid grid-cols-[1rem_minmax(0,1fr)] gap-x-3 gap-y-1 border px-3 py-2.5',
                choice.disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
                chosen === choice.id ? 'border-accent-strong bg-accent-soft' : 'border-line',
              ].join(' ')}
            >
              <input
                type="radio"
                name="zip-choice"
                value={choice.id}
                className="mt-1 accent-accent"
                checked={chosen === choice.id}
                disabled={Boolean(choice.disabled)}
                onChange={() => setChosen(choice.id)}
              />
              <span className="font-mono text-sm font-semibold text-fg">{choice.label}</span>
              <span className="col-start-2 text-xs text-fg-muted">{choice.hint}</span>
              {choice.disabled && <span className="col-start-2 text-xs text-med">{choice.disabled}.</span>}
            </label>
          ))}
        </fieldset>
        <p className="text-xs text-fg-muted">
          {rar
            ? 'A RAR protected by a password is not opened: keep it whole. Nothing in an archive is ever run.'
            : 'A protected zip is tried with the password “infected”; Nik asks for the password only when that does not open it. Nothing in a zip is ever run.'}
        </p>
      </form>
    </Modal>
  )
}

/** The field of a password with its show/hide button; used by the dialog below and by the one of a collection. */
export function PasswordField({ id, value, onChange, autoFocus = false, label = 'Password of the zip' }) {
  const [show, setShow] = useState(false)
  return (
    <label htmlFor={id} className="block space-y-1.5">
      <span className="block font-mono text-xs text-fg-muted">{label}</span>
      <span className="flex gap-2">
        <input
          id={id}
          type={show ? 'text' : 'password'}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          maxLength={256}
          autoComplete="off"
          spellCheck={false}
          autoFocus={autoFocus}
          className="w-full border border-line bg-canvas px-3 py-2 font-mono text-sm text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        />
        <Button
          type="button"
          variant="secondary"
          icon={show ? EyeOff : Eye}
          aria-label={show ? 'Hide the password' : 'Show the password'}
          onClick={() => setShow((held) => !held)}
        />
      </span>
    </label>
  )
}

function PasswordDialog({ question }) {
  const { file, wrong, answer } = question
  const [password, setPassword] = useState('')
  const submit = (event) => {
    event.preventDefault()
    if (password) answer(password)
  }
  return (
    <Modal
      open
      front
      onClose={() => answer(null)}
      title="This zip is protected by a password"
      footer={
        <>
          <Button variant="secondary" onClick={() => answer(null)}>
            Cancel
          </Button>
          <Button type="submit" form="form-zip-password" disabled={!password}>
            Unzip
          </Button>
        </>
      }
    >
      <form id="form-zip-password" onSubmit={submit} className="space-y-3">
        <FileLine file={file} />
        {wrong ? (
          <p role="alert" className="border border-high-line bg-high-soft px-3 py-2 text-sm text-high-fg">
            That password does not open the zip. Nothing was kept: try another one.
          </p>
        ) : (
          <p className="text-sm text-fg-muted">
            The password “infected” does not open it. Nik uses the password you give to unzip this file once and does
            not keep it.
          </p>
        )}
        <PasswordField id="zip-password" value={password} onChange={setPassword} autoFocus />
      </form>
    </Modal>
  )
}
