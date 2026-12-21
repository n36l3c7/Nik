/*
 * The question a zip raises, asked from anywhere and drawn once by the app (components/incident/ZipDialog.jsx),
 * the way the dialog of a collection is (lib/collectionDialog.js).
 *
 *   await askZip({ file, incidentName, prefer, archive })
 *                                                      'unzip' | 'evidence' | 'whole', or null when it was closed
 *                                                      (`archive`: 'zip' or 'rar', what the file is)
 *   await askZipPassword({ file, wrong })             the password typed, or null when it was closed
 *
 * One question at a time: a second one waits for the first to be answered.
 */
let open = null // { kind: 'choice' | 'password', file, incidentName, prefer, wrong, answer }
const waiting = []
const listeners = new Set()

const tell = () => listeners.forEach((listener) => listener())

function next() {
  if (open || waiting.length === 0) return
  open = waiting.shift()
  tell()
}

function ask(question) {
  return new Promise((resolve) => {
    waiting.push({
      ...question,
      answer: (value) => {
        open = null
        resolve(value ?? null)
        tell()
        next()
      },
    })
    next()
  })
}

export const askZip = ({ file, incidentName = '', prefer = 'unzip', archive = 'zip' }) =>
  ask({ kind: 'choice', file, incidentName, prefer, archive })

export const askZipPassword = ({ file, wrong = false }) => ask({ kind: 'password', file, wrong })

export const zipQuestion = () => open

export const subscribeZipQuestion = (listener) => {
  listeners.add(listener)
  return () => listeners.delete(listener)
}
