/*
 * ============================================================================
 * ZIP — what to do with a zip a person sends
 * ============================================================================
 *
 * A zip is three things at once: a bundle of files to look at one by one, a triage collection of a machine, or a
 * sample in its own right. Nik does not guess: it asks (components/incident/ZipDialog.jsx), with the answer that
 * fits the page chosen beforehand. This module holds what the question is made of, without the screen:
 *
 *   unzip     the files inside are taken out and each is analysed as what it is (an e-mail, a capture, a file)
 *   evidence  host evidence: a collection whose files are listed, and imported on request (needs an incident)
 *   whole     the zip stays whole and is analysed as one file
 */

export const UNZIP = 'unzip'
export const EVIDENCE = 'evidence'
export const WHOLE = 'whole'

/** The megabytes a zip may be to be unzipped or kept whole (the limit of a sample on the server). */
export const UNZIP_MAX_MB = 100
/** The gigabytes a collection may be (COLLECTION_MAX_MB on the server). */
export const COLLECTION_MAX_GB = 20

const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]
// Formats that are a zip inside and are never opened as one: a document, a program, a package.
const ZIP_INSIDE =
  /\.(docx|docm|dotx|dotm|xlsx|xlsm|xlsb|xltx|xltm|pptx|pptm|potx|potm|ppsx|ppsm|vsdx|odt|ods|odp|odg|epub|jar|war|ear|apk|aab|aar|ipa|xpi|crx|vsix|nupkg|whl|egg|appx|msix|appxbundle|msixbundle|kmz|one)$/i

/** Whether a file is a zip archive a person may want opened: by its first bytes, or by its name when they are not known. */
export function isZipArchive({ name = '', head = null } = {}) {
  if (ZIP_INSIDE.test(name)) return false
  if (head && head.length >= 4) return ZIP_MAGIC.every((byte, index) => head[index] === byte)
  return /\.zip$/i.test(name)
}

/**
 * The three answers for a zip of `size` bytes, each `{ id, label, hint, disabled }` (`disabled` is the sentence
 * that says why it cannot be chosen, or ''). Host evidence needs an incident: it holds the files of a machine.
 */
export function zipChoices({ size = 0, hasIncident = false } = {}) {
  const tooLarge = size > UNZIP_MAX_MB * 1024 * 1024 ? `The zip is larger than ${UNZIP_MAX_MB} MB` : ''
  return [
    {
      id: UNZIP,
      label: 'Unzip',
      hint: 'Each file inside is analysed as what it is: an e-mail, a packet capture, a file for Malware Analysis. The zip is kept too.',
      disabled: tooLarge,
    },
    {
      id: EVIDENCE,
      label: 'Host evidence',
      hint: `A triage collection (KAPE, Velociraptor): Nik lists what it holds and you choose what to import. Up to ${COLLECTION_MAX_GB} GB.`,
      disabled: hasIncident ? '' : 'Host evidence belongs to an incident: open one first',
    },
    {
      id: WHOLE,
      label: 'Keep the zip whole',
      hint: 'The zip is analysed as one file, as a sample is. Nothing is taken out of it.',
      disabled: tooLarge,
    },
  ]
}

/** The answer chosen when the dialog opens: the one the page prefers when it can be chosen, else the first that can. */
export function defaultZipChoice(choices, prefer = UNZIP) {
  const free = choices.filter((choice) => !choice.disabled)
  return (free.find((choice) => choice.id === prefer) ?? free[0])?.id ?? null
}

/** What a refusal of the server asks about the password: 'required', 'wrong' or null (it is not about one). */
export function passwordAsked(error) {
  if (error?.code === 'zip_password_required') return 'required'
  if (error?.code === 'zip_password_wrong') return 'wrong'
  return null
}

const KIND_WORDS = { mail: ['e-mail', 'e-mails'], capture: ['capture', 'captures'], file: ['file', 'files'] }

/** The sentence a toast says once a zip was unzipped: how many files were taken out, of what kind, and how many left. */
export function unzippedText(name, result) {
  const files = result?.files ?? []
  const skipped = result?.skipped ?? []
  if (files.length === 0) {
    return skipped.length > 0
      ? `${name}: nothing could be taken out (${skipped[0].reason})`
      : `${name}: the zip holds no file`
  }
  const parts = Object.entries(KIND_WORDS)
    .map(([kind, [one, many]]) => {
      const count = files.filter((file) => file.kind === kind).length
      return count > 0 ? `${count} ${count === 1 ? one : many}` : ''
    })
    .filter(Boolean)
  const left = skipped.length > 0 ? `; ${skipped.length} left out` : ''
  const how = result?.opened === 'usual' ? ' (opened with the password infected)' : ''
  return `${name} unzipped: ${parts.join(', ')}${left}${how}`
}

/** What the collection dialog says of a collection that is encrypted: null when it is not locked. */
export function lockedText(info) {
  if (!info?.locked) return null
  return info.wrongPassword
    ? 'The password does not open this collection. Give another one.'
    : 'This collection is protected by a password (not “infected”). Give it to read what it holds.'
}
