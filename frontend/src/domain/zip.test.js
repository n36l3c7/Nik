import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  EVIDENCE,
  RAR,
  UNZIP,
  UNZIP_MAX_MB,
  WHOLE,
  ZIP,
  archiveKind,
  defaultZipChoice,
  isZipArchive,
  lockedText,
  passwordAsked,
  unzippedText,
  zipChoices,
} from './zip.js'

const PK = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00])

test('a zip is told by its first bytes, and a document that is a zip inside is not one', () => {
  assert.equal(isZipArchive({ name: 'bundle.zip', head: PK }), true)
  assert.equal(isZipArchive({ name: 'no-extension', head: PK }), true)
  assert.equal(isZipArchive({ name: 'report.docx', head: PK }), false)
  assert.equal(isZipArchive({ name: 'app.JAR', head: PK }), false)
  assert.equal(isZipArchive({ name: 'fake.zip', head: new Uint8Array([0x4d, 0x5a, 0x90, 0x00]) }), false)
  // Without its bytes (a name alone) the extension is all there is.
  assert.equal(isZipArchive({ name: 'triage.ZIP' }), true)
  assert.equal(isZipArchive({ name: 'notes.txt' }), false)
  assert.equal(isZipArchive(), false)
})

test('the three answers, and why one cannot be chosen', () => {
  const open = zipChoices({ size: 10, hasIncident: true })
  assert.deepEqual(
    open.map((choice) => choice.id),
    [UNZIP, EVIDENCE, WHOLE],
  )
  assert.ok(open.every((choice) => choice.disabled === '' && choice.label && choice.hint))
  const alone = zipChoices({ size: 10, hasIncident: false })
  assert.match(alone[1].disabled, /incident/)
  const large = zipChoices({ size: (UNZIP_MAX_MB + 1) * 1024 * 1024, hasIncident: true })
  assert.match(large[0].disabled, /larger than/)
  assert.equal(large[1].disabled, '')
  assert.match(large[2].disabled, /larger than/)
})

test('the answer the page prefers is chosen when it can be', () => {
  const open = zipChoices({ size: 10, hasIncident: true })
  assert.equal(defaultZipChoice(open), UNZIP)
  assert.equal(defaultZipChoice(open, EVIDENCE), EVIDENCE)
  assert.equal(defaultZipChoice(open, WHOLE), WHOLE)
  // Host evidence without an incident falls back to the first answer that can be chosen.
  assert.equal(defaultZipChoice(zipChoices({ size: 10 }), EVIDENCE), UNZIP)
  const large = zipChoices({ size: (UNZIP_MAX_MB + 1) * 1024 * 1024, hasIncident: true })
  assert.equal(defaultZipChoice(large, UNZIP), EVIDENCE)
  assert.equal(defaultZipChoice(zipChoices({ size: (UNZIP_MAX_MB + 1) * 1024 * 1024 })), null)
})

test('a refusal about the password is told from any other', () => {
  assert.equal(passwordAsked({ code: 'zip_password_required' }), 'required')
  assert.equal(passwordAsked({ code: 'zip_password_wrong' }), 'wrong')
  assert.equal(passwordAsked({ code: null, message: 'not a zip' }), null)
  assert.equal(passwordAsked(null), null)
})

test('the toast says what was taken out of the zip', () => {
  const result = {
    opened: 'usual',
    files: [{ kind: 'mail' }, { kind: 'file' }, { kind: 'file' }, { kind: 'capture' }],
    skipped: [{ name: 'empty.txt', reason: 'It is empty' }],
  }
  assert.equal(
    unzippedText('bundle.zip', result),
    'bundle.zip unzipped: 1 e-mail, 1 capture, 2 files; 1 left out (opened with the password infected)',
  )
  assert.equal(
    unzippedText('a.zip', { files: [{ kind: 'file' }], skipped: [], opened: 'none' }),
    'a.zip unzipped: 1 file',
  )
  assert.equal(
    unzippedText('a.zip', { files: [], skipped: [{ name: 'x', reason: 'It is empty' }] }),
    'a.zip: nothing could be taken out (It is empty)',
  )
  assert.equal(unzippedText('a.zip', { files: [], skipped: [] }), 'a.zip: the zip holds no file')
})

test('the toast says when archives inside the archive were opened too', () => {
  const result = { opened: 'given', archives: 1, files: [{ kind: 'file' }, { kind: 'file' }], skipped: [] }
  assert.equal(unzippedText('fetched.zip', result), 'fetched.zip unzipped: 2 files; 1 archive inside opened')
  assert.equal(
    unzippedText('a.rar', { ...result, archives: 2, skipped: [{ name: 'x', reason: 'y' }] }, 'rar'),
    'a.rar extracted: 2 files; 2 archives inside opened; 1 left out',
  )
})

test('a locked collection asks for its password, and says when the one given was wrong', () => {
  assert.equal(lockedText({ locked: false }), null)
  assert.equal(lockedText(null), null)
  assert.match(lockedText({ locked: true }), /protected by a password/)
  assert.match(lockedText({ locked: true, wrongPassword: true }), /does not open/)
})

const RAR5 = new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00])
const RAR4 = new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00, 0xcf])

test('a RAR is told by its first bytes whatever its name, and by its name when they are not known', () => {
  assert.equal(archiveKind({ name: 'bundle.rar', head: RAR5 }), RAR)
  assert.equal(archiveKind({ name: 'old.bin', head: RAR4 }), RAR)
  assert.equal(archiveKind({ name: 'named.zip', head: RAR5 }), RAR)
  assert.equal(archiveKind({ name: 'bundle.RAR' }), RAR)
  assert.equal(archiveKind({ name: 'bundle.zip', head: PK }), ZIP)
  assert.equal(archiveKind({ name: 'report.docx', head: PK }), null)
  assert.equal(archiveKind({ name: 'fake.rar', head: new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]) }), null)
  assert.equal(archiveKind({ name: 'notes.txt' }), null)
  assert.equal(isZipArchive({ name: 'bundle.rar', head: RAR5 }), false)
})

test('a RAR is extracted or kept whole, never a collection', () => {
  const choices = zipChoices({ size: 10, hasIncident: true, kind: RAR })
  assert.deepEqual(
    choices.map((choice) => [choice.id, choice.label, Boolean(choice.disabled)]),
    [
      [UNZIP, 'Extract', false],
      [EVIDENCE, 'Host evidence', true],
      [WHOLE, 'Keep the archive whole', false],
    ],
  )
  assert.match(choices[1].disabled, /collection is a zip/)
  // On a page of host evidence, which prefers a collection, a RAR falls back to being extracted.
  assert.equal(defaultZipChoice(choices, EVIDENCE), UNZIP)
  assert.equal(defaultZipChoice(choices, WHOLE), WHOLE)
  const large = zipChoices({ size: (UNZIP_MAX_MB + 1) * 1024 * 1024, hasIncident: true, kind: RAR })
  assert.equal(defaultZipChoice(large), null)
  assert.equal(
    unzippedText('a.rar', { files: [{ kind: 'file' }, { kind: 'mail' }], skipped: [], opened: 'none' }, RAR),
    'a.rar extracted: 1 e-mail, 1 file',
  )
  assert.equal(unzippedText('a.rar', { files: [], skipped: [] }, RAR), 'a.rar: the archive holds no file')
})
