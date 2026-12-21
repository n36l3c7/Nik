import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  EVIDENCE,
  UNZIP,
  UNZIP_MAX_MB,
  WHOLE,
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

test('a locked collection asks for its password, and says when the one given was wrong', () => {
  assert.equal(lockedText({ locked: false }), null)
  assert.equal(lockedText(null), null)
  assert.match(lockedText({ locked: true }), /protected by a password/)
  assert.match(lockedText({ locked: true, wrongPassword: true }), /does not open/)
})
