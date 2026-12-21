import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  decodedLines,
  interestingLines,
  layersOfLine,
  payloadSize,
  scriptCards,
  scriptLines,
  scriptPlace,
  scriptSeverity,
  scriptTitle,
  scriptTree,
} from './scriptAnalysis.js'

const SCRIPT = {
  kind: 'hta',
  severity: 'high',
  counts: { high: 2, medium: 1, info: 1 },
  scripts: [
    {
      n: 1,
      languageLabel: 'VBScript',
      encoded: false,
      line: 3,
      lines: 4,
      origin: '',
      parent: null,
      source: 'a = 1\nsh.Run x, 0\nb = Chr(65)\nc = 2',
      decoded: 'a = 1\nsh.Run "powershell -enc AAAA", 0\nb = "A"\nc = 2',
      marks: [
        [2, 7, 29],
        [3, 4, 7],
      ],
    },
    {
      n: 2,
      languageLabel: 'JScript',
      encoded: true,
      line: 9,
      lines: 1,
      origin: '',
      parent: null,
      source: '#@~^',
      decoded: 'x()',
      marks: [],
    },
    {
      n: 3,
      languageLabel: 'PowerShell',
      encoded: false,
      line: 4,
      lines: 1,
      origin: '-EncodedCommand',
      parent: 1,
      source: 'Get-Date',
      decoded: null,
      marks: [],
    },
  ],
  layers: [
    { script: 1, line: 4, techniques: ['Chr()', 'variables'], before: 'x', after: 'powershell -enc AAAA' },
    { script: 1, line: 4, techniques: ['-EncodedCommand'], before: 'powershell -enc AAAA', after: 'Get-Date' },
    { script: 1, line: 5, techniques: ['Chr()'], before: 'Chr(65)', after: 'A' },
  ],
  behaviours: [
    { id: 'starts-program', severity: 'high', script: 1, line: 4, scriptLine: 2 },
    { id: 'hidden-window', severity: 'medium', script: 1, line: 4, scriptLine: 2 },
    { id: 'hta-hidden', severity: 'medium', script: null, line: 2, scriptLine: null },
    { id: 'environment', severity: 'info', script: 3, line: 4, scriptLine: 1 },
  ],
  commands: [{ program: 'powershell' }, { program: 'powershell' }, { program: 'certutil' }],
  payloads: [{ type: { label: 'PE32 executable' }, size: 48128 }],
}

test('the cards count what the script holds and say what kind', () => {
  const cards = Object.fromEntries(scriptCards(SCRIPT).map((card) => [card.id, card]))
  assert.deepEqual([cards.scripts.value, cards.scripts.hint], [3, 'VBScript, JScript.Encode, PowerShell'])
  assert.deepEqual([cards.layers.value, cards.layers.hint], [3, 'Chr(), variables, -EncodedCommand'])
  assert.deepEqual(
    [cards.behaviours.value, cards.behaviours.hint, cards.behaviours.tone],
    [4, '2 high, 1 medium, 1 info', 'high'],
  )
  assert.deepEqual([cards.commands.value, cards.commands.hint], [3, 'powershell, certutil'])
  assert.deepEqual([cards.payloads.value, cards.payloads.hint], [1, 'PE32 executable'])
  const empty = Object.fromEntries(scriptCards({ scripts: [], counts: {} }).map((card) => [card.id, card]))
  assert.equal(empty.behaviours.hint, 'none found')
  assert.equal(empty.layers.hint, 'nothing to decode')
  assert.deepEqual(scriptCards(null), [])
})

test('a script found inside another follows it in the list, and says how it was found', () => {
  const tree = scriptTree(SCRIPT.scripts)
  assert.deepEqual(
    tree.map((item) => [item.n, item.depth]),
    [
      [1, 0],
      [3, 1],
      [2, 0],
    ],
  )
  assert.equal(scriptTitle(tree[0]), '#1 VBScript')
  assert.equal(scriptTitle(tree[1]), '#3 PowerShell · from -EncodedCommand')
  assert.equal(scriptTitle(tree[2]), '#2 JScript.Encode')
  assert.equal(scriptPlace(tree[0]), 'lines 3–6')
  assert.equal(scriptPlace(tree[1]), 'carried by line 4')
  assert.equal(scriptPlace(tree[2]), 'line 9')
})

test('the lines of a script carry what was decoded and the worst behaviour on them', () => {
  const lines = scriptLines(SCRIPT.scripts[0], SCRIPT.behaviours, true)
  assert.deepEqual(
    lines.map((line) => [line.n, line.fileLine, line.severity]),
    [
      [1, 3, null],
      [2, 4, 'high'],
      [3, 5, null],
      [4, 6, null],
    ],
  )
  assert.deepEqual(lines[1].parts, [
    { text: 'sh.Run ', decoded: false },
    { text: '"powershell -enc AAAA"', decoded: true },
    { text: ', 0', decoded: false },
  ])
  assert.deepEqual(lines[2].parts, [
    { text: 'b = ', decoded: false },
    { text: '"A"', decoded: true },
  ])
  // As written: the source, with no part marked.
  const written = scriptLines(SCRIPT.scripts[0], SCRIPT.behaviours, false)
  assert.equal(written[1].text, 'sh.Run x, 0')
  assert.ok(written.every((line) => line.parts.every((part) => !part.decoded)))
  // A script inside another is on no line of the file.
  assert.equal(scriptLines(SCRIPT.scripts[2], SCRIPT.behaviours)[0].fileLine, null)
  assert.equal(scriptLines(SCRIPT.scripts[2], SCRIPT.behaviours)[0].severity, 'info')
  assert.deepEqual(scriptLines(null), [])
})

test('the lines shown first are the ones that do something or were decoded', () => {
  const lines = scriptLines(SCRIPT.scripts[0], SCRIPT.behaviours, true)
  assert.deepEqual(
    interestingLines(lines, 0).map((line) => line.n),
    [2, 3],
  )
  assert.deepEqual(
    interestingLines(lines, 1).map((line) => line.n),
    [1, 2, 3, 4],
  )
  const plain = scriptLines({ n: 9, line: 1, lines: 2, parent: null, source: 'a\nb', decoded: null }, [])
  assert.equal(interestingLines(plain).length, 2)
})

test('the decoding steps are found by line, the longest way first', () => {
  assert.deepEqual(
    layersOfLine(SCRIPT, 4).map((layer) => layer.after),
    ['powershell -enc AAAA', 'Get-Date'],
  )
  assert.deepEqual(layersOfLine(SCRIPT, 4, 2), [])
  assert.deepEqual(
    decodedLines(SCRIPT).map((held) => [held.line, held.steps.length]),
    [
      [4, 2],
      [5, 1],
    ],
  )
  assert.deepEqual(decodedLines(null), [])
})

test('the severity of a script and the size of a payload, for the screen', () => {
  assert.equal(scriptSeverity(SCRIPT), 'high')
  assert.equal(scriptSeverity({ severity: null }), null)
  assert.equal(scriptSeverity(null), null)
  assert.equal(payloadSize(48128), '48,128 bytes decoded')
})
