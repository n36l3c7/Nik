/*
 * ============================================================================
 * SCRIPT ANALYSIS — the Script view of a sample
 * ============================================================================
 *
 * A Windows script (HTA, VBScript, JScript, WSF, scriptlet, PowerShell, batch) is read on the server, from its
 * text and without running it (backend/app/parsing/scripts.py): its scripts as written and decoded, the steps of
 * that decoding, what it does (behaviours), the commands it starts and the payloads it carries. These helpers
 * shape that answer for the screen; nothing is worked out here.
 */

export const SEVERITY_BADGE = { high: 'red', medium: 'amber', info: 'slate' }

/** How many of each thing a script holds, for the cards at the top: `[{ id, label, value, hint, tone }]`. */
export function scriptCards(script) {
  if (!script) return []
  const scripts = script.scripts ?? []
  const languages = [
    ...new Set(scripts.map((item) => (item.encoded ? `${item.languageLabel}.Encode` : item.languageLabel))),
  ]
  const techniques = [...new Set((script.layers ?? []).flatMap((layer) => layer.techniques))]
  const counts = script.counts ?? {}
  const behaviours = (script.behaviours ?? []).length
  const programs = [...new Set((script.commands ?? []).map((command) => command.program))]
  const payloads = script.payloads ?? []
  return [
    { id: 'scripts', label: 'scripts', value: scripts.length, hint: languages.join(', ') || 'none' },
    {
      id: 'layers',
      label: 'decoding steps',
      value: (script.layers ?? []).length,
      hint: techniques.slice(0, 4).join(', ') || 'nothing to decode',
    },
    {
      id: 'behaviours',
      label: 'behaviours',
      value: behaviours,
      hint: behaviours
        ? ['high', 'medium', 'info']
            .filter((level) => counts[level])
            .map((level) => `${counts[level]} ${level}`)
            .join(', ')
        : 'none found',
      tone: counts.high ? 'high' : counts.medium ? 'medium' : null,
    },
    {
      id: 'commands',
      label: 'commands started',
      value: programs.length ? script.commands.length : 0,
      hint: programs.join(', ') || 'none',
    },
    {
      id: 'payloads',
      label: 'embedded payloads',
      value: payloads.length,
      hint: payloads.length ? [...new Set(payloads.map((payload) => payload.type.label))].join(', ') : 'none',
    },
  ]
}

/** The scripts that are in the file itself, each followed by the ones found inside it (the text it runs as code). */
export function scriptTree(scripts = []) {
  const out = []
  const add = (item, depth) => {
    out.push({ ...item, depth })
    for (const child of scripts.filter((other) => other.parent === item.n)) add(child, depth + 1)
  }
  for (const item of scripts.filter((other) => other.parent == null)) add(item, 0)
  return out
}

/** What a script is called in the list: its language, and how it was found when it is inside another. */
export function scriptTitle(item) {
  const language = item.encoded ? `${item.languageLabel}.Encode` : item.languageLabel
  return item.origin ? `#${item.n} ${language} · from ${item.origin}` : `#${item.n} ${language}`
}

/** Where a script is: its lines in the file, or the line that carries it. */
export function scriptPlace(item) {
  if (item.parent != null) return `carried by line ${item.line}`
  return item.lines > 1 ? `lines ${item.line}–${item.line + item.lines - 1}` : `line ${item.line}`
}

/**
 * The lines of a script to show: `[{ n, fileLine, text, parts, severity }]`. `decoded` shows the script with what
 * was worked out (when there is something); `parts` cuts a line where it was decoded (`{ text, decoded }`), and
 * `severity` is the worst behaviour on the line. `fileLine` is null for a script inside another.
 */
export function scriptLines(item, behaviours = [], decoded = true) {
  if (!item) return []
  const useDecoded = decoded && item.decoded != null
  const text = useDecoded ? item.decoded : item.source
  const marks = new Map()
  for (const [line, from, to] of useDecoded ? (item.marks ?? []) : []) {
    if (to <= from) continue
    if (!marks.has(line)) marks.set(line, [])
    marks.get(line).push([from, to])
  }
  const worst = new Map()
  const order = { high: 0, medium: 1, info: 2 }
  for (const behaviour of behaviours) {
    if (behaviour.script !== item.n || behaviour.scriptLine == null) continue
    const held = worst.get(behaviour.scriptLine)
    if (held == null || order[behaviour.severity] < order[held]) worst.set(behaviour.scriptLine, behaviour.severity)
  }
  return String(text ?? '')
    .split('\n')
    .map((line, index) => {
      const n = index + 1
      const parts = []
      let at = 0
      for (const [from, to] of (marks.get(n) ?? []).sort((a, b) => a[0] - b[0])) {
        if (from < at || from > line.length) continue
        if (from > at) parts.push({ text: line.slice(at, from), decoded: false })
        parts.push({ text: line.slice(from, to), decoded: true })
        at = Math.min(to, line.length)
      }
      if (at < line.length || parts.length === 0) parts.push({ text: line.slice(at), decoded: false })
      return {
        n,
        fileLine: item.parent == null ? item.line + index : null,
        text: line,
        parts,
        severity: worst.get(n) ?? null,
      }
    })
}

/** The lines worth showing first: the ones that do something or were decoded, with `context` lines around. */
export function interestingLines(lines, context = 1) {
  const keep = new Set()
  lines.forEach((line, index) => {
    if (line.severity === 'high' || line.severity === 'medium' || line.parts.some((part) => part.decoded)) {
      for (let near = index - context; near <= index + context; near += 1)
        if (near >= 0 && near < lines.length) keep.add(near)
    }
  })
  return keep.size === 0 ? lines : lines.filter((_line, index) => keep.has(index))
}

/** The decoding steps that end on a line, in order: the way from what is written to what it says. */
export function layersOfLine(script, line, scriptN = null) {
  return (script?.layers ?? []).filter((layer) => layer.line === line && (scriptN == null || layer.script === scriptN))
}

/** The lines that have decoding steps worth opening, most steps first: `[{ line, script, steps }]`. */
export function decodedLines(script) {
  const held = new Map()
  for (const layer of script?.layers ?? []) {
    const key = `${layer.script}:${layer.line}`
    if (!held.has(key)) held.set(key, { line: layer.line, script: layer.script, steps: [] })
    held.get(key).steps.push(layer)
  }
  return [...held.values()].sort((a, b) => b.steps.length - a.steps.length || a.line - b.line)
}

/** The worst thing a script does, for the badge of the sample: 'high' | 'medium' | null. */
export function scriptSeverity(script) {
  return script?.severity === 'high' || script?.severity === 'medium' ? script.severity : null
}

/** The size of a payload, for a person. */
export function payloadSize(bytes) {
  return `${Number(bytes ?? 0).toLocaleString('en-US')} bytes decoded`
}
