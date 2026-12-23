/* Окружение одним конфигом: ключи вида APP__DB__HOST складываются в дерево.
 *
 * Приложения, которые читают конфиг из env, кодируют вложенность двойным
 * подчеркиванием (APP__COMPONENTS_JSON -> app.components), а большие куски
 * кладут JSON-строкой. По одному ключу такой конфиг не проверить: не видно,
 * чего не хватает. Здесь он собирается обратно в одно дерево.
 *
 * Значения не меняются: JSON вставляется теми же токенами (formatJson), строки
 * остаются строками. Имена ключей тоже как есть - угадывать, что APP значит
 * main-local, панель не берется.
 */

import { formatJson, isJsonText } from './jsonText'

export type ConfigEntry = { name: string; path: string; value: string }

type Leaf = { kind: 'text'; value: string } | { kind: 'json'; raw: string }
type Branch = { kind: 'branch'; children: Map<string, Node>; own?: Leaf }
type Node = Leaf | Branch

// Значение и вложенные ключи под одним именем (A и A__B): значение уходит в
// поле с этим именем внутри объекта. Ключ такого вида в env не встречается.
export const OWN_VALUE = '='

/** Части имени по двойному подчеркиванию. Пустая часть (A____B, __A) - не
 *  вложенность, а странное имя: такой ключ остается целиком. */
export function nameParts(name: string): string[] {
  const parts = name.split('__')
  return parts.some((part) => part === '') ? [name] : parts
}

function leafOf(value: string): Leaf {
  return isJsonText(value) ? { kind: 'json', raw: value.trim() } : { kind: 'text', value }
}

function branch(): Branch {
  return { kind: 'branch', children: new Map() }
}

export function buildTree(entries: ConfigEntry[]): Branch {
  const root = branch()
  for (const entry of entries) {
    const parts = nameParts(entry.name)
    let node = root
    for (const part of parts.slice(0, -1)) {
      const next = node.children.get(part)
      if (next?.kind === 'branch') {
        node = next
        continue
      }
      const made = branch()
      if (next) made.own = next
      node.children.set(part, made)
      node = made
    }
    const last = parts[parts.length - 1]
    const existing = node.children.get(last)
    if (existing?.kind === 'branch') existing.own = leafOf(entry.value)
    else node.children.set(last, leafOf(entry.value))
  }
  return root
}

/** Имена, которые есть в нескольких папках: в дереве у них одно место, и
 *  видно значение только одной из них. */
export function clashing(entries: ConfigEntry[]): string[] {
  const seen = new Set<string>()
  const twice = new Set<string>()
  for (const { name } of entries) {
    if (seen.has(name)) twice.add(name)
    seen.add(name)
  }
  return [...twice].sort((a, b) => a.localeCompare(b))
}

function indentLines(text: string, pad: string): string {
  return text.replace(/\n/g, '\n' + pad)
}

function printNode(node: Node, depth: number, indent: string): string {
  if (node.kind === 'text') return JSON.stringify(node.value)
  if (node.kind === 'json') return indentLines(formatJson(node.raw, indent), indent.repeat(depth))
  const items: [string, Node][] = []
  if (node.own) items.push([OWN_VALUE, node.own])
  for (const name of [...node.children.keys()].sort((a, b) => a.localeCompare(b))) {
    items.push([name, node.children.get(name)!])
  }
  if (items.length === 0) return '{}'
  const pad = indent.repeat(depth + 1)
  const body = items
    .map(([name, child]) => `${pad}${JSON.stringify(name)}: ${printNode(child, depth + 1, indent)}`)
    .join(',\n')
  return `{\n${body}\n${indent.repeat(depth)}}`
}

/** Дерево текстом в виде JSON: читать, сравнивать, копировать. */
export function printTree(root: Branch, indent = '  '): string {
  return printNode(root, 0, indent)
}

/** Разделы для выбора: первые части имен, у которых есть вложенные ключи
 *  (APP, PARAMS). Ключи без вложенности разделом не считаются. */
export function sections(entries: ConfigEntry[]): string[] {
  const found = new Set<string>()
  for (const entry of entries) {
    const parts = nameParts(entry.name)
    if (parts.length > 1) found.add(parts[0])
  }
  return [...found].sort((a, b) => a.localeCompare(b))
}

/** Конфиг выбранного раздела: без верхнего уровня, как его видит приложение. */
export function sectionText(entries: ConfigEntry[], section: string): string {
  const root = buildTree(entries)
  const node = root.children.get(section)
  if (!node) return '{}'
  return printNode(node, 0, '  ')
}

/* Тот же конфиг массивом PHP.
 *
 * Многие PHP-приложения (Yii, Laravel) держат конфиг массивами и собирают его
 * из env своим кодом. Панель этого кода не знает и не исполняет: здесь те же
 * ключи и значения, только в записи PHP, чтобы сверять глазами с файлом
 * приложения. Значения из env остаются строками - env других типов не знает.
 *
 * JSON переводится по токенам, как в formatJson: число переносится той же
 * записью (id за 2^53 не округляется), строка - тем же текстом.
 */

const PHP_INDENT = '    '

/** Строка PHP в одинарных кавычках, как ее пишет var_export. */
export function phpString(value: string): string {
  return "'" + value.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'"
}

function phpArray(items: [string | null, string][], depth: number): string {
  if (items.length === 0) return '[]'
  const pad = PHP_INDENT.repeat(depth + 1)
  const body = items
    .map(([name, value]) => `${pad}${name === null ? '' : phpString(name) + ' => '}${value},`)
    .join('\n')
  return `[\n${body}\n${PHP_INDENT.repeat(depth)}]`
}

/** Валидный JSON массивом PHP. Вход проверен isJsonText. */
export function jsonToPhp(raw: string, depth = 0): string {
  let i = 0
  const skip = () => {
    while (i < raw.length && ' \n\r\t'.includes(raw[i])) i++
  }
  const readString = (): string => {
    const start = i
    i++
    while (raw[i] !== '"') i += raw[i] === '\\' ? 2 : 1
    i++
    return JSON.parse(raw.slice(start, i)) as string
  }
  const value = (level: number): string => {
    skip()
    const c = raw[i]
    if (c === '{' || c === '[') {
      const object = c === '{'
      const close = object ? '}' : ']'
      const items: [string | null, string][] = []
      i++
      skip()
      while (raw[i] !== close) {
        let name: string | null = null
        if (object) {
          name = readString()
          skip()
          i++ // :
        }
        items.push([name, value(level + 1)])
        skip()
        if (raw[i] === ',') i++
        skip()
      }
      i++
      return phpArray(items, level)
    }
    if (c === '"') return phpString(readString())
    const start = i
    while (i < raw.length && !' \n\r\t,]}'.includes(raw[i])) i++
    const token = raw.slice(start, i)
    // null у var_export большими буквами, true и false - маленькими.
    return token === 'null' ? 'NULL' : token
  }
  return value(depth)
}

function phpNode(node: Node, depth: number): string {
  if (node.kind === 'text') return phpString(node.value)
  if (node.kind === 'json') return jsonToPhp(node.raw, depth)
  const items: [string, string][] = []
  if (node.own) items.push([OWN_VALUE, phpNode(node.own, depth + 1)])
  for (const name of [...node.children.keys()].sort((a, b) => a.localeCompare(b))) {
    items.push([name, phpNode(node.children.get(name)!, depth + 1)])
  }
  return phpArray(items, depth)
}

function phpFile(body: string): string {
  return `<?php\n\nreturn ${body};\n`
}

/** Все дерево файлом PHP: <?php return [...]; */
export function printTreePhp(root: Branch): string {
  return phpFile(phpNode(root, 0))
}

/** Раздел файлом PHP: без верхнего уровня, как его видит приложение. */
export function sectionPhp(entries: ConfigEntry[], section: string): string {
  const node = buildTree(entries).children.get(section)
  return phpFile(node ? phpNode(node, 0) : '[]')
}
