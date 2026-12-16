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
