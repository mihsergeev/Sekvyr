import { describe, expect, it } from 'vitest'
import { buildTree, nameParts, printTree, sectionText, sections, type ConfigEntry } from './configTree'

const e = (name: string, value: string, path = '/'): ConfigEntry => ({ name, value, path })

describe('конфиг из ключей', () => {
  it('имя делится по двойному подчеркиванию', () => {
    expect(nameParts('APP__DB__HOST')).toEqual(['APP', 'DB', 'HOST'])
    expect(nameParts('APP_COMPONENTS_JSON')).toEqual(['APP_COMPONENTS_JSON'])
    expect(nameParts('__X')).toEqual(['__X'])
    expect(nameParts('A____B')).toEqual(['A____B'])
  })

  it('дерево с JSON внутри и сортировкой', () => {
    const text = printTree(
      buildTree([
        e('APP__NAME', 'shop'),
        e('APP__APP_COMPONENTS_JSON', '{"db":{"dsn":"pgsql:host=db"},"ids":[12345678901234567890]}'),
        e('PARAMS__ADMIN_EMAIL', 'admin@example.invalid'),
        e('PLAIN', 'x "y"'),
      ]),
    )
    expect(text).toBe(
      [
        '{',
        '  "APP": {',
        '    "APP_COMPONENTS_JSON": {',
        '      "db": {',
        '        "dsn": "pgsql:host=db"',
        '      },',
        '      "ids": [',
        '        12345678901234567890',
        '      ]',
        '    },',
        '    "NAME": "shop"',
        '  },',
        '  "PARAMS": {',
        '    "ADMIN_EMAIL": "admin@example.invalid"',
        '  },',
        '  "PLAIN": "x \\"y\\""',
        '}',
      ].join('\n'),
    )
    // Получился корректный JSON.
    expect(() => JSON.parse(text)).not.toThrow()
  })

  it('значение и вложенные ключи под одним именем не теряются', () => {
    const tree = JSON.parse(printTree(buildTree([e('A', '1'), e('A__B', '2')])))
    expect(tree).toEqual({ A: { '=': '1', B: '2' } })
    const back = JSON.parse(printTree(buildTree([e('A__B', '2'), e('A', '1')])))
    expect(back).toEqual({ A: { '=': '1', B: '2' } })
  })

  it('разделы и конфиг раздела', () => {
    const entries = [e('APP__X', '1'), e('PARAMS__Y', '{"k":[]}'), e('SOLO', 'z')]
    expect(sections(entries)).toEqual(['APP', 'PARAMS'])
    expect(sectionText(entries, 'PARAMS')).toBe('{\n  "Y": {\n    "k": []\n  }\n}')
    expect(sectionText(entries, 'NONE')).toBe('{}')
  })
})
