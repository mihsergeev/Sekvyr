import { describe, expect, it } from 'vitest'
import {
  buildTree,
  jsonToPhp,
  nameParts,
  phpString,
  printTree,
  printTreePhp,
  sectionPhp,
  sectionText,
  sections,
  type ConfigEntry,
} from './configTree'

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

describe('конфиг массивом PHP', () => {
  it('строка в одинарных кавычках, как у var_export', () => {
    expect(phpString("it's C:\\dir")).toBe("'it\\'s C:\\\\dir'")
    expect(phpString('é "q"')).toBe('\'é "q"\'')
  })

  it('JSON переводится по токенам', () => {
    const php = jsonToPhp(
      '{"db":{"dsn":"pgsql:host=db","port":5432,"on":true,"off":null},"ids":[12345678901234567890,1.0,1e3],"empty":{},"none":[],"s":"a\\/b \\u00e9 it\'s"}',
    )
    expect(php).toBe(
      [
        '[',
        "    'db' => [",
        "        'dsn' => 'pgsql:host=db',",
        "        'port' => 5432,",
        "        'on' => true,",
        "        'off' => NULL,",
        '    ],',
        "    'ids' => [",
        '        12345678901234567890,',
        '        1.0,',
        '        1e3,',
        '    ],',
        "    'empty' => [],",
        "    'none' => [],",
        "    's' => 'a/b é it\\'s',",
        ']',
      ].join('\n'),
    )
  })

  it('дерево файлом PHP: env-значения строками, JSON массивами', () => {
    const php = printTreePhp(
      buildTree([
        e('APP__NAME', 'shop'),
        e('APP__PORT', '8080'),
        e('APP__APP_COMPONENTS_JSON', '{"cache":{"class":"yii\\\\caching\\\\FileCache"}}'),
        e('PLAIN', 'x'),
      ]),
    )
    expect(php).toBe(
      [
        '<?php',
        '',
        'return [',
        "    'APP' => [",
        "        'APP_COMPONENTS_JSON' => [",
        "            'cache' => [",
        "                'class' => 'yii\\\\caching\\\\FileCache',",
        '            ],',
        '        ],',
        "        'NAME' => 'shop',",
        "        'PORT' => '8080',",
        '    ],',
        "    'PLAIN' => 'x',",
        '];',
        '',
      ].join('\n'),
    )
  })

  it('раздел без верхнего уровня, значение рядом с вложенными ключами', () => {
    expect(sectionPhp([e('PARAMS__A', '1'), e('PARAMS__A__B', '2')], 'PARAMS')).toBe(
      "<?php\n\nreturn [\n    'A' => [\n        '=' => '1',\n        'B' => '2',\n    ],\n];\n",
    )
    expect(sectionPhp([e('X', '1')], 'PARAMS')).toBe('<?php\n\nreturn [];\n')
  })
})
