import { describe, expect, it } from 'vitest'
import { compactJson, formatJson, isJsonText, jsonProblem, prettyCandidate } from './jsonText'

describe('JSON в значениях', () => {
  it('JSON - только объект или массив', () => {
    expect(isJsonText('{"a":1}')).toBe(true)
    expect(isJsonText(' [1,2] ')).toBe(true)
    expect(isJsonText('"str"')).toBe(false)
    expect(isJsonText('42')).toBe(false)
    expect(isJsonText('true')).toBe(false)
    expect(isJsonText('{not json}')).toBe(false)
    expect(isJsonText('')).toBe(false)
  })

  it('отступы без порчи значений', () => {
    const raw = '{"id":12345678901234567890,"f":1.0,"e":1e3,"s":"a\\/b \\u00e9 \\"q\\" , : { [","n":null,"o":{},"l":[]}'
    const pretty = formatJson(raw)
    expect(pretty).toBe(
      [
        '{',
        '  "id": 12345678901234567890,',
        '  "f": 1.0,',
        '  "e": 1e3,',
        '  "s": "a\\/b \\u00e9 \\"q\\" , : { [",',
        '  "n": null,',
        '  "o": {},',
        '  "l": []',
        '}',
      ].join('\n'),
    )
    // Обратно - байт в байт то, что было.
    expect(compactJson(pretty)).toBe(raw)
  })

  it('пробелы внутри строк не трогаются', () => {
    const raw = '{"a":"  two  spaces\\t","b":[1, 2]}'
    expect(compactJson(formatJson(raw))).toBe('{"a":"  two  spaces\\t","b":[1,2]}')
  })

  it('вложенность', () => {
    expect(formatJson('{"a":{"b":[1,{"c":2}]}}')).toBe(
      '{\n  "a": {\n    "b": [\n      1,\n      {\n        "c": 2\n      }\n    ]\n  }\n}',
    )
  })

  it('с отступами показываем только JSON в одну строку', () => {
    expect(prettyCandidate('{"a":1}')).toBe(true)
    expect(prettyCandidate('{\n  "a": 1\n}')).toBe(false)
    expect(prettyCandidate('postgres://x')).toBe(false)
  })

  it('ошибка разбора называется', () => {
    expect(jsonProblem('{"a":1}')).toBe('')
    expect(jsonProblem('{"a":}')).not.toBe('')
  })
})
