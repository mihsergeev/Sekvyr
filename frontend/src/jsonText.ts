/* JSON в значениях ключей: показать читаемо и сохранить, ничего не испортив.
 *
 * Значение в env - одна строка: многострочный JSON ломает `env_file` Docker и
 * половину парсеров .env. Поэтому панель показывает и правит его с отступами,
 * а сохраняет обратно в одну строку.
 *
 * Переформатирование трогает только пробелы между токенами. JSON.parse +
 * stringify тут не годится: он округляет большие числа (id за 2^53), меняет
 * запись чисел (1.0 -> 1, 1e3 -> 1000) и экранирование строк ("\/" -> "/",
 * "é" -> "é"). Для конфига это тихая порча значения.
 */

// Пробелы, которые JSON разрешает между токенами. \s шире: он пропустил бы
// неразрывный пробел, а JSON его между токенами не допускает.
function blank(c: string): boolean {
  return c === ' ' || c === '\n' || c === '\r' || c === '\t'
}

// Настоящий конфиг до такой вложенности не доходит. Глубже - это уже не
// конфиг, а способ повесить вкладку: отступы растут квадратом от глубины, а
// перевод в PHP упирается в стек.
const MAX_DEPTH = 100

function tooDeep(text: string): boolean {
  let depth = 0
  let inString = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (inString) {
      if (c === '\\') i++
      else if (c === '"') inString = false
    } else if (c === '"') inString = true
    else if (c === '{' || c === '[') {
      if (++depth > MAX_DEPTH) return true
    } else if (c === '}' || c === ']') depth--
  }
  return false
}

/** Объект или массив в JSON. Строка, число и true в значении env - это просто
 *  текст: показывать их "как JSON" незачем. Как текст показывается и JSON
 *  запредельной вложенности. */
export function isJsonText(text: string): boolean {
  const s = text.trim()
  const object = s.startsWith('{') && s.endsWith('}')
  const array = s.startsWith('[') && s.endsWith(']')
  if ((!object && !array) || tooDeep(s)) return false
  try {
    JSON.parse(s)
    return true
  } catch {
    return false
  }
}

/** Почему текст не JSON: сообщение разборщика. Пусто - разбирается. */
export function jsonProblem(text: string): string {
  try {
    JSON.parse(text)
    return ''
  } catch (e) {
    return e instanceof Error ? e.message : String(e)
  }
}

/** Отступы и переводы строк между токенами. Вход - валидный JSON. */
export function formatJson(text: string, indent = '  '): string {
  const s = text.trim()
  let out = ''
  let depth = 0
  let inString = false
  let escaped = false
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (inString) {
      out += c
      if (escaped) escaped = false
      else if (c === '\\') escaped = true
      else if (c === '"') inString = false
      continue
    }
    if (blank(c)) continue
    if (c === '"') {
      inString = true
      out += c
    } else if (c === '{' || c === '[') {
      const close = c === '{' ? '}' : ']'
      let j = i + 1
      while (j < s.length && blank(s[j])) j++
      // Пустой объект остается {}: две строки ради ничего только мешают.
      if (s[j] === close) {
        out += c + close
        i = j
        continue
      }
      depth++
      out += c + '\n' + indent.repeat(depth)
    } else if (c === '}' || c === ']') {
      depth--
      out += '\n' + indent.repeat(depth) + c
    } else if (c === ',') {
      out += ',\n' + indent.repeat(depth)
    } else if (c === ':') {
      out += ': '
    } else {
      out += c
    }
  }
  return out
}

/** Обратно в одну строку: убраны только пробелы между токенами. */
export function compactJson(text: string): string {
  let out = ''
  let inString = false
  let escaped = false
  for (const c of text) {
    if (inString) {
      out += c
      if (escaped) escaped = false
      else if (c === '\\') escaped = true
      else if (c === '"') inString = false
      continue
    }
    if (blank(c)) continue
    if (c === '"') inString = true
    out += c
  }
  return out
}

/** Значение, которое стоит показать с отступами: JSON, записанный в одну
 *  строку. Уже разложенный по строкам JSON показывается как есть - его
 *  форматировал человек, и переделывать чужие отступы незачем. */
export function prettyCandidate(value: string): boolean {
  return !value.includes('\n') && isJsonText(value)
}
