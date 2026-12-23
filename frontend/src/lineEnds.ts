/* Переводы строк в значении.
 *
 * Поле браузера знает только \n: значение с \r\n, открытое на правку, после
 * первой же буквы уходило на сервер с другими переводами строк, и человек об
 * этом не узнавал. Поэтому в поле показывается текст с \n, а при сохранении
 * возвращаются переводы строк исходного значения.
 */

/** Текст, каким его держит поле браузера. */
export function toField(value: string): string {
  return value.replace(/\r\n?/g, '\n')
}

function allCrlf(value: string): boolean {
  return value.includes('\r\n') && !/\r(?!\n)|(?<!\r)\n/.test(value)
}

/** Набранное в поле - в том виде, в каком лежало исходное значение. Без
 *  правки значение возвращается байт в байт. */
export function fromField(original: string, text: string): string {
  if (text === toField(original)) return original
  return allCrlf(original) ? toField(text).replace(/\n/g, '\r\n') : text
}

/** Переводы строк вперемешку: какой из них где, после правки не узнать, и
 *  сохранятся они все как \n. Об этом говорим до сохранения. */
export function mixedLineEnds(value: string): boolean {
  return value.includes('\r') && !allCrlf(value)
}
