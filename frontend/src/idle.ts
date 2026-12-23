/* Выход по бездействию: настройка и общая для вкладок отметка о последнем
 * действии. Отдельно от App, потому что отметку ставит и экран входа. */

// Через сколько минут бездействия закрывать сессию: ключ в хранилище браузера.
export const IDLE_KEY = 'sekvyr_idle_minutes'
// Когда человек последний раз что-то делал в любой из вкладок панели. Без
// общей отметки вкладка, забытая в фоне, выходила по бездействию и уносила
// сессию у той, в которой работали: токен у них один.
const ACTIVE_KEY = 'sekvyr_active_at'

/** Предел в минутах, 0 - не закрывать. */
export function idleLimit(): number {
  const saved = Number(localStorage.getItem(IDLE_KEY) ?? '0')
  return Number.isFinite(saved) && saved > 0 ? saved : 0
}

export function markActive(at = Date.now()): void {
  try {
    localStorage.setItem(ACTIVE_KEY, String(at))
  } catch {
    // Хранилище закрыто: считаем по своей вкладке, как раньше.
  }
}

/** Последнее действие в любой из вкладок. 0 - отметки нет. */
export function lastActive(): number {
  try {
    return Number(localStorage.getItem(ACTIVE_KEY) ?? 0) || 0
  } catch {
    return 0
  }
}

/** Срок вышел, пока панель была закрыта. */
export function idleExpired(): boolean {
  const limit = idleLimit()
  const last = lastActive()
  return limit > 0 && last > 0 && Date.now() - last >= limit * 60_000
}
