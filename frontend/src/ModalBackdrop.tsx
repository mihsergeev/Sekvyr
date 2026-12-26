import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'

/* Подложка окна: держит фокус клавиатуры внутри и возвращает его обратно.
 *
 * Без этого после открытия окна фокус оставался на странице под ним: Tab шел
 * по строкам списка, и Enter раскрывал секрет, которого за окном не видно.
 *
 * Окна стоят стопкой, как и в useEscape: фокус держит верхнее, а вопрос
 * поверх окна правки, закрывшись, отдает его окну правки.
 */

const stack: HTMLElement[] = []

/** Верхнее открытое окно, если оно есть. */
export function topModal(): HTMLElement | null {
  return stack.at(-1) ?? null
}

const FOCUSABLE = 'a[href], button, input, select, textarea, [tabindex]'

function reachable(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (el) =>
      el.tabIndex >= 0 &&
      !(el as HTMLButtonElement).disabled &&
      !el.closest('[hidden]') &&
      (el.checkVisibility?.() ?? true),
  )
}

/** Куда вернуть фокус. Пункт меню исчезает вместе с меню, поэтому запасной
 *  адрес - кнопка, которая это меню открыла. */
function openers(): HTMLElement[] {
  const from = document.activeElement
  if (!(from instanceof HTMLElement) || from === document.body) return []
  const menu = from.closest('.menu-wrap')?.querySelector<HTMLElement>('button')
  return menu ? [from, menu] : [from]
}

export function ModalBackdrop({
  children,
  className = '',
  onMouseDown,
}: {
  children: ReactNode
  className?: string
  onMouseDown?: (event: MouseEvent) => void
}) {
  const root = useRef<HTMLDivElement>(null)
  // При первой отрисовке, а не в эффекте: autoFocus внутри окна срабатывает
  // раньше эффектов, и кто открыл окно, было бы уже не узнать.
  const [back] = useState(openers)

  useEffect(() => {
    const me = root.current
    if (!me) return
    const box = me.querySelector<HTMLElement>('[aria-modal]') ?? me
    box.tabIndex = -1
    stack.push(me)
    const mine = () => stack.at(-1) === me
    if (!me.contains(document.activeElement)) box.focus({ preventScroll: true })

    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Tab' || !mine()) return
      const items = reachable(me)
      const at = document.activeElement
      const first = items[0] ?? box
      const last = items.at(-1) ?? box
      const inside = me.contains(at) && at !== box
      const next = event.shiftKey
        ? !inside || at === first ? last : null
        : !me.contains(at) || at === last || items.length === 0 ? first : null
      if (!next) return
      event.preventDefault()
      next.focus()
    }
    // Фокус уводит и сама страница ("/" ставит курсор в поиск под окном).
    const onFocus = (event: FocusEvent) => {
      const target = event.target as HTMLElement
      if (!mine() || me.contains(target)) return
      // autoFocus окна, открытого поверх, срабатывает раньше, чем это окно
      // попадает в стопку: отобранный у него фокус уже не вернулся бы в поле.
      const above = target.closest?.<HTMLElement>('.modal-backdrop')
      if (above && !stack.includes(above)) return
      box.focus({ preventScroll: true })
    }
    document.addEventListener('keydown', onKey, true)
    document.addEventListener('focusin', onFocus)
    return () => {
      document.removeEventListener('keydown', onKey, true)
      document.removeEventListener('focusin', onFocus)
      const at = stack.indexOf(me)
      if (at >= 0) stack.splice(at, 1)
      // Не сразу: окно закрывают и клавишей Enter, и кнопка, получившая фокус
      // посреди этого нажатия, сработала бы от него же.
      window.setTimeout(() => {
        const now = document.activeElement
        if (now && now !== document.body) return
        const top = stack.at(-1)
        back
          .find((el) => el.isConnected && (!top || top.contains(el)))
          ?.focus({ preventScroll: true })
      })
    }
  }, [back])

  // Одно окно сменилось другим в той же подложке: поле с фокусом исчезло, и
  // программа чтения с экрана нового окна не заметила бы. Фокус - на само окно,
  // не на кнопку: второй Enter закрыл бы одноразовый секрет.
  useEffect(() => {
    const me = root.current
    if (!me || stack.at(-1) !== me) return
    const at = document.activeElement
    if (at && at !== document.body) return
    me.querySelector<HTMLElement>('[aria-modal]')?.focus({ preventScroll: true })
  })

  return (
    <div
      ref={root}
      className={`modal-backdrop${className ? ` ${className}` : ''}`}
      onMouseDown={onMouseDown}
    >
      {children}
    </div>
  )
}
