import { useEffect, useRef, type ReactNode } from 'react'

/* Отказ внизу длинного окна. Кнопки прилипают к нижнему краю, а строка над
 * ними - нет: в "Редактировать все" отказ оказывался на два экрана ниже, и
 * несработавшее "Сохранить" выглядело как удачное. */
export function FormAlert({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null)
  useEffect(() => {
    root.current?.scrollIntoView?.({ block: 'nearest' })
  }, [])
  return (
    <div ref={root} role="alert" className="form-alert stack-tight">
      {children}
    </div>
  )
}
