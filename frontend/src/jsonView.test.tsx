/* JSON в значении: показ с отступами, сохранение одной строкой, конфиг
 * окружения целиком. */

import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import { ConfigViewModal } from './ConfigView'
import { DialogProvider } from './Dialogs'
import { EnvironmentPage } from './EnvironmentPage'
import { I18nProvider } from './i18n'

function wrap(node: ReactNode) {
  return render(
    <I18nProvider>
      <DialogProvider>{node}</DialogProvider>
    </I18nProvider>,
  )
}

const RAW = '{"db":{"dsn":"pgsql:host=db","id":12345678901234567890},"list":[1.0,"a\\/b"]}'

function row(name: string): api.SecretRow {
  return {
    name, path: '/', version: 3, updated_by: '', updated_at: '', multiline: false, note: '', expires_at: '',
  }
}

beforeEach(() => {
  ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} }
  window.matchMedia ??= ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} })) as unknown as typeof window.matchMedia
  api.setToken('test-token')
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.removeItem('sekvyr_token')
  document.body.innerHTML = ''
})

function page(perms: Record<string, boolean>) {
  vi.stubGlobal('fetch', async (url: string) => Response.json(url.endsWith('/permissions') ? perms : []))
  vi.spyOn(api, 'listSecrets').mockResolvedValue([row('APP__APP_COMPONENTS_JSON')])
  vi.spyOn(api, 'readSecret').mockResolvedValue({ ...row('APP__APP_COMPONENTS_JSON'), value: RAW })
  return wrap(<EnvironmentPage envId={2} projectId={3} />)
}

const field = () => document.querySelector('textarea.value-inline') as HTMLTextAreaElement

describe('JSON в строке списка', () => {
  it('раскрывается с отступами, без правки не сохраняется', async () => {
    const put = vi.spyOn(api, 'putSecret')
    page({ list: true, read: true, write: true })
    fireEvent.click(await screen.findByTitle('показать и править'))
    await waitFor(() => expect(field()).toBeTruthy())
    expect(field().value).toContain('\n  "db": {\n    "dsn": "pgsql:host=db",')
    expect(field().value).toContain('12345678901234567890')
    // Не изменено - кнопки "Сохранить" нет, только "Скрыть" и переключатель.
    expect(screen.queryByRole('button', { name: 'Сохранить' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Как текст' }))
    expect(field().value).toBe(RAW)
    fireEvent.click(screen.getByRole('button', { name: 'Как JSON' }))
    expect(field().value).toContain('\n')
    expect(put).not.toHaveBeenCalled()
  })

  it('правка с отступами уходит одной строкой, остальное байт в байт', async () => {
    const put = vi.spyOn(api, 'putSecret').mockResolvedValue({ ...row('APP__APP_COMPONENTS_JSON'), version: 4 })
    page({ list: true, read: true, write: true })
    fireEvent.click(await screen.findByTitle('показать и править'))
    await waitFor(() => expect(field()).toBeTruthy())
    fireEvent.change(field(), { target: { value: field().value.replace('host=db', 'host=db2') } })
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Сохранить' }))
    })
    expect(put).toHaveBeenCalledWith(2, {
      name: 'APP__APP_COMPONENTS_JSON',
      path: '/',
      value: RAW.replace('host=db', 'host=db2'),
      expected_version: 3,
    })
  })

  it('сломанный JSON не сохраняется', async () => {
    const put = vi.spyOn(api, 'putSecret')
    page({ list: true, read: true, write: true })
    fireEvent.click(await screen.findByTitle('показать и править'))
    await waitFor(() => expect(field()).toBeTruthy())
    fireEvent.change(field(), { target: { value: field().value.replace('"list"', 'list') } })
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Сохранить' }))
    })
    expect(put).not.toHaveBeenCalled()
    expect(screen.getByText(/JSON с ошибкой/)).toBeTruthy()
  })

  it('только чтение - тоже с отступами', async () => {
    page({ list: true, read: true })
    fireEvent.click(await screen.findByTitle('показать значение'))
    const box = await waitFor(() => {
      const el = document.querySelector('pre.value-read')
      expect(el).toBeTruthy()
      return el as HTMLElement
    })
    expect(box.textContent).toContain('\n  "list": [\n    1.0,\n    "a\\/b"\n  ]')
  })
})

describe('копирование JSON', () => {
  it('открытый с отступами копируется с отступами, закрытый - одной строкой', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }))
    page({ list: true, read: true, write: true })
    const copy = await screen.findByRole('button', { name: 'Скопировать значение' })
    await act(async () => {
      fireEvent.click(copy)
    })
    expect(writeText).toHaveBeenLastCalledWith(RAW)

    fireEvent.click(screen.getByTitle('показать и править'))
    await waitFor(() => expect(field()).toBeTruthy())
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Скопировать значение' }))
    })
    expect(writeText).toHaveBeenLastCalledWith(field().value)
    expect(writeText.mock.lastCall?.[0]).toContain('\n  "db": {\n')

    fireEvent.click(screen.getByRole('button', { name: 'Как текст' }))
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Скопировать значение' }))
    })
    expect(writeText).toHaveBeenLastCalledWith(RAW)
  })
})

describe('конфиг целиком', () => {
  it('ключи собраны в дерево, раздел выбирается', async () => {
    vi.spyOn(api, 'readAllValues').mockResolvedValue([
      { name: 'APP__APP_COMPONENTS_JSON', path: '/', version: 1, value: RAW },
      { name: 'APP__NAME', path: '/', version: 1, value: 'shop' },
      { name: 'PARAMS__ADMIN_EMAIL', path: '/', version: 1, value: 'admin@example.invalid', inherited_from: 'base' },
    ])
    wrap(<ConfigViewModal envId={2} subject="demo · prod" onClose={() => {}} />)
    const text = await screen.findByTestId('config-text')
    const tree = JSON.parse(text.textContent ?? '')
    expect(tree.APP.APP_COMPONENTS_JSON.db.dsn).toBe('pgsql:host=db')
    expect(tree.PARAMS.ADMIN_EMAIL).toBe('admin@example.invalid')
    // Большое число не округлено: JSON вставлен теми же токенами.
    expect(text.textContent).toContain('12345678901234567890')
    expect(screen.getByText(/из родительского окружения/)).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'PARAMS' }))
    expect(screen.getByTestId('config-text').textContent).toBe('{\n  "ADMIN_EMAIL": "admin@example.invalid"\n}')
  })

  it('отказ сервера - только причина', async () => {
    vi.spyOn(api, 'readAllValues').mockRejectedValue(new api.ApiError('Нет доступа', 403))
    wrap(<ConfigViewModal envId={2} subject="" onClose={() => {}} />)
    expect(await screen.findByText('Нет доступа')).toBeTruthy()
    expect(screen.queryByTestId('config-text')).toBeNull()
  })

  it('значения пропадают с экрана по таймеру', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ name: 'APP__X', path: '/', version: 1, value: 'v' }])
    wrap(<ConfigViewModal envId={2} subject="" onClose={() => {}} />)
    await screen.findByTestId('config-text')
    // Текст уже на экране, а эффект с таймером мог еще не отработать.
    await act(async () => {})
    await act(async () => {
      vi.advanceTimersByTime(46_000)
    })
    expect(screen.queryByTestId('config-text')).toBeNull()
    expect(screen.getByRole('button', { name: 'Показать снова' })).toBeTruthy()
  })

  it('вид PHP: тот же раздел массивом, выбор запоминается', async () => {
    vi.spyOn(api, 'readAllValues').mockResolvedValue([
      { name: 'APP__APP_COMPONENTS_JSON', path: '/', version: 1, value: RAW },
      { name: 'PARAMS__ADMIN_EMAIL', path: '/', version: 1, value: 'admin@example.invalid' },
    ])
    const first = wrap(<ConfigViewModal envId={2} subject="" onClose={() => {}} />)
    await screen.findByTestId('config-text')
    fireEvent.click(screen.getByRole('button', { name: 'PHP' }))
    fireEvent.click(screen.getByRole('tab', { name: 'PARAMS' }))
    expect(screen.getByTestId('config-text').textContent).toBe(
      "<?php\n\nreturn [\n    'ADMIN_EMAIL' => 'admin@example.invalid',\n];\n",
    )
    fireEvent.click(screen.getByRole('tab', { name: 'APP' }))
    expect(screen.getByTestId('config-text').textContent).toContain("'id' => 12345678901234567890,")
    first.unmount()

    wrap(<ConfigViewModal envId={2} subject="" onClose={() => {}} />)
    expect((await screen.findByTestId('config-text')).textContent).toMatch(/^<\?php/)
    expect(screen.getByRole('button', { name: 'PHP' }).getAttribute('aria-pressed')).toBe('true')
    localStorage.removeItem('sekvyr.configFormat')
  })
})
