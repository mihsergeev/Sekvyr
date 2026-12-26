/* Третий аудит, 1.2.6: оборванные ответы, одноразовые секреты, черновики,
 * отказы под прилипшими кнопками. */

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import App from './App'
import { AuthProvider, toAuth } from './auth'
import { DialogProvider, useDialogs } from './Dialogs'
import { EnvironmentPage } from './EnvironmentPage'
import { I18nProvider } from './i18n'
import { leaveGuard } from './leave'
import { ServersPage } from './ServersPage'
import { BulkEditModal, ImportModal, SpreadModal } from './SecretModals'

const OWNER = { username: 'alice', role: 'owner', level: 40, role_title: 'Владелец', totp_enabled: false } as api.Me
const ALL = { list: true, read: true, write: true, delete: true, rotate: true, approve: true } as api.Permissions

let dialogs!: ReturnType<typeof useDialogs>
function Probe() {
  dialogs = useDialogs()
  return null
}

function wrap(node: ReactNode) {
  return render(
    <I18nProvider>
      <AuthProvider value={toAuth(OWNER)}>
        <DialogProvider>
          <Probe />
          {node}
        </DialogProvider>
      </AuthProvider>
    </I18nProvider>,
  )
}

async function settle(n = 6) {
  for (let i = 0; i < n; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5))
    })
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

const row = (name: string, extra: Partial<api.SecretRow> = {}) =>
  ({ name, path: '/', version: 1, updated_by: 'a', updated_at: '', multiline: false, note: '', expires_at: '', ...extra }) as api.SecretRow
const click = (name: string | RegExp, root: HTMLElement = document.body) =>
  fireEvent.click(within(root).getByRole('button', { name }))

beforeEach(() => {
  ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} }
  window.matchMedia ??= ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} })) as unknown as typeof window.matchMedia
  api.setToken('test-token')
  vi.stubGlobal('fetch', async () => Response.json([]))
  vi.spyOn(api, 'myPermissions').mockResolvedValue(ALL)
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  for (const name of ['sekvyr_token', 'sekvyr_idle_minutes', 'sekvyr_active_at']) localStorage.removeItem(name)
  window.history.replaceState(null, '', '/')
  document.body.innerHTML = ''
})

describe('ответ сервера', () => {
  const cut = () => new Response('[{"id":1,"na', { status: 200, headers: { 'Content-Type': 'application/json' } })

  it('оборванное тело - отказ, а не пустые данные', async () => {
    vi.stubGlobal('fetch', async () => cut())
    await expect(api.listProjects()).rejects.toMatchObject({ status: 0, message: expect.stringContaining('Нет связи') })
    await expect(api.rotateMachineSecret(1)).rejects.toMatchObject({ status: 0, message: expect.stringContaining('проверьте, записалось ли') })
  })

  it('слишком длинное поле названо по-русски', async () => {
    vi.stubGlobal('fetch', async () => Response.json(
      { detail: [{ type: 'string_too_long', loc: ['body', 'description'], msg: 'String should have at most 300 characters' }] },
      { status: 422 },
    ))
    await expect(api.listProjects()).rejects.toThrow('Поле description: не длиннее 300 символов')
  })
})

describe('одноразовый секрет', () => {
  it('ждет закрытия другого окна и не вытесняется следующим', async () => {
    wrap(null)
    act(() => { void dialogs.ask({ title: 'Описание', fields: [{ name: 'a', label: 'Поле' }] }) })
    act(() => { void dialogs.notify('Секрет сервера', 'Секрет: abcdefghijklmnop', true) })
    expect(screen.queryByText('abcdefghijklmnop')).toBeNull()
    act(() => dialogs.cancel())
    expect(screen.getByText('abcdefghijklmnop')).toBeTruthy()
    act(() => { void dialogs.confirm({ title: 'Другое', submit: 'да' }) })
    expect(screen.queryByText('abcdefghijklmnop')).toBeNull()
    click('Отмена')
    expect(screen.getByText('abcdefghijklmnop')).toBeTruthy()
    let closed = false
    void dialogs.whenClosed().then(() => { closed = true })
    click('Понятно')
    await settle(1)
    expect(closed).toBe(true)
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('конец сессии убирает и то, что ждало очереди', async () => {
    wrap(null)
    act(() => { void dialogs.ask({ title: 'Описание', fields: [{ name: 'a', label: 'Поле' }] }) })
    act(() => { void dialogs.notify('Секрет сервера', 'Секрет: abcdefghijklmnop', true) })
    act(() => dialogs.dismiss())
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('"назад" не закрывает ни его, ни окно с набранным', async () => {
    vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
    vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
    vi.spyOn(api, 'me').mockResolvedValue(OWNER)
    wrap(<App />)
    await settle()
    const back = async () => {
      act(() => { window.dispatchEvent(new PopStateEvent('popstate')) })
      await settle(1)
    }
    act(() => { void dialogs.notify('Секрет сервера', 'Секрет: abcdefghijklmnop', true) })
    await back()
    expect(screen.getByText('abcdefghijklmnop')).toBeTruthy()
    click('Понятно')
    act(() => { void dialogs.ask({ title: 'Описание', fields: [{ name: 'a', label: 'Поле' }] }) })
    fireEvent.change(screen.getByLabelText('Поле'), { target: { value: 'typed' } })
    await back()
    expect((screen.getByLabelText('Поле') as HTMLInputElement).value).toBe('typed')
    act(() => dialogs.cancel())
    expect(leaveGuard()).toBeNull()
  })
})

describe('черновики окружения', () => {
  const line = (name: string) => screen.getByText(name, { selector: '.key-name .mono' }).closest('.key-row') as HTMLElement
  const value = (root: HTMLElement) => (within(root).getByRole('textbox', { name: 'Значение' }) as HTMLTextAreaElement).value

  async function openPage(...names: string[]) {
    const list = vi.spyOn(api, 'listSecrets').mockResolvedValue(names.map((name) => row(name)))
    vi.spyOn(api, 'readSecret').mockImplementation(async (_env, name) => ({ ...row(name), value: 'value' }) as api.SecretValue)
    wrap(<EnvironmentPage envId={2} projectId={3} />)
    await screen.findByText(names[0])
    return list
  }
  async function type(name: string, text: string) {
    fireEvent.click(within(line(name)).getByTitle('показать и править'))
    await waitFor(() => expect(line(name).querySelector('textarea')).toBeTruthy())
    fireEvent.change(line(name).querySelector('textarea')!, { target: { value: text } })
  }
  const menu = (name: string, item: string) => {
    fireEvent.click(within(line(name)).getByLabelText('Меню'))
    click(item)
  }

  it('два ключа удалил коллега: окна открываются по очереди', async () => {
    const list = await openPage('ONE', 'TWO', 'SAVED')
    vi.spyOn(api, 'putSecret').mockResolvedValue(row('SAVED', { version: 2 }))
    await type('ONE', 'first draft')
    await type('TWO', 'second draft')
    await type('SAVED', 'new')
    list.mockResolvedValue([row('SAVED', { version: 2 })])
    click('Сохранить', line('SAVED'))
    expect(value(await screen.findByRole('dialog'))).toBe('first draft')
    click('Отмена', screen.getByRole('dialog'))
    click('Закрыть', await screen.findByRole('alertdialog'))
    await waitFor(() => expect(value(screen.getByRole('dialog'))).toBe('second draft'))
  })

  it('удалил, вернул, а потом удалил коллега: набранное остается', async () => {
    const list = await openPage('ONE', 'SAVED')
    vi.spyOn(api, 'deleteSecret').mockResolvedValue(undefined as never)
    vi.spyOn(api, 'putSecret').mockResolvedValue(row('SAVED', { version: 2 }))
    menu('ONE', 'Удалить')
    list.mockResolvedValue([row('SAVED')])
    click('Удалить', await screen.findByRole('alertdialog'))
    await waitFor(() => expect(screen.queryByText('ONE', { selector: '.key-name .mono' })).toBeNull())
    vi.spyOn(api, 'secretHistory').mockResolvedValue([{ version: 2, deleted: true, status: '' }, { version: 1, deleted: false, status: '' }] as never)
    vi.spyOn(api, 'rollbackSecret').mockResolvedValue(row('ONE', { version: 3 }) as never)
    list.mockResolvedValue([row('ONE', { version: 3 }), row('SAVED')])
    click('Вернуть')
    await screen.findByText('ONE', { selector: '.key-name .mono' })
    await type('ONE', 'after restore')
    await type('SAVED', 'new')
    list.mockResolvedValue([row('SAVED', { version: 2 })])
    click('Сохранить', line('SAVED'))
    expect(value(await screen.findByRole('dialog'))).toBe('after restore')
  })

  it('конфликт под открытым вопросом ждет в строке', async () => {
    await openPage('ONE')
    const answer = deferred<never>()
    vi.spyOn(api, 'putSecret').mockReturnValue(answer.promise)
    await type('ONE', 'mine')
    click('Сохранить', line('ONE'))
    act(() => { void dialogs.ask({ title: 'Описание', fields: [{ name: 'a', label: 'Поле' }] }) })
    await act(async () => { answer.reject(new api.ApiError('ключ изменили', 409, { conflict: 'version', current_version: 5 })) })
    await settle(2)
    expect(screen.getAllByRole('dialog')).toHaveLength(1)
    expect(line('ONE').textContent).toContain('ключ изменили')
    expect(line('ONE').querySelector('textarea')!.value).toBe('mine')
  })

  it('отказ в сроке действия оставляет окно с описанием', async () => {
    await openPage('ONE')
    vi.spyOn(api, 'setSecretMeta').mockRejectedValue(new Error('Не разобрал дату'))
    menu('ONE', 'Описание и срок действия')
    fireEvent.change(await screen.findByLabelText('Описание'), { target: { value: 'bot token' } })
    click('Сохранить', screen.getByRole('dialog'))
    expect((await screen.findByRole('alert')).textContent).toBe('Не разобрал дату')
    expect((screen.getByLabelText('Описание') as HTMLInputElement).value).toBe('bot token')
  })

  it('перенос, прерванный отказом, продолжается с оставшихся', async () => {
    await openPage('ONE', 'TWO')
    const move = vi.spyOn(api, 'renameSecret')
      .mockResolvedValueOnce({ ...row('ONE', { path: '/x', version: 2 }) } as never)
      .mockRejectedValueOnce(new Error('занято'))
      .mockResolvedValue({ ...row('TWO', { path: '/x', version: 2 }) } as never)
    click('Выбрать')
    for (const box of screen.getAllByRole('checkbox')) if (!(box as HTMLInputElement).checked) fireEvent.click(box)
    click('Перенести в папку')
    fireEvent.change(await screen.findByLabelText('Папка'), { target: { value: '/x' } })
    click('Перенести', screen.getByRole('dialog'))
    expect((await screen.findByRole('alert')).textContent).toBe('TWO: занято')
    click('Перенести', screen.getByRole('dialog'))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(move.mock.calls.map(([, body]) => body.name)).toEqual(['ONE', 'TWO', 'TWO'])
  })
})

describe('отказы и опрос', () => {
  it('отказ в длинном окне прокручивается на экран', async () => {
    const seen = vi.fn()
    ;(HTMLElement.prototype as { scrollIntoView?: unknown }).scrollIntoView = seen
    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ ...row('A'), value: 'v' }] as never)
    vi.spyOn(api, 'putSecret').mockRejectedValue(new Error('сейф заперт'))
    wrap(<BulkEditModal envId={1} subject="shop/prod" filename="x.env" canWrite onClose={() => {}} onChanged={() => {}} />)
    fireEvent.change(await screen.findByRole('textbox', { name: 'A' }), { target: { value: 'w' } })
    click(/^Сохранить/)
    expect((await screen.findByRole('alert')).textContent).toContain('сейф заперт')
    expect(seen).toHaveBeenCalled()
    delete (HTMLElement.prototype as { scrollIntoView?: unknown }).scrollIntoView
  })

  it('копирование в другие окружения не закрыть посреди записи', async () => {
    const answer = deferred<never>()
    vi.spyOn(api, 'spreadSecret').mockReturnValue(answer.promise)
    const onClose = vi.fn()
    wrap(<SpreadModal envId={1} secret={row('A')} targets={[{ id: 2, name: 'prod' }]} onClose={onClose} onDone={() => {}} />)
    fireEvent.click(screen.getByRole('checkbox'))
    click(/^Записать/)
    fireEvent.keyDown(document.body, { key: 'Escape' })
    await act(async () => { answer.reject(new Error('нет права')) })
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByRole('alert').textContent).toBe('нет права')
  })

  it('второй текст импорта спрашивает перед закрытием', async () => {
    vi.spyOn(api, 'importEnv').mockResolvedValue({ created: 1, updated: 0, skipped: [] } as never)
    wrap(<ImportModal envId={1} onClose={() => {}} onDone={() => {}} />)
    fireEvent.change(screen.getByLabelText('Содержимое файла'), { target: { value: 'A=1' } })
    click('Импортировать')
    await settle(2)
    expect(leaveGuard()).toBeNull()
    fireEvent.change(screen.getByLabelText('Содержимое файла'), { target: { value: 'B=2' } })
    expect(leaveGuard()).not.toBeNull()
  })

  it('опрос списка серверов не стирает отказ действия', async () => {
    vi.useFakeTimers()
    const tick = (n: number) => act(async () => { await vi.advanceTimersByTimeAsync(n) })
    vi.spyOn(api, 'agentLatest').mockResolvedValue('1.0.0')
    vi.spyOn(api, 'listClusters').mockResolvedValue([])
    vi.spyOn(api, 'listProjects').mockResolvedValue([])
    vi.spyOn(api, 'createEnrollToken').mockRejectedValue(new Error('нет права'))
    const list = vi.spyOn(api, 'listMachines').mockResolvedValue([])
    wrap(<ServersPage onOpen={() => {}} />)
    await tick(10)
    fireEvent.click(screen.getAllByRole('button', { name: 'Подключить сервер' })[0])
    await tick(10)
    click('Создать токен')
    await tick(10)
    const before = list.mock.calls.length
    await tick(41_000)
    expect(list.mock.calls.length).toBeGreaterThan(before)
    expect(screen.getByText('нет права')).toBeTruthy()
  })

  it('плашка "заперта" уходит сама', async () => {
    vi.useFakeTimers()
    const tick = (n: number) => act(async () => { await vi.advanceTimersByTimeAsync(n) })
    vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
    const health = vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: true, timezone: 'UTC' })
    vi.spyOn(api, 'me').mockResolvedValue(OWNER)
    wrap(<App />)
    await tick(50)
    expect(document.body.textContent).toMatch(/заперт/i)
    health.mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
    await tick(90_000)
    expect(document.body.textContent).not.toMatch(/заперт/i)
  })
})
