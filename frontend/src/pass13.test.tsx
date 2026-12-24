/* Второй аудит 1.2.5: окна и фокус, буфер обмена, отказы в длинных списках,
 * очередь правок, сочетания клавиш под окном. */

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import { AccessPage } from './AccessPage'
import App from './App'
import { AuthProvider, toAuth } from './auth'
import { copyToClipboard } from './clipboard'
import { DialogProvider, useDialogs } from './Dialogs'
import { EnvironmentPage } from './EnvironmentPage'
import { I18nProvider } from './i18n'
import { leaveGuard } from './leave'
import { MigratePage } from './MigratePage'
import { ModalBackdrop } from './ModalBackdrop'
import { OpsPage } from './OpsPage'
import { ProjectsPage } from './ProjectsPage'
import { BulkEditModal, ImportModal } from './SecretModals'
import { ServerPage } from './ServerPage'
import { UsersPage } from './UsersPage'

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
const person = (id: number, username: string) =>
  ({ id, username, role: 'developer', role_title: '', disabled: false, totp_enabled: false, allow_ips: '', created_at: '' }) as api.PanelUser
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

describe('буфер обмена без navigator.clipboard', () => {
  afterEach(() => { delete (document as { execCommand?: unknown }).execCommand })

  it('из окна копируется сам текст, а фокус возвращается', async () => {
    let copied = ''
    ;(document as { execCommand?: unknown }).execCommand = () => {
      const at = document.activeElement
      copied = at instanceof HTMLTextAreaElement ? at.value : ''
      return true
    }
    wrap(<ModalBackdrop><div role="dialog" aria-modal="true"><button>ok</button></div></ModalBackdrop>)
    screen.getByRole('button', { name: 'ok' }).focus()
    expect(await copyToClipboard('one-time-secret')).toBe(true)
    expect(copied).toBe('one-time-secret')
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'ok' }))
    expect(document.querySelector('textarea')).toBeNull()
  })
})

describe('окна', () => {
  it('поле окна, открытого поверх другого, получает фокус', async () => {
    wrap(<ModalBackdrop><div role="dialog" aria-modal="true"><button>ok</button></div></ModalBackdrop>)
    act(() => { void dialogs.ask({ title: 'Имя', fields: [{ name: 'a', label: 'Поле' }] }) })
    await settle(2)
    expect(document.activeElement).toBe(screen.getByLabelText('Поле'))
  })

  it('поздний отказ не закрывает окно с набранным', async () => {
    wrap(null)
    act(() => { void dialogs.ask({ title: 'Описание', fields: [{ name: 'a', label: 'Поле' }] }) })
    fireEvent.change(screen.getByLabelText('Поле'), { target: { value: 'typed' } })
    act(() => { void dialogs.notify('Не получилось', 'нет связи') })
    expect((screen.getByLabelText('Поле') as HTMLInputElement).value).toBe('typed')
    expect(screen.getByRole('status').textContent).toContain('Не получилось: нет связи')
  })

  it('вытесненный вопрос отвечает отказом, а не ждет вечно', async () => {
    wrap(null)
    let first: unknown = 'waiting'
    act(() => { void dialogs.confirm({ title: 'A', submit: 'a' }).then((v) => { first = v }) })
    act(() => { void dialogs.confirm({ title: 'B', submit: 'b' }) })
    await settle(1)
    expect(first).toBeFalsy()
  })
})

describe('приложение под открытым вопросом', () => {
  async function openApp() {
    vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
    vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
    vi.spyOn(api, 'me').mockResolvedValue(OWNER)
    wrap(<App />)
    await settle()
  }

  it('сочетания клавиш молчат', async () => {
    await openApp()
    act(() => { void dialogs.ask({ title: 'Новая', fields: [{ name: 'a', label: 'Поле' }] }) })
    fireEvent.keyDown(document.body, { key: 'k', ctrlKey: true })
    fireEvent.keyDown(document.body, { key: 'g' })
    fireEvent.keyDown(document.body, { key: 'u' })
    await settle(2)
    expect(document.querySelector('.palette-backdrop')).toBeNull()
    expect(window.location.pathname).toBe('/')
    act(() => dialogs.cancel())
    fireEvent.keyDown(document.body, { key: 'k', ctrlKey: true })
    await settle(1)
    expect(document.querySelector('.palette-backdrop')).not.toBeNull()
  })

  it('"назад" закрывает вопрос прежней страницы отказом', async () => {
    await openApp()
    let answer: unknown = 'waiting'
    act(() => { void dialogs.confirm({ title: 'Удалить группу?', submit: 'Удалить' }).then((v) => { answer = v }) })
    act(() => { window.dispatchEvent(new PopStateEvent('popstate')) })
    await settle(1)
    expect(answer).toBeFalsy()
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('срок бездействия из соседней вкладки действует здесь', async () => {
    vi.useFakeTimers()
    vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
    vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
    vi.spyOn(api, 'me').mockResolvedValue(OWNER)
    wrap(<App />)
    const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    await tick(200)
    localStorage.setItem('sekvyr_idle_minutes', '1')
    act(() => { window.dispatchEvent(new StorageEvent('storage', { key: 'sekvyr_idle_minutes' })) })
    // Набор здесь ставит общую отметку: соседняя вкладка по нему не выйдет.
    localStorage.removeItem('sekvyr_active_at')
    await tick(6_000)
    fireEvent.keyDown(document.body, { key: 'a' })
    expect(Number(localStorage.getItem('sekvyr_active_at'))).toBeGreaterThan(0)
    await tick(91_000)
    expect(screen.getByText('Вход в панель')).toBeTruthy()
  })
})

describe('страница окружения', () => {
  const line = (name: string) => screen.getByText(name, { selector: '.key-name .mono' }).closest('.key-row') as HTMLElement

  it('двойной щелчок не подтверждает следующую правку', async () => {
    const waiting = ['A_ONE', 'B_TWO'].map(
      (name) => ({ name, path: '/', version: 2, author: 'bob', comment: '', created_at: '', deleted: false }) as api.PendingRow,
    )
    vi.spyOn(api, 'listSecrets').mockResolvedValue([row('ONE')])
    const pending = vi.spyOn(api, 'listPending').mockResolvedValue(waiting)
    const answer = deferred<api.SecretRow>()
    const approve = vi.spyOn(api, 'approveSecret').mockReturnValue(answer.promise as never)
    wrap(<EnvironmentPage envId={2} projectId={3} />)
    await screen.findByText('A_ONE')
    const buttons = () => screen.getAllByRole('button', { name: 'Подтвердить' }) as HTMLButtonElement[]
    fireEvent.click(buttons()[0])
    fireEvent.click(buttons()[0])
    const ask = await screen.findByRole('alertdialog')
    expect(ask.textContent).toContain('A_ONE · bob')
    click('Подтвердить', ask)
    await settle(1)
    expect(buttons().every((b) => b.disabled)).toBe(true)
    fireEvent.click(buttons()[1])
    pending.mockResolvedValue([waiting[1]])
    await act(async () => { answer.resolve(row('A_ONE')) })
    await settle()
    expect(approve).toHaveBeenCalledTimes(1)
    expect(buttons()[0].disabled).toBe(false)
  })

  it('черновик ключа, который удалил коллега, продолжается в окне', async () => {
    const list = vi.spyOn(api, 'listSecrets').mockResolvedValue([row('ONE'), row('TWO')])
    vi.spyOn(api, 'readSecret').mockImplementation(async (_env, name) => ({ ...row(name), value: 'value' }) as api.SecretValue)
    vi.spyOn(api, 'putSecret').mockResolvedValue(row('TWO', { version: 2 }))
    wrap(<EnvironmentPage envId={2} projectId={3} />)
    await screen.findByText('ONE')
    for (const [name, text] of [['ONE', 'half an hour of work'], ['TWO', 'new']]) {
      fireEvent.click(within(line(name)).getByTitle('показать и править'))
      await waitFor(() => expect(line(name).querySelector('textarea')).toBeTruthy())
      fireEvent.change(line(name).querySelector('textarea')!, { target: { value: text } })
    }
    list.mockResolvedValue([row('TWO', { version: 2 })])
    click('Сохранить', line('TWO'))
    const dialog = await screen.findByRole('dialog')
    expect((within(dialog).getByRole('textbox', { name: 'Значение' }) as HTMLTextAreaElement).value).toBe('half an hour of work')
  })

  it('смена родителя перечитывает ключи', async () => {
    const list = vi.spyOn(api, 'listSecrets').mockResolvedValue([row('ONE')])
    const page = (parent: string) => (
      <I18nProvider><DialogProvider><EnvironmentPage envId={2} projectId={3} parentName={parent} /></DialogProvider></I18nProvider>
    )
    const { rerender } = render(page('dev'))
    await settle()
    const before = list.mock.calls.length
    rerender(page('stage'))
    await settle(2)
    expect(list.mock.calls.length).toBe(before + 1)
  })
})

describe('доступ и учетные записи', () => {
  it('"Выдать доступ": отказ в окне, двойной щелчок - один запрос', async () => {
    for (const name of ['listPolicies', 'listGroups', 'listProjects', 'listMachines'] as const) {
      vi.spyOn(api, name).mockResolvedValue([])
    }
    vi.spyOn(api, 'listUsers').mockResolvedValue([person(5, 'bob')])
    const answer = deferred<never>()
    const create = vi.spyOn(api, 'createPolicy').mockReturnValue(answer.promise)
    wrap(<AccessPage onOpenServer={() => {}} />)
    await settle()
    fireEvent.click(screen.getAllByRole('button', { name: 'Выдать доступ' })[0])
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Учётная запись'), { target: { value: '5' } })
    click('Выдать доступ', dialog)
    click('Выдать доступ', dialog)
    await act(async () => { answer.reject(new Error('Панель заперта')) })
    await settle(2)
    expect(create).toHaveBeenCalledTimes(1)
    expect(within(screen.getByRole('dialog')).getByText('Панель заперта')).toBeTruthy()
  })

  it('отказ "Отключить" виден окном, а не строкой наверху', async () => {
    vi.spyOn(api, 'listUsers').mockResolvedValue([person(5, 'bob')])
    vi.spyOn(api, 'userDependents').mockResolvedValue({ machines: 0, clusters: 0, proposals: 0 })
    vi.spyOn(api, 'updateUser').mockRejectedValue(new Error('нет права'))
    wrap(<UsersPage />)
    await settle()
    fireEvent.click(screen.getByLabelText('Меню'))
    click('Отключить')
    click('Отключить', await screen.findByRole('alertdialog'))
    await settle(2)
    expect(screen.getByRole('alertdialog').textContent).toContain('нет права')
  })

  it('занятое имя проекта не стирает набранное', async () => {
    vi.spyOn(api, 'listProjects').mockResolvedValue([])
    vi.spyOn(api, 'createProject').mockRejectedValue(new Error('уже есть'))
    wrap(<ProjectsPage onOpen={() => {}} onOpenServers={() => {}} />)
    await settle()
    fireEvent.click(screen.getAllByRole('button', { name: 'Новый проект' })[0])
    fireEvent.change(await screen.findByLabelText(/^Имя/), { target: { value: 'billing-api' } })
    click('Создать')
    await settle(2)
    expect((screen.getByLabelText(/^Имя/) as HTMLInputElement).value).toBe('billing-api')
    expect(screen.getByText('уже есть')).toBeTruthy()
  })
})

describe('обслуживание, сервер, перенос', () => {
  it('ошибка канала при проверке оповещений остается на экране', async () => {
    vi.spyOn(api, 'getAlerts').mockResolvedValue({ telegram_token: '•••', telegram_chat: '1', webhook: '', audit_webhook: '', enabled: true, from_env: [] } as unknown as Awaited<ReturnType<typeof api.getAlerts>>)
    vi.spyOn(api, 'getBackupState').mockResolvedValue({} as Awaited<ReturnType<typeof api.getBackupState>>)
    vi.spyOn(api, 'testAlerts').mockResolvedValue({ sent: false, errors: ['chat not found'] })
    wrap(<OpsPage />)
    await settle()
    fireEvent.click(screen.getByRole('button', { name: /Проверить/ }))
    await settle()
    expect(screen.getByText('chat not found')).toBeTruthy()
  })

  it('опрос страницы сервера не стирает отказ действия', async () => {
    vi.useFakeTimers()
    vi.spyOn(api, 'agentLatest').mockResolvedValue('1.0.0')
    vi.spyOn(api, 'listProjects').mockResolvedValue([])
    vi.spyOn(api, 'listPolicies').mockResolvedValue([])
    const list = vi.spyOn(api, 'listMachines').mockResolvedValue([
      { id: 5, name: 'web-1', client_id: 'c', cluster: '', environments: [], apps: [], disabled: false, allow_ips: '', applied: '', last_seen_at: '', expires_at: '' } as unknown as api.Machine,
    ])
    vi.spyOn(api, 'updateMachine').mockRejectedValue(new Error('нет права'))
    wrap(<ServerPage name="web-1" id={5} onBack={() => {}} onGo={() => {}} />)
    const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    await tick(10)
    fireEvent.click(screen.getAllByLabelText('Меню')[0])
    click('Выключить')
    await tick(10)
    const before = list.mock.calls.length
    await tick(41_000)
    expect(list.mock.calls.length).toBeGreaterThan(before)
    expect(screen.getByText('нет права')).toBeTruthy()
  })

  it('уход посреди переноса спрашивает', async () => {
    vi.spyOn(api, 'listAllEnvironments').mockResolvedValue([{ id: 1, name: 'stage', project_slug: 'shop', group_slug: '' } as unknown as api.EnvBrief])
    vi.spyOn(api, 'previewMigration').mockResolvedValue({ rows: [{ path: '/', name: 'A', action: 'создать', reason: '', size: 1 }], total: 1, create: 1, update: 0, same: 0, write: 0, skip: 0, note: '' } as unknown as api.MigratePreview)
    const answer = deferred<Awaited<ReturnType<typeof api.applyMigration>>>()
    vi.spyOn(api, 'applyMigration').mockReturnValue(answer.promise)
    wrap(<MigratePage />)
    await settle()
    fireEvent.change(screen.getByPlaceholderText('https://app.infisical.com'), { target: { value: 'https://x' } })
    fireEvent.click(screen.getByText('Посмотреть, что будет'))
    await settle()
    expect(leaveGuard()).toBeNull()
    fireEvent.click(screen.getByText('Перенести'))
    await settle(1)
    expect(leaveGuard()).not.toBeNull()
    await act(async () => { answer.resolve({ created: 1, updated: 0, skipped: [] }) })
    expect(leaveGuard()).toBeNull()
  })
})

describe('импорт и общее окно', () => {
  it('слишком большой файл отклоняется до отправки', async () => {
    const send = vi.spyOn(api, 'importEnv')
    wrap(<ImportModal envId={1} onClose={() => {}} onDone={() => {}} />)
    fireEvent.change(screen.getByLabelText('Содержимое файла'), { target: { value: 'A='.padEnd(1_000_001, 'x') } })
    click('Импортировать')
    expect(screen.getByText(/больше миллиона символов/)).toBeTruthy()
    expect(send).not.toHaveBeenCalled()
  })

  it('поле общего окна названо именем ключа', async () => {
    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ ...row('DB_PASSWORD'), value: 'v' }] as never)
    wrap(<BulkEditModal envId={1} subject="shop/prod" filename="x.env" canWrite onClose={() => {}} onChanged={() => {}} />)
    expect(await screen.findByRole('textbox', { name: 'DB_PASSWORD' })).toBeTruthy()
  })
})
