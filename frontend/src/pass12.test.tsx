/* Двенадцатый проход: черновики и открытые значения на странице окружения,
 * окна правки, фокус, журнал. */

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState, type ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import App from './App'
import { AuditPage } from './AuditPage'
import { AuthProvider, toAuth } from './auth'
import { ConfigViewModal } from './ConfigView'
import { buildTree, clashing, printTreePhp } from './configTree'
import { DialogProvider } from './Dialogs'
import { EnvironmentPage } from './EnvironmentPage'
import { ErrorBoundary } from './ErrorBoundary'
import { I18nProvider, useI18n } from './i18n'
import { isJsonText, prettyCandidate } from './jsonText'
import { leaveGuard } from './leave'
import { fromField, mixedLineEnds, toField } from './lineEnds'
import { LoginPage } from './LoginPage'
import { ProjectPage } from './ProjectPage'
import { ProjectSettingsModal } from './ProjectSettingsModal'
import { BulkEditModal, HIDE_AFTER_MS, ImportModal, SecretEditor, decodeEnvFile } from './SecretModals'
import * as serverTexts from './serverText'

const OWNER = { username: 'alice', role: 'owner', level: 40, role_title: 'Владелец', totp_enabled: false } as api.Me
const ALL = { list: true, read: true, write: true, delete: true, rotate: true, approve: true } as api.Permissions

function wrap(node: ReactNode) {
  return render(
    <I18nProvider>
      <DialogProvider>{node}</DialogProvider>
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

function row(name: string, version = 1, extra: Partial<api.SecretRow> = {}): api.SecretRow {
  return {
    name, path: '/', version, updated_by: 'a', updated_at: '', multiline: false, note: '', expires_at: '',
    ...extra,
  } as api.SecretRow
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

/** Спросит ли браузер про закрытие вкладки. */
function asksOnUnload(): boolean {
  const event = new Event('beforeunload', { cancelable: true })
  window.dispatchEvent(event)
  return event.defaultPrevented
}

const values: Record<string, string> = {}

async function openPage(rows: api.SecretRow[], extra: Partial<Parameters<typeof EnvironmentPage>[0]> = {}) {
  const list = vi.spyOn(api, 'listSecrets').mockResolvedValue(rows)
  vi.spyOn(api, 'readSecret').mockImplementation(async (_env, name) => ({ ...row(name), value: values[name] ?? 'value' }) as api.SecretValue)
  wrap(<EnvironmentPage envId={2} projectId={3} {...extra} />)
  await screen.findByText(rows[0].name)
  await settle(2)
  return list
}

const line = (name: string) => screen.getByText(name, { selector: '.key-name .mono' }).closest('.key-row') as HTMLElement
const field = (name: string) => line(name).querySelector('textarea') as HTMLTextAreaElement | null

async function reveal(name: string) {
  fireEvent.click(within(line(name)).getByTitle('показать и править'))
  await waitFor(() => expect(field(name)).toBeTruthy())
}

async function type(name: string, text: string) {
  if (!field(name)) await reveal(name)
  fireEvent.change(field(name)!, { target: { value: text } })
}

const escape = () => fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' })
const rowMenu = (name: string) => within(line(name)).getByRole('button', { name: 'Меню' })

beforeEach(() => {
  ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} }
  window.matchMedia ??= ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} })) as unknown as typeof window.matchMedia
  api.setToken('test-token')
  vi.stubGlobal('fetch', async () => Response.json([]))
  vi.spyOn(api, 'myPermissions').mockResolvedValue(ALL)
  for (const name of Object.keys(values)) delete values[name]
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  for (const name of ['sekvyr_token', 'sekvyr_idle_minutes', 'sekvyr_active_at']) localStorage.removeItem(name)
  window.history.replaceState(null, '', '/')
  document.body.innerHTML = ''
})

describe('1. открытый JSON - не правка', () => {
  it('скрывается по таймеру и не мешает уйти', async () => {
    values.CONF = '{"db":{"password":"synthetic"}}'
    await openPage([row('CONF')])
    vi.useFakeTimers()
    fireEvent.click(within(line('CONF')).getByTitle('показать и править'))
    await act(async () => { await vi.advanceTimersByTimeAsync(10) })
    expect(field('CONF')!.value).toContain('\n')
    expect(leaveGuard()).toBeNull()
    expect(asksOnUnload()).toBe(false)
    await act(async () => { await vi.advanceTimersByTimeAsync(HIDE_AFTER_MS + 10) })
    expect(field('CONF')).toBeNull()
  })

  it('начатую правку JSON таймер не трогает', async () => {
    values.CONF = '{"a":1}'
    await openPage([row('CONF')])
    await reveal('CONF')
    vi.useFakeTimers()
    fireEvent.change(field('CONF')!, { target: { value: '{"a":2}' } })
    await act(async () => { await vi.advanceTimersByTimeAsync(HIDE_AFTER_MS * 2) })
    expect(field('CONF')!.value).toBe('{"a":2}')
    expect(leaveGuard()).not.toBeNull()
  })
})

describe('2. Escape не выбрасывает набранное', () => {
  it('в самом поле: спрашивает, и от того же нажатия вопрос не закрывается', async () => {
    await openPage([row('ONE'), row('TWO')])
    await type('ONE', 'typed')
    fireEvent.keyDown(field('ONE')!, { key: 'Escape' })
    expect(await screen.findByText('Закрыть без сохранения?')).toBeTruthy()
    escape()
    await settle()
    expect(screen.queryByText('Закрыть без сохранения?')).toBeNull()
    expect(field('ONE')!.value).toBe('typed')
    fireEvent.keyDown(field('ONE')!, { key: 'Escape' })
    fireEvent.click(await screen.findByRole('button', { name: 'Закрыть' }))
    await settle()
    expect(field('ONE')).toBeNull()
  })

  it('без правки поле закрывается сразу', async () => {
    await openPage([row('ONE')])
    await reveal('ONE')
    fireEvent.keyDown(field('ONE')!, { key: 'Escape' })
    await settle(2)
    expect(field('ONE')).toBeNull()
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('"остаться" на вопрос об уходе', async () => {
    await openPage([row('ONE')])
    await type('ONE', 'typed')
    let stay: Promise<boolean>
    act(() => { stay = leaveGuard()!() })
    await screen.findByText('Уйти, не сохранив?')
    escape()
    await settle()
    expect(await stay!).toBe(false)
    expect(field('ONE')!.value).toBe('typed')
  })

  it('окно истории другого ключа', async () => {
    vi.spyOn(api, 'secretHistory').mockResolvedValue([])
    await openPage([row('ONE'), row('TWO')])
    await type('ONE', 'typed')
    fireEvent.click(rowMenu('TWO'))
    fireEvent.click(screen.getByRole('button', { name: 'История' }))
    await screen.findByRole('dialog')
    escape()
    await settle()
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(field('ONE')!.value).toBe('typed')
  })

  it('меню строки и меню списка закрываются сами', async () => {
    await openPage([row('ONE'), row('TWO')])
    await type('ONE', 'typed')
    fireEvent.click(rowMenu('TWO'))
    fireEvent.keyDown(document.body, { key: 'Escape' })
    await settle(2)
    expect(document.querySelector('.menu-pop')).toBeNull()
    expect(field('ONE')!.value).toBe('typed')
    fireEvent.click(document.querySelector('.card .menu-wrap > button')!)
    expect(document.querySelector('.menu-pop')).toBeTruthy()
    fireEvent.keyDown(document.body, { key: 'Escape' })
    await settle(2)
    expect(document.querySelector('.menu-pop')).toBeNull()
    expect(field('ONE')!.value).toBe('typed')
  })

  it('на странице закрывает только строки без правок', async () => {
    await openPage([row('ONE'), row('TWO')])
    await type('ONE', 'typed')
    await reveal('TWO')
    fireEvent.keyDown(document.body, { key: 'Escape' })
    await settle(2)
    expect(field('TWO')).toBeNull()
    expect(field('ONE')!.value).toBe('typed')
  })
})

describe('3 и 8. окно с набранным', () => {
  it('правка ключа: пока идет сохранение, не закрывается, отказ виден', async () => {
    const answer = deferred<void>()
    const close = vi.fn()
    wrap(<SecretEditor secret={row('DB', 3)} read={async () => ({ value: 'old', version: 3 })} onClose={close} onSaved={() => {}} save={() => answer.promise} />)
    await settle(2)
    expect(asksOnUnload()).toBe(false)
    fireEvent.change(screen.getByRole('textbox', { name: 'Значение' }), { target: { value: 'typed' } })
    expect(asksOnUnload()).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Сохранить' }))
    escape()
    await settle(2)
    expect(close).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Отмена' })).toHaveProperty('disabled', true)
    await act(async () => { answer.reject(new Error('отказ сервера')) })
    expect(screen.getByText('отказ сервера')).toBeTruthy()
    expect((screen.getByRole('textbox', { name: 'Значение' }) as HTMLTextAreaElement).value).toBe('typed')
  })

  it('"Редактировать все"', async () => {
    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ name: 'A', path: '/', version: 1, value: 'a' } as api.SecretValueRow])
    const answer = deferred<api.SecretRow>()
    vi.spyOn(api, 'putSecret').mockReturnValue(answer.promise)
    const close = vi.fn()
    wrap(<BulkEditModal envId={1} subject="" filename="x.env" canWrite onClose={close} onChanged={() => {}} />)
    fireEvent.change(await screen.findByDisplayValue('a'), { target: { value: 'typed' } })
    expect(asksOnUnload()).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: /^Сохранить/ }))
    escape()
    await settle(2)
    expect(close).not.toHaveBeenCalled()
    expect(screen.queryByRole('alertdialog')).toBeNull()
    await act(async () => { answer.reject(new Error('отказ сервера')) })
    expect(screen.getByText('отказ сервера')).toBeTruthy()
    expect(screen.getByDisplayValue('typed')).toBeTruthy()
  })

  it('импорт и настройки проекта', async () => {
    const answer = deferred<never>()
    vi.spyOn(api, 'importEnv').mockReturnValue(answer.promise)
    const close = vi.fn()
    const view = wrap(<ImportModal envId={1} onClose={close} onDone={() => {}} />)
    fireEvent.change(screen.getByRole('textbox', { name: 'Содержимое файла' }), { target: { value: 'A=1' } })
    expect(asksOnUnload()).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Импортировать' }))
    escape()
    await settle(2)
    expect(close).not.toHaveBeenCalled()
    expect(screen.queryByRole('alertdialog')).toBeNull()
    view.unmount()
    expect(asksOnUnload()).toBe(false)

    const update = vi.spyOn(api, 'updateProject').mockReturnValue(new Promise(() => {}))
    const project = {
      id: 1, slug: 'shop', title: 'Shop', e2e: false, approval_min_level: 0, required_keys: '',
      stale_after_days: 365, group_name: '', group_slug: '', manage: true,
    } as unknown as api.Project
    wrap(
      <AuthProvider value={toAuth(OWNER)}>
        <ProjectSettingsModal project={project} onClose={close} onSaved={() => {}} onDeleted={() => {}} />
      </AuthProvider>,
    )
    await settle(2)
    fireEvent.change(screen.getByDisplayValue('Shop'), { target: { value: 'Shop 2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Сохранить' }))
    expect(update).toHaveBeenCalledOnce()
    escape()
    await settle(2)
    expect(close).not.toHaveBeenCalled()
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })
})

describe('4. "Вернуть" после удаления', () => {
  const version = (n: number, extra: Partial<api.SecretVersion> = {}) =>
    ({ version: n, name: 'DB', path: '/', deleted: false, current: false, status: 'superseded', author: '', comment: '', created_at: '', ...extra }) as api.SecretVersion

  async function removeAndRestore(history: api.SecretVersion[]) {
    vi.spyOn(api, 'deleteSecret').mockResolvedValue(undefined)
    vi.spyOn(api, 'secretHistory').mockResolvedValue(history)
    const back = vi.spyOn(api, 'rollbackSecret').mockResolvedValue(row('DB', 9))
    await openPage([row('DB', 1)])
    fireEvent.click(rowMenu('DB'))
    fireEvent.click(screen.getByRole('button', { name: 'Удалить' }))
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Удалить' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Вернуть' }))
    await settle()
    return back
  }

  it('откатывает к версии из истории, а не из устаревшего списка', async () => {
    const back = await removeAndRestore([
      version(4, { deleted: true, current: true, status: 'current' }),
      version(3, { status: 'rejected' }),
      version(2),
      version(1),
    ])
    expect(back).toHaveBeenCalledExactlyOnceWith(2, 'DB', '/', 2)
  })

  it('заведенный заново ключ не трогает', async () => {
    const back = await removeAndRestore([
      version(3, { current: true, status: 'current' }),
      version(2, { deleted: true }),
      version(1),
    ])
    expect(back).not.toHaveBeenCalled()
    expect(screen.getByText(/Ключ уже завели заново/)).toBeTruthy()
  })
})

describe('5. вставка в "Редактировать все"', () => {
  async function paste(text: string) {
    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ name: 'A', path: '/', version: 1, value: 'old' } as api.SecretValueRow])
    const put = vi.spyOn(api, 'putSecret').mockResolvedValue(row('A', 2))
    wrap(<BulkEditModal envId={1} subject="" filename="x.env" canWrite onClose={() => {}} onChanged={() => {}} />)
    const input = (await screen.findByDisplayValue('old')) as HTMLInputElement
    input.setSelectionRange(0, 3)
    const passed = fireEvent.paste(input, { clipboardData: { getData: () => text } })
    return { put, passed }
  }

  it('многострочное значение сохраняет переносы и фокус', async () => {
    const { put } = await paste('-----BEGIN K-----\r\nAAAA\r\n-----END K-----\r\n')
    const area = document.querySelector('.bulk-row textarea') as HTMLTextAreaElement
    expect(area.value).toBe('-----BEGIN K-----\nAAAA\n-----END K-----')
    expect(document.activeElement).toBe(area)
    fireEvent.click(screen.getByRole('button', { name: /^Сохранить/ }))
    await settle()
    expect(put.mock.calls[0][1].value).toBe('-----BEGIN K-----\nAAAA\n-----END K-----')
  })

  it('перенос только в конце отдан браузеру', async () => {
    const { passed } = await paste('token\n')
    expect(passed).toBe(true)
    expect(document.querySelector('.bulk-row textarea')).toBeNull()
  })
})

describe('6. переводы строк', () => {
  it('стиль исходного значения возвращается', () => {
    expect(fromField('a\r\nb', 'a\nbX')).toBe('a\r\nbX')
    expect(fromField('a\r\nb', 'one')).toBe('one')
    expect(fromField('a\nb', 'a\nbX')).toBe('a\nbX')
    // Без правки - байт в байт, даже вперемешку.
    expect(fromField('a\r\nb\nc\r', toField('a\r\nb\nc\r'))).toBe('a\r\nb\nc\r')
    expect(mixedLineEnds('a\r\nb')).toBe(false)
    expect(mixedLineEnds('a\nb')).toBe(false)
    expect(mixedLineEnds('a\r\nb\nc')).toBe(true)
    expect(mixedLineEnds('a\rb')).toBe(true)
  })

  it('в строке списка', async () => {
    values.CERT = 'one\r\ntwo'
    const put = vi.spyOn(api, 'putSecret').mockResolvedValue(row('CERT', 2))
    await openPage([row('CERT')])
    await type('CERT', 'one\ntwoX')
    fireEvent.click(within(line('CERT')).getByRole('button', { name: 'Сохранить' }))
    await settle()
    expect(put.mock.calls[0][1].value).toBe('one\r\ntwoX')
    // Сохраненная строка снова без правки.
    expect(leaveGuard()).toBeNull()
  })

  it('в окне ключа и в общем окне', async () => {
    const save = vi.fn().mockResolvedValue(undefined)
    const view = wrap(<SecretEditor secret={row('CERT')} read={async () => ({ value: 'one\r\ntwo', version: 1 })} onClose={() => {}} onSaved={() => {}} save={save} />)
    await settle(2)
    fireEvent.change(screen.getByRole('textbox', { name: 'Значение' }), { target: { value: 'one\ntwoX' } })
    fireEvent.click(screen.getByRole('button', { name: 'Сохранить' }))
    await settle(2)
    expect(save.mock.calls[0][0].value).toBe('one\r\ntwoX')
    view.unmount()

    vi.spyOn(api, 'readAllValues').mockResolvedValue([{ name: 'A', path: '/', version: 1, value: 'one\r\ntwo' } as api.SecretValueRow])
    const put = vi.spyOn(api, 'putSecret').mockResolvedValue(row('A', 2))
    wrap(<BulkEditModal envId={1} subject="" filename="x.env" canWrite onClose={() => {}} onChanged={() => {}} />)
    await settle(2)
    expect(screen.queryByText('изменено')).toBeNull()
    fireEvent.change(document.querySelector('.bulk-row textarea')!, { target: { value: 'one\ntwoY' } })
    fireEvent.click(screen.getByRole('button', { name: /^Сохранить/ }))
    await settle()
    expect(put.mock.calls[0][1].value).toBe('one\r\ntwoY')
  })

  it('смешанные переводы строк: предупреждение до сохранения', async () => {
    values.CERT = 'one\r\ntwo\nthree'
    await openPage([row('CERT')])
    await reveal('CERT')
    expect(screen.queryByText(/разные переводы строк/)).toBeNull()
    await type('CERT', 'one\ntwo\nthreeX')
    expect(screen.getByText(/разные переводы строк/)).toBeTruthy()
  })
})

describe('7. бездействие, пока панель была закрыта', () => {
  function openApp(activeAgo: number) {
    localStorage.setItem('sekvyr_idle_minutes', '15')
    localStorage.setItem('sekvyr_active_at', String(Date.now() - activeAgo))
    vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
    vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
    const me = vi.spyOn(api, 'me').mockResolvedValue(OWNER)
    wrap(<App />)
    return me
  }

  it('срок вышел: экран входа, сессию даже не проверяли', async () => {
    const me = openApp(5 * 3_600_000)
    expect(await screen.findByText('Вход в панель')).toBeTruthy()
    expect(me).not.toHaveBeenCalled()
    expect(api.getToken()).toBeNull()
  })

  it('срок не вышел: сессия продолжается', async () => {
    const me = openApp(60_000)
    await settle()
    expect(me).toHaveBeenCalled()
    expect(screen.queryByText('Вход в панель')).toBeNull()
  })

  it('новый вход обновляет отметку раньше, чем появляется токен', async () => {
    api.setToken(null)
    localStorage.setItem('sekvyr_active_at', '1000')
    vi.spyOn(api, 'login').mockResolvedValue({ access_token: 'fresh' } as Awaited<ReturnType<typeof api.login>>)
    let markAtToken = 0
    const set = Storage.prototype.setItem
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (this: Storage, name: string, value: string) {
      if (name === 'sekvyr_token') markAtToken = Number(localStorage.getItem('sekvyr_active_at'))
      set.call(this, name, value)
    })
    wrap(<LoginPage onLogin={() => {}} branding={null} />)
    fireEvent.change(screen.getByLabelText('Логин'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText('Пароль'), { target: { value: 'fixture-password' } })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Войти' })) })
    expect(Date.now() - markAtToken).toBeLessThan(60_000)
  })
})

describe('9. окно "Изменить" не держит значение вечно', () => {
  const mount = () => {
    const read = vi.fn(async () => ({ value: 'synthetic', version: 1 }))
    wrap(<SecretEditor secret={row('DB')} read={read} onClose={() => {}} onSaved={() => {}} save={async () => {}} />)
    return read
  }

  it('без правок скрывает, "Показать снова" читает заново', async () => {
    vi.useFakeTimers()
    const read = mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(10) })
    expect(screen.getByDisplayValue('synthetic')).toBeTruthy()
    await act(async () => { await vi.advanceTimersByTimeAsync(HIDE_AFTER_MS + 10) })
    expect(screen.queryByDisplayValue('synthetic')).toBeNull()
    expect(screen.getByRole('button', { name: 'Сохранить' })).toHaveProperty('disabled', true)
    fireEvent.click(screen.getByRole('button', { name: 'Показать снова' }))
    await act(async () => { await vi.advanceTimersByTimeAsync(10) })
    expect(read).toHaveBeenCalledTimes(2)
    expect(screen.getByDisplayValue('synthetic')).toBeTruthy()
  })

  it('начатую правку не трогает', async () => {
    vi.useFakeTimers()
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(10) })
    fireEvent.change(screen.getByRole('textbox', { name: 'Значение' }), { target: { value: 'typed' } })
    await act(async () => { await vi.advanceTimersByTimeAsync(HIDE_AFTER_MS * 2) })
    expect(screen.getByDisplayValue('typed')).toBeTruthy()
  })
})

describe('10. отказ виден там, где нажали', () => {
  it('сохранение - в самой строке, показ - окном', async () => {
    await openPage([row('ONE'), row('TWO')])
    vi.spyOn(api, 'putSecret').mockRejectedValue(new Error('отказ записи'))
    await type('ONE', 'typed')
    fireEvent.click(within(line('ONE')).getByRole('button', { name: 'Сохранить' }))
    await settle(2)
    expect(within(line('ONE')).getByText('отказ записи')).toBeTruthy()
    expect(field('ONE')!.value).toBe('typed')

    vi.mocked(api.readSecret).mockRejectedValue(new Error('отказ чтения'))
    fireEvent.click(within(line('TWO')).getByTitle('показать и править'))
    expect(within(await screen.findByRole('alertdialog')).getByText('отказ чтения')).toBeTruthy()
  })
})

describe('11. одноименные ключи в разных папках', () => {
  it('конфиг предупреждает, пока папка не выбрана', async () => {
    expect(clashing([{ name: 'A', path: '/', value: '' }, { name: 'B', path: '/', value: '' }])).toEqual([])
    vi.spyOn(api, 'readAllValues').mockResolvedValue([
      { name: 'SAME', path: '/', version: 1, value: 'root' },
      { name: 'SAME', path: '/inner', version: 1, value: 'inner' },
    ] as api.SecretValueRow[])
    wrap(<ConfigViewModal envId={1} subject="" onClose={() => {}} />)
    expect(await screen.findByText(/Одно имя в разных папках/)).toBeTruthy()
    fireEvent.change(screen.getByRole('combobox', { name: 'Папка' }), { target: { value: '/' } })
    expect(screen.queryByText(/Одно имя в разных папках/)).toBeNull()
  })
})

describe('12. значение не роняет панель', () => {
  it('запредельно вложенный JSON - просто текст', () => {
    const deep = '['.repeat(6000) + ']'.repeat(6000)
    expect(isJsonText(deep)).toBe(false)
    expect(prettyCandidate(deep)).toBe(false)
    expect(printTreePhp(buildTree([{ name: 'DEEP', path: '/', value: deep }]))).toContain("'[[[")
    expect(isJsonText('['.repeat(50) + ']'.repeat(50))).toBe(true)
    // Скобки внутри строк - не вложенность.
    expect(isJsonText(JSON.stringify({ a: '\\"' + '['.repeat(500) }))).toBe(true)
  })

  it('ошибка отрисовки - экран с выходом, без текста самой ошибки', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    function Broken(): ReactNode {
      throw new Error('synthetic-secret')
    }
    render(<ErrorBoundary><Broken /></ErrorBoundary>)
    expect(screen.getByRole('button', { name: 'Обновить страницу' })).toBeTruthy()
    expect(document.body.textContent).not.toContain('synthetic-secret')
  })
})

describe('13. кодировка файла .env', () => {
  const bytes = (...parts: (string | number[])[]) =>
    new Uint8Array(parts.flatMap((p) => (typeof p === 'string' ? [...new TextEncoder().encode(p)] : p))).buffer

  it('распознает UTF-8 и UTF-16 с меткой, остальное не принимает', () => {
    expect(decodeEnvFile(bytes('A=Пароль\r\n'))).toBe('A=Пароль\r\n')
    expect(decodeEnvFile(bytes([0xef, 0xbb, 0xbf], 'A=1'))).toBe('A=1')
    expect(decodeEnvFile(bytes([0xff, 0xfe, 0x41, 0, 0x3d, 0]))).toBe('A=')
    expect(decodeEnvFile(bytes('A=', [0xcf, 0xe0, 0xf0]))).toBeNull()
    expect(decodeEnvFile(bytes([0x41, 0, 0x3d, 0]))).toBeNull()
  })

  it('окно импорта говорит о чужой кодировке и ничего не подставляет', async () => {
    wrap(<ImportModal envId={1} onClose={() => {}} onDone={() => {}} />)
    const file = new File([bytes('A=', [0xcf, 0xe0, 0xf0])], 'x.env')
    file.arrayBuffer ??= async () => bytes('A=', [0xcf, 0xe0, 0xf0])
    fireEvent.change(document.querySelector('input[type=file]')!, { target: { files: [file] } })
    expect(await screen.findByText(/Файл не в UTF-8/)).toBeTruthy()
    expect((screen.getByRole('textbox', { name: 'Содержимое файла' }) as HTMLTextAreaElement).value).toBe('')
  })
})

describe('14. журнал', () => {
  const entry = (id: number, target: string, detail = '') =>
    ({ id, ts: '2026-01-01T00:00:00Z', actor: 'a', action: 'login', target, detail, ip: '' }) as api.AuditEntry

  it('поздний ответ прежнего поиска не ложится под новый', async () => {
    const late = deferred<Awaited<ReturnType<typeof api.listAudit>>>()
    const page = (e: api.AuditEntry) => ({ entries: [e], total: 1 }) as Awaited<ReturnType<typeof api.listAudit>>
    vi.spyOn(api, 'listAudit').mockImplementation(async (query) =>
      query?.q === 'old' ? late.promise : page(entry(1, query?.q ? 'fresh-row' : 'first-row')),
    )
    wrap(<AuditPage />)
    await screen.findByText('first-row')
    const box = screen.getByPlaceholderText(/поиск по журналу/)
    fireEvent.change(box, { target: { value: 'old' } })
    await waitFor(() => expect(api.listAudit).toHaveBeenCalledWith(expect.objectContaining({ q: 'old' })))
    fireEvent.change(box, { target: { value: 'new' } })
    await screen.findByText('fresh-row')
    await act(async () => { late.resolve(page(entry(2, 'stale-row'))) })
    expect(screen.queryByText('stale-row')).toBeNull()
    expect(screen.getByText('fresh-row')).toBeTruthy()
  })

  it('подсказка к подробностям переведена', async () => {
    vi.spyOn(api, 'listAudit').mockResolvedValue({ entries: [entry(1, 'x', 'версия 4')], total: 1 } as Awaited<ReturnType<typeof api.listAudit>>)
    let pick: (lang: 'ru' | 'en') => void = () => {}
    function Lang() {
      pick = useI18n().setLang
      return null
    }
    wrap(<><Lang /><AuditPage /></>)
    await screen.findByText('версия 4')
    act(() => pick('en'))
    try {
      expect(screen.getByText('version 4').title).toBe('version 4')
    } finally {
      act(() => pick('ru'))
    }
  })
})

describe('16. фокус в окне', () => {
  it('уходит в окно, не выпускается и возвращается к кнопке меню', async () => {
    vi.spyOn(api, 'secretHistory').mockResolvedValue([])
    const user = userEvent.setup()
    await openPage([row('ONE'), row('TWO')])
    const opener = rowMenu('ONE')
    await user.click(opener)
    await user.click(screen.getByRole('button', { name: 'История' }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog.contains(document.activeElement)).toBe(true)
    for (let i = 0; i < 6; i++) {
      await user.tab({ shift: i > 3 })
      expect(dialog.contains(document.activeElement)).toBe(true)
    }
    // Клавиша поиска под окном фокус не уводит.
    ;(document.activeElement as HTMLElement).blur()
    fireEvent.keyDown(document.body, { key: '/' })
    expect(dialog.contains(document.activeElement)).toBe(true)
    await user.keyboard('{Escape}')
    await settle(2)
    expect(document.activeElement).toBe(opener)
  })

  it('вопрос поверх окна возвращает фокус окну', async () => {
    wrap(<SecretEditor secret={row('DB')} read={async () => ({ value: 'v', version: 1 })} onClose={() => {}} onSaved={() => {}} save={async () => {}} />)
    await settle(2)
    const box = screen.getByRole('textbox', { name: 'Значение' })
    box.focus()
    fireEvent.change(box, { target: { value: 'typed' } })
    escape()
    const ask = await screen.findByRole('alertdialog')
    expect(ask.contains(document.activeElement)).toBe(true)
    escape()
    await settle(2)
    expect(document.activeElement).toBe(box)
  })
})

describe('17. страница окружения', () => {
  it('палитра второй раз ведет на тот же ключ', async () => {
    vi.spyOn(api, 'listProjects').mockResolvedValue([
      { id: 1, slug: 'shop', title: '', e2e: false, approval_min_level: 0, required_keys: '', stale_after_days: 365, group_name: '', group_slug: '', manage: true } as unknown as api.Project,
    ])
    vi.spyOn(api, 'listEnvironments').mockResolvedValue([
      { id: 11, project_id: 1, name: 'prod', title: '', key_generation: 1, parent_id: null, parent_name: '', secret_count: 1, own_count: 1 } as unknown as api.Environment,
    ])
    vi.spyOn(api, 'listSecrets').mockResolvedValue([row('ONE'), row('TWO')])
    let go = () => {}
    function Harness() {
      const make = () => ({ kind: 'env', group: '', slug: 'shop', env: 'prod', query: 'TWO' }) as const
      const [view, setView] = useState(make)
      go = () => setView(make())
      return (
        <ProjectPage group="" slug="shop" envName="prod" initialQuery={view.query} shareView={view} onEnvChosen={() => {}} onMoved={() => {}} onDeleted={() => {}} />
      )
    }
    wrap(<Harness />)
    const box = (await screen.findByPlaceholderText(/поиск по ключам/)) as HTMLInputElement
    await waitFor(() => expect(box.value).toBe('TWO'))
    fireEvent.change(box, { target: { value: '' } })
    expect(box.value).toBe('')
    act(() => go())
    await waitFor(() => expect(box.value).toBe('TWO'))
  })

  // 3 вместо 2 - между открытием строки и переименованием ключ сменили без нас:
  // черновик остается от версии 1, и сервер ответит конфликтом.
  it.each([[2, 2], [3, 1]])('черновик переезжает за переименованным ключом (версия %i)', async (renamed, expected) => {
    const list = await openPage([row('ONE', 1)])
    await type('ONE', 'typed')
    vi.spyOn(api, 'renameSecret').mockImplementation(async () => {
      list.mockResolvedValue([row('RENAMED', renamed)])
      return row('RENAMED', renamed)
    })
    fireEvent.click(rowMenu('ONE'))
    fireEvent.click(screen.getByRole('button', { name: 'Переименовать' }))
    fireEvent.change(await screen.findByLabelText('Новое имя'), { target: { value: 'RENAMED' } })
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Переименовать' }))
    await settle()
    expect(field('RENAMED')!.value).toBe('typed')
    const put = vi.spyOn(api, 'putSecret').mockResolvedValue(row('RENAMED', 9))
    fireEvent.click(within(line('RENAMED')).getByRole('button', { name: 'Сохранить' }))
    await settle()
    expect(put).toHaveBeenCalledWith(2, { name: 'RENAMED', path: '/', value: 'typed', expected_version: expected })
  })

  it('черновик исчезнувшего ключа не спрашивает об уходе', async () => {
    const list = await openPage([row('ONE'), row('TWO')])
    await type('ONE', 'typed')
    expect(leaveGuard()).not.toBeNull()
    vi.spyOn(api, 'deleteSecret').mockImplementation(async () => { list.mockResolvedValue([row('TWO')]) })
    fireEvent.click(rowMenu('ONE'))
    fireEvent.click(screen.getByRole('button', { name: 'Удалить' }))
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Удалить' }))
    await settle()
    expect(leaveGuard()).toBeNull()
  })

  it('отсутствующие ключи показываются порциями', async () => {
    vi.spyOn(api, 'missingKeys').mockResolvedValue(
      Array.from({ length: 1500 }, (_, i) => ({ name: `MISS_${i}`, path: '/', present_in: ['stage'] }) as api.MissingKey),
    )
    await openPage([row('ONE')])
    await settle(2)
    expect(screen.getAllByText(/^MISS_/).length).toBe(30)
    fireEvent.click(screen.getByRole('button', { name: 'Показать ещё' }))
    expect(screen.getAllByText(/^MISS_/).length).toBe(330)
  })

  it('буква в одном поле не перерисовывает остальные строки', async () => {
    vi.spyOn(api, 'readAllValues').mockResolvedValue(
      Array.from({ length: 50 }, (_, i) => ({ name: `K${i}`, path: '/', version: 1, value: `v${i}`, inherited_from: 'parent' }) as api.SecretValueRow),
    )
    wrap(<BulkEditModal envId={1} subject="" filename="x.env" canWrite onClose={() => {}} onChanged={() => {}} />)
    const input = await screen.findByDisplayValue('v7')
    // Подпись родителя рисует каждая строка: ее вызовы и есть счетчик.
    const drawn = vi.spyOn(serverTexts, 'serverText')
    fireEvent.change(input, { target: { value: 'v7x' } })
    expect(screen.getByDisplayValue('v7x')).toBeTruthy()
    expect(drawn.mock.calls.length).toBeLessThan(5)
  })
})
