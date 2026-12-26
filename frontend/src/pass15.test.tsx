/* Четвертый аудит, 1.2.7: ключ проекта из настроек, запирание с черновиком,
 * перенос в ту же папку, откат при открытой строке, доли с другого места. */

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import { AuthProvider, toAuth } from './auth'
import { DialogProvider } from './Dialogs'
import * as e2e from './e2e'
import { EnvironmentPage } from './EnvironmentPage'
import { I18nProvider } from './i18n'
import { ProjectSettingsModal } from './ProjectSettingsModal'
import { ServersPage } from './ServersPage'
import { VaultPage } from './VaultPage'

const OWNER = { username: 'alice', role: 'owner', level: 40, role_title: 'Владелец', totp_enabled: false } as api.Me
const ALL = { list: true, read: true, write: true, delete: true, rotate: true, approve: true } as api.Permissions
const KEY = new Uint8Array([1, 2, 3])

function wrap(node: ReactNode) {
  return render(
    <I18nProvider>
      <AuthProvider value={toAuth(OWNER)}>
        <DialogProvider>{node}</DialogProvider>
      </AuthProvider>
    </I18nProvider>,
  )
}

const row = (name: string, extra: Partial<api.SecretRow> = {}) =>
  ({ name, path: '/', version: 1, updated_by: 'a', updated_at: '', multiline: false, note: '', expires_at: '', ...extra }) as api.SecretRow
const click = (name: string | RegExp, root: HTMLElement = document.body) =>
  fireEvent.click(within(root).getByRole('button', { name }))
const line = (name: string) => screen.getByText(name).closest<HTMLElement>('.key-row')!

async function openPage(rows: api.SecretRow[], sealed = false) {
  vi.spyOn(api, 'myPermissions').mockResolvedValue(ALL)
  vi.spyOn(api, 'listPending').mockResolvedValue([])
  vi.spyOn(api, 'lintEnv').mockResolvedValue([])
  vi.spyOn(api, 'listMachines').mockResolvedValue([])
  vi.spyOn(api, 'listSecrets').mockResolvedValue(rows)
  const read = vi.spyOn(api, 'readSecret').mockImplementation(
    async (_env, name) => ({ ...row(name), value: 'second' }) as api.SecretValue)
  wrap(<EnvironmentPage envId={2} projectId={3} e2e={sealed} />)
  await screen.findByText(rows[0].name)
  return read
}

async function open(name: string) {
  fireEvent.click(within(line(name)).getByTitle('показать и править'))
  await waitFor(() => expect(line(name).querySelector('textarea')).toBeTruthy())
  return line(name).querySelector('textarea')!
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  e2e.forgetAllKeys()
  document.body.innerHTML = ''
})

describe('проект с шифрованием в браузере', () => {
  it('пароль, введенный в настройках, открывает страницу окружения', async () => {
    vi.spyOn(e2e, 'openValue').mockResolvedValue('plain')
    await openPage([row('A')], true)
    expect(screen.getByRole('button', { name: 'Ввести пароль проекта' })).toBeTruthy()
    act(() => e2e.rememberKey(3, KEY))
    expect((await open('A')).value).toBe('plain')
  })

  it('"Запереть" спрашивает про несохраненную правку', async () => {
    e2e.rememberKey(3, KEY)
    vi.spyOn(e2e, 'openValue').mockResolvedValue('plain')
    await openPage([row('A')], true)
    fireEvent.change(await open('A'), { target: { value: 'draft' } })
    click('Запереть')
    click('Отмена', await screen.findByRole('alertdialog'))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
    expect(line('A').querySelector('textarea')!.value).toBe('draft')
    expect(e2e.keyFor(3)).toBe(KEY)
    click('Запереть')
    click('Запереть', await screen.findByRole('alertdialog'))
    await screen.findByRole('button', { name: 'Ввести пароль проекта' })
    expect(e2e.keyFor(3)).toBeNull()
  })

  it('"Добавить ключ" сначала спрашивает пароль проекта', async () => {
    vi.spyOn(api, 'getE2eWrap').mockResolvedValue({} as never)
    vi.spyOn(e2e, 'unlockProjectKey').mockResolvedValue(KEY)
    await openPage([row('A')], true)
    click('Добавить ключ')
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Пароль проекта'), { target: { value: 'password' } })
    click('Открыть', dialog)
    await waitFor(() => expect(screen.getByRole('dialog').textContent).toContain('Имя'))
    expect(screen.queryByLabelText('Пароль проекта')).toBeNull()
  })
})

describe('список ключей', () => {
  it('ключ, который уже лежит в папке, переносу остальных не мешает', async () => {
    await openPage([row('ONE'), row('TWO', { path: '/x' }), row('THREE')])
    const move = vi.spyOn(api, 'renameSecret').mockImplementation(
      async (_env, body) => row(body.name, { path: '/x', version: 2 }) as never)
    click('Выбрать')
    for (const box of screen.getAllByRole('checkbox')) if (!(box as HTMLInputElement).checked) fireEvent.click(box)
    click('Перенести в папку')
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('Папка'), { target: { value: 'x/' } })
    click('Перенести', dialog)
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(move.mock.calls.map(([, body]) => [body.name, body.new_path]).sort()).toEqual([['ONE', '/x'], ['THREE', '/x']])
  })

  it('после отката открытая строка не показывает прежнее значение', async () => {
    await openPage([row('A', { version: 2 })])
    await open('A')
    const version = (n: number, current: boolean) => ({
      version: n, name: 'A', path: '/', deleted: false, author: 'a', comment: '', created_at: '', current })
    vi.spyOn(api, 'secretHistory').mockResolvedValue([version(2, true), version(1, false)] as never)
    vi.spyOn(api, 'rollbackSecret').mockResolvedValue(row('A', { version: 3 }) as never)
    fireEvent.click(within(line('A')).getByLabelText('Меню'))
    click('История')
    fireEvent.click(await screen.findByRole('button', { name: 'Вернуть' }))
    await screen.findByText('Вернуть прежнее значение?')
    fireEvent.click(screen.getAllByRole('button', { name: 'Вернуть' }).pop()!)
    await waitFor(() => expect(line('A').querySelector('textarea')).toBeNull())
  })
})

it('неполная выгрузка проекта называет пропущенное в окне и в файле', async () => {
  vi.spyOn(api, 'listProjects').mockResolvedValue([])
  vi.spyOn(api, 'listEnvironments').mockResolvedValue([])
  vi.spyOn(api, 'exportProject').mockResolvedValue({ text: 'A=1\n', skipped: ['prod'] } as never)
  const saved: Blob[] = []
  vi.stubGlobal('URL', Object.assign(class extends URL {}, {
    createObjectURL: (blob: Blob) => { saved.push(blob); return 'blob:fixture' }, revokeObjectURL: vi.fn() }))
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  const project = {
    id: 1, slug: 'shop', title: '', e2e: false, approval_min_level: 0, required_keys: '',
    stale_after_days: 365, group_name: '', group_slug: '', manage: true,
  } as api.Project
  wrap(<ProjectSettingsModal project={project} onClose={() => {}} onSaved={() => {}} onDeleted={() => {}} />)
  await act(async () => { click('Скачать проект') })
  expect(await screen.findByText('Файл неполный')).toBeTruthy()
  const text = await new Promise((resolve) => {
    const reader = new FileReader()
    reader.onload = () => resolve(reader.result)
    reader.readAsText(saved[0])
  })
  expect(text).toBe('# Sekvyr: не попали в файл: prod\nA=1\n')
})

it('доля, введенная другим держателем, видна без перезагрузки', async () => {
  const status = {
    initialized: true, sealed: true, mode: 'shares', shares: 5, threshold: 3, pending_shares: 1, root_generation: 1,
    auto_unseal_intent: false, root_key_configured: false, key_file_path: '', key_file_present: false,
  } as api.VaultStatus
  const ask = vi.spyOn(api, 'vaultStatus').mockResolvedValue(status)
  vi.useFakeTimers({ shouldAdvanceTime: true })
  wrap(<VaultPage />)
  const count = () => screen.getByText(/Введено долей/).textContent
  await waitFor(() => expect(count()).toContain('1'))
  ask.mockResolvedValue({ ...status, pending_shares: 2 })
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
  expect(count()).toContain('2')
  ask.mockResolvedValue({ ...status, sealed: false, pending_shares: 0 })
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
  expect(screen.queryByText(/Введено долей/)).toBeNull()
})

it('обрыв при сборке архива отвечает по-русски', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, blob: () => Promise.reject(new TypeError('Failed to fetch')) }))
  await expect(api.buildEmergencyArchive({ password: 'p', login_password: 'q' })).rejects.toThrow('Нет связи с панелью')
})

describe('окна страницы серверов', () => {
  async function servers(clusters: api.Cluster[] = []) {
    vi.spyOn(api, 'listMachines').mockResolvedValue([])
    vi.spyOn(api, 'listClusters').mockResolvedValue(clusters)
    wrap(<ServersPage onOpen={() => {}} />)
  }

  it('опечатка в имени кластера остается в окне', async () => {
    await servers([{ id: 4, name: 'kube-1', issuer: 'https://k.example.invalid', audience: 'sekvyr' } as api.Cluster])
    const refuse = vi.spyOn(api, 'deleteCluster').mockRejectedValue(new Error('Для удаления подтвердите имя кластера: kube-1'))
    const cell = await screen.findByText('kube-1')
    click('Удалить', cell.closest('tr')!)
    const window = await screen.findByRole('dialog')
    fireEvent.change(within(window).getByRole('textbox'), { target: { value: 'kube-2' } })
    click('Удалить', window)
    await within(window).findByText(/подтвердите имя кластера/)
    expect(refuse).toHaveBeenCalledWith(4, 'kube-2')
    expect(within(window).getByRole<HTMLInputElement>('textbox').value).toBe('kube-2')
  })

  it('окно с секретом, сменившее другое, получает фокус, но не на кнопку', async () => {
    await servers()
    vi.spyOn(api, 'createMachine').mockResolvedValue({ client_id: 'id-1', client_secret: 'fixture' } as never)
    fireEvent.click(await screen.findByRole('button', { name: 'Меню' }))
    click('Машина без агента')
    const window = await screen.findByRole('dialog')
    const name = within(window).getAllByRole('textbox')[0]
    name.focus()
    fireEvent.change(name, { target: { value: 'ci' } })
    click('Завести', window)
    const secret = await screen.findByRole('alertdialog')
    await waitFor(() => expect(document.activeElement).toBe(secret))
  })
})
