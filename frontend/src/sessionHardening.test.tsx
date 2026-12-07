/* Выход и вход после аудита: выход по бездействию не обходится сном или
 * блокировкой экрана, "Выйти" отзывает токен на сервере, а отказ панели при
 * загрузке не выдается за отсутствие связи. */

import { act, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as api from './api'
import App from './App'
import { DialogProvider } from './Dialogs'
import { I18nProvider } from './i18n'

function wrap(node: ReactNode) {
  return render(
    <I18nProvider>
      <DialogProvider>{node}</DialogProvider>
    </I18nProvider>,
  )
}

const OWNER = { username: 'alice', role: 'owner', level: 40, role_title: 'Владелец', totp_enabled: false } as api.Me

async function tick(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

/** Приложение с живой сессией; fetch ничего не отдает, но запоминает вызовы. */
function mountApp() {
  localStorage.setItem('sekvyr_token', 'tok')
  const fetch = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>(
    () => Promise.reject(new Error('offline')),
  )
  vi.stubGlobal('fetch', fetch)
  vi.spyOn(api, 'getBranding').mockRejectedValue(new Error('x'))
  vi.spyOn(api, 'getHealth').mockResolvedValue({ status: 'ok', version: '1', sealed: false, timezone: 'UTC' })
  const me = vi.spyOn(api, 'me').mockResolvedValue(OWNER)
  return { fetch, me }
}

function logoutCalls(fetch: ReturnType<typeof mountApp>['fetch']) {
  return fetch.mock.calls.filter(([url]) => url === '/api/auth/logout')
}

beforeEach(() => {
  ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} }
  window.matchMedia ??= ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} })) as unknown as typeof window.matchMedia
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.removeItem('sekvyr_token')
  localStorage.removeItem('sekvyr_idle_minutes')
  localStorage.removeItem('sekvyr_active_at')
  document.body.innerHTML = ''
})

describe('выход по бездействию', () => {
  it('первое действие после сна не продлевает истекшую сессию', async () => {
    vi.useFakeTimers()
    const { fetch } = mountApp()
    localStorage.setItem('sekvyr_idle_minutes', '1')
    wrap(<App />)
    await tick(200)
    expect(screen.queryByText('Вход в панель')).toBeNull()

    // Действие до срока сессию продлевает.
    vi.setSystemTime(Date.now() + 40_000)
    fireEvent.mouseDown(window)
    vi.setSystemTime(Date.now() + 40_000)
    fireEvent.keyDown(window, { key: 'x' })
    expect(screen.queryByText('Вход в панель')).toBeNull()

    // Сон: часы ушли вперед, таймер проверки не успел сработать.
    vi.setSystemTime(Date.now() + 5 * 60_000)
    await act(async () => {
      fireEvent.mouseDown(window)
    })
    expect(screen.getByText('Вход в панель')).toBeTruthy()
    expect(api.getToken()).toBeNull()
    // Бездействие не отзывает токен на сервере: иначе гасли бы и другие
    // устройства этой учетки.
    expect(logoutCalls(fetch)).toHaveLength(0)
  })

  it('возврат на вкладку - не действие, но срок проверяет сразу', async () => {
    vi.useFakeTimers()
    mountApp()
    localStorage.setItem('sekvyr_idle_minutes', '1')
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
    try {
      wrap(<App />)
      await tick(200)
      vi.setSystemTime(Date.now() + 50_000)
      await act(async () => {
        document.dispatchEvent(new Event('visibilitychange'))
      })
      expect(screen.queryByText('Вход в панель')).toBeNull()
      // Возврат выше отметку не обновил: еще 20 с - и срок вышел.
      vi.setSystemTime(Date.now() + 20_000)
      await act(async () => {
        document.dispatchEvent(new Event('visibilitychange'))
      })
      expect(screen.getByText('Вход в панель')).toBeTruthy()
    } finally {
      delete (document as { visibilityState?: unknown }).visibilityState
    }
  })
})

describe('выход отзывает токен', () => {
  it('"Выйти" из меню: экран входа сразу, отзыв с прежним токеном', async () => {
    vi.useFakeTimers()
    const { fetch } = mountApp()
    wrap(<App />)
    await tick(200)
    fireEvent.click(screen.getByRole('button', { name: 'Меню' }))
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Выйти' }))
    })
    await tick(50)
    expect(screen.getByText('Вход в панель')).toBeTruthy()
    expect(api.getToken()).toBeNull()
    const calls = logoutCalls(fetch)
    expect(calls).toHaveLength(1)
    expect(calls[0][1]?.method).toBe('POST')
    expect(new Headers(calls[0][1]?.headers).get('Authorization')).toBe('Bearer tok')
  })

  it('выход в соседней вкладке здесь отзыв не повторяет', async () => {
    vi.useFakeTimers()
    const { fetch } = mountApp()
    wrap(<App />)
    await tick(200)
    localStorage.removeItem('sekvyr_token')
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: 'sekvyr_token', oldValue: 'tok', newValue: null }))
    })
    await tick(50)
    expect(screen.getByText('Вход в панель')).toBeTruthy()
    expect(logoutCalls(fetch)).toHaveLength(0)
  })
})

describe('отказ панели при загрузке', () => {
  it('4xx на /me - текст сервера и выход, а не "Нет связи"', async () => {
    vi.useFakeTimers()
    const { fetch, me } = mountApp()
    me.mockRejectedValue(new api.ApiError('Этой учётной записи не разрешён вход с вашего адреса', 403))
    wrap(<App />)
    await tick(200)
    expect(screen.queryByText('Нет связи с панелью')).toBeNull()
    expect(screen.getByText('Этой учётной записи не разрешён вход с вашего адреса')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Повторить' })).toBeTruthy()
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Выйти' }))
    })
    await tick(50)
    expect(screen.getByText('Вход в панель')).toBeTruthy()
    expect(api.getToken()).toBeNull()
    expect(logoutCalls(fetch)).toHaveLength(1)
  })

  it('5xx - по-прежнему "Нет связи" и без выхода', async () => {
    vi.useFakeTimers()
    const { me } = mountApp()
    me.mockRejectedValue(new api.ApiError('Панель не отвечает (HTTP 502): повторите чуть позже', 502))
    wrap(<App />)
    await tick(200)
    expect(screen.getByText('Нет связи с панелью')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Выйти' })).toBeNull()
    expect(api.getToken()).toBe('tok')
  })
})
