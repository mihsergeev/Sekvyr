import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import {
  ApiError,
  SESSION_GONE,
  getHealth,
  getToken,
  isCurrentSession,
  me,
  revokeToken,
  sessionStamp,
  setToken,
  watchToken,
  type Me,
  type VaultStatus,
} from './api'
import { AboutModal } from './AboutModal'
import { AccessPage } from './AccessPage'
import { AuditPage } from './AuditPage'
import { MigratePage } from './MigratePage'
import { AuthProvider, toAuth, type Auth } from './auth'
import { Hotkeys } from './Hotkeys'
import { LoginPage } from './LoginPage'
import { OpsPage } from './OpsPage'
import { BrandLogo, useBranding } from './BrandLogo'
import { PasswordModal } from './PasswordModal'
import { ProjectPage } from './ProjectPage'
import { Palette } from './Palette'
import { ProjectsPage } from './ProjectsPage'
import { TwoFactorModal } from './TwoFactorModal'
import { ServerPage } from './ServerPage'
import { ServersPage } from './ServersPage'
import { UsersPage } from './UsersPage'
import { VaultPage } from './VaultPage'
import { useDialogs } from './Dialogs'
import { useI18n } from './i18n'
import { IDLE_KEY, idleExpired, idleLimit, lastActive, markActive } from './idle'
import { useEscape } from './useEscape'
import { usePoll } from './usePoll'
import { setTimeZone } from './time'
import { forgetAllKeys } from './e2e'
import { leaveGuard, setLeaveGuard } from './leave'
import { parseLocation, viewToPath, type View } from './router'

/* Навигация: проекты -> проект -> окружение, все служебное под шестеренкой.
 *
 * Боковое меню ушло намеренно. Оно годится, пока разделов пять и проектов
 * столько же; при сотне проектов работа начинается с поиска нужного, а журнал,
 * учетки и права открывают раз в неделю - им не место в постоянно видимом
 * списке.
 */

const THEME_KEY = 'sekvyr_theme'

// Вторая клавиша перехода после "g". Буквы русские и латинские сразу: панель
// открывают с любой раскладкой, и переключать её ради перехода - издевательство.

type Section = Exclude<View['kind'], 'project' | 'env' | 'server'>

const HOTKEYS: Partial<Record<string, Section>> = {
  p: 'projects',
  з: 'projects',
  v: 'vault',
  м: 'vault',
  a: 'access',
  ф: 'access',
  u: 'users',
  г: 'users',
  s: 'servers',
  ы: 'servers',
  l: 'audit',
  д: 'audit',
  o: 'ops',
  щ: 'ops',
  m: 'migrate',
  ь: 'migrate',
}

// Названия разделов для заголовка вкладки. Ключи русские, как везде в панели, а
// в заголовок попадают переведенными: иначе английский интерфейс открывался бы
// во вкладке с русским именем.
const TITLES: Partial<Record<View['kind'], string>> = {
  projects: 'Проекты',
  vault: 'Сейф',
  access: 'Доступ',
  users: 'Учётные записи',
  servers: 'Серверы',
  audit: 'Журнал',
  ops: 'Обслуживание',
  migrate: 'Перенос',
}

const PROJECTS_VIEW: View = { kind: 'projects' }

function canOpen(kind: View['kind'], auth: Auth): boolean {
  switch (kind) {
    case 'projects':
    case 'project':
    case 'env':
      return true
    case 'access':
    case 'ops':
      return auth.hasFullAccess
    case 'vault':
    case 'users':
    case 'servers':
    case 'server':
    case 'audit':
    case 'migrate':
      return auth.isManager
  }
}

export default function App() {
  const { t, lang, setLang } = useI18n()
  const [user, setUser] = useState<Me | null>(null)
  const auth = useMemo(() => user && toAuth(user), [user])
  // Оформление нужно уже на экране входа.
  const { branding, brandingStatus, refreshBranding, changeBranding } = useBranding()
  // Открытый вопрос (защита ухода, подтверждение) при выходе по бездействию и
  // конце сессии закрывается как отмена: иначе он висел над экраном входа, а
  // "Уйти" потом уводило адрес на страницу, куда шли до выхода.
  const { dismiss, isOpen, cancel } = useDialogs()
  const loadRevision = useRef(0)
  const [loading, setLoading] = useState(true)
  // Панель не ответила при загрузке. Это не конец сессии: токен цел, и экран
  // входа здесь соврал бы. null - отвечает. refused - панель ответила отказом
  // 4xx (например, вход с этого адреса учетке запрещен): тогда "Нет связи"
  // было бы неправдой, а "Повторить" ничего не изменит - нужен выход.
  const [unreachable, setUnreachable] = useState<{ text: string; refused: boolean } | null>(null)
  // Состояние страницы живет в адресе: ссылкой на проект или окружение можно
  // поделиться, работают "назад" и "вперед", а обновление страницы не бросает
  // человека на главную.
  const [requestedView, setViewState] = useState<View>(() =>
    parseLocation(window.location.pathname, window.location.search),
  )
  const redirectToProjects = auth !== null && !canOpen(requestedView.kind, auth)
  const view = redirectToProjects ? PROJECTS_VIEW : requestedView
  const currentView = useRef(view)
  currentView.current = view
  const setView = useCallback((next: View, replace = false) => {
    const go = () => {
      setViewState(next)
      const path = viewToPath(next)
      if (path === window.location.pathname + window.location.search) return
      // replace - когда панель сама уточнила адрес (выбрала окружение по
      // умолчанию). Такой шаг не должен попадать в историю: кнопка "назад"
      // иначе возвращала бы человека туда же, откуда его только что перенесли.
      if (replace) window.history.replaceState(null, '', path)
      else window.history.pushState(null, '', path)
    }
    const guard = leaveGuard()
    if (!guard) return go()
    // Защиту снимает только сама страница, когда уходит: переход в тот же
    // раздел страницу не пересоздает, и снятая здесь защита больше не
    // вставала, хотя доли оставались на экране.
    void guard().then((ok) => {
      if (ok) go()
    })
  }, [])

  useEffect(() => {
    if (redirectToProjects) setView(PROJECTS_VIEW, true)
  }, [redirectToProjects, setView])

  // Переход по разделам с клавиатуры: "g" и буква раздела. Двухклавишный
  // прием вместо Ctrl с буквой - потому что все удобные сочетания с Ctrl уже
  // заняты браузером, а перехватывать их у него нечестно.
  useEffect(() => {
    if (!auth) return
    let waiting = 0
    const onKey = (event: KeyboardEvent) => {
      // Под открытым вопросом сочетания молчат: палитра вставала под окном и
      // забирала из него набор, а переход оставлял вопрос над чужой страницей.
      if (isOpen()) return
      const target = event.target as HTMLElement | null
      const typing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.isContentEditable
      // Палитра - единственное сочетание, которое работает и во время набора:
      // за ней тянутся как раз из середины работы, не отрываясь от клавиатуры.
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPalette(true)
        return
      }
      if (typing || event.ctrlKey || event.metaKey || event.altKey) return

      // "?" - единственное сочетание, о котором надо догадаться самому,
      // поэтому оно и открывает список всех остальных.
      if (event.key === '?') {
        event.preventDefault()
        setHotkeys(true)
        return
      }
      if (event.key === 'g') {
        waiting = Date.now()
        return
      }
      // Полторы секунды на вторую клавишу: дольше - это уже не сочетание, а
      // случайное совпадение с набором.
      if (!waiting || Date.now() - waiting > 1500) return
      waiting = 0
      const kind = HOTKEYS[event.key.toLowerCase()]
      if (kind && canOpen(kind, auth)) {
        event.preventDefault()
        setView({ kind })
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [auth, setView, isOpen])

  const companyName = branding?.company_name
  useEffect(() => {
    const panelTitle = companyName ? `${companyName} · Sekvyr` : 'Sekvyr'
    if (!user) {
      document.title = panelTitle
      return
    }
    const where =
      view.kind === 'env'
        ? `${view.slug}/${view.env}`
        : view.kind === 'project'
          ? view.slug
          : view.kind === 'server'
            ? view.name
            : t(TITLES[view.kind] ?? '')
    document.title = where ? `${panelTitle} · ${where}` : panelTitle
  }, [companyName, user, view, t])

  useEffect(() => {
    // После согласия уйти "назад" повторяется уже без вопроса.
    let agreed = false
    const onPop = () => {
      const target = parseLocation(window.location.pathname, window.location.search)
      const guard = leaveGuard()
      if (!guard || agreed) {
        agreed = false
        // Вопрос относился к странице, с которой ушли: "Удалить" в нем било бы
        // по тому, чего на экране уже нет.
        cancel()
        return setViewState(target)
      }
      // "Назад" адрес уже сменил: возвращаем его, пока человек не ответил.
      window.history.pushState(null, '', viewToPath(currentView.current))
      void guard().then((ok) => {
        if (!ok) return
        // Шаг назад, а не новая запись: иначе в истории оставалась лишняя
        // страница сейфа, и следующее "назад" вело на нее снова.
        agreed = true
        window.history.back()
      })
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [cancel])
  const [changingPassword, setChangingPassword] = useState(false)
  const [about, setAbout] = useState(false)
  const [hotkeys, setHotkeys] = useState(false)
  const [idleMinutes, setIdleMinutes] = useState(idleLimit)
  // Срок меняют и в соседней вкладке. Без этого она выходила бы по нему одна,
  // не зная о работе здесь, и уносила общую сессию вместе с набранным.
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === IDLE_KEY || event.key === null) setIdleMinutes(idleLimit())
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])
  // Палитра перехода: одно поле, в котором ищется вся панель.
  const [palette, setPalette] = useState(false)
  const [twoFactor, setTwoFactor] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  // Escape закрывает меню шапки - так же, как окна.
  useEscape(() => setMenuOpen(false), menuOpen)
  const [light, setLight] = useState(
    () => document.documentElement.getAttribute('data-theme') === 'light',
  )
  const [sealed, setSealed] = useState(false)
  const vaultStatusRevision = useRef(0)
  const onVaultStatus = useCallback(({ sealed }: VaultStatus) => {
    vaultStatusRevision.current += 1
    setSealed(sealed)
  }, [])
  const load = useCallback(async () => {
    // Срок бездействия мог выйти, пока панель была закрыта. Проверяем до
    // первого запроса: дальше отметка обновится, и прошлое уже не узнать.
    if (idleExpired()) setToken(null)
    const session = sessionStamp()
    const revision = ++loadRevision.current
    const current = () => revision === loadRevision.current && isCurrentSession(session)
    if (!session.token) {
      setUser(null)
      setLoading(false)
      setUnreachable(null)
      return
    }
    try {
      const next = await me()
      if (!current()) return
      setUnreachable(null)
      setUser(next)
    } catch (err) {
      // Актуальный 401 обрабатывает SESSION_GONE. Старый ответ не меняет
      // состояние новой сессии. При сетевом сбое сохраняем текущий токен.
      if (!current()) return
      forgetAllKeys()
      setUser(null)
      setUnreachable({
        text: err instanceof Error ? err.message : String(err),
        refused: err instanceof ApiError && err.status >= 400 && err.status < 500,
      })
    } finally {
      if (current()) setLoading(false)
    }
  }, [])

  // Токен отвергнут посреди работы - снова экран входа. Адрес остается: после
  // входа человек вернется туда, где был.
  const clearSession = useCallback(() => {
    ++loadRevision.current
    setLeaveGuard(null)
    dismiss()
    forgetAllKeys()
    setUser(null)
    setLoading(false)
    setUnreachable(null)
    setSealed(false)
    setChangingPassword(false)
    setTwoFactor(false)
    setAbout(false)
    setHotkeys(false)
    setPalette(false)
    setMenuOpen(false)
  }, [dismiss])
  useEffect(() => {
    const gone = () => clearSession()
    window.addEventListener(SESSION_GONE, gone)
    return () => window.removeEventListener(SESSION_GONE, gone)
  }, [clearSession])

  useEffect(() => {
    const stop = watchToken((token) => {
      // Старые формы должны исчезнуть до того, как вкладка применит новый токен.
      flushSync(() => {
        clearSession()
        setLoading(Boolean(token))
      })
      if (token) {
        const session = sessionStamp()
        queueMicrotask(() => {
          if (isCurrentSession(session)) void load()
        })
      }
    })
    void load()
    return stop
  }, [clearSession, load])

  // Сейф отпирают и в другом месте: плашка "заперта" без опроса висела бы до
  // перехода в другой раздел.
  const [sealedTick, setSealedTick] = useState(0)
  usePoll(useCallback(() => setSealedTick((n) => n + 1), []), 60_000, Boolean(user) && sealed)

  useEffect(() => {
    if (!user) return
    const session = sessionStamp()
    const revision = vaultStatusRevision.current
    let active = true
    getHealth()
      .then((h) => {
        if (!active || !isCurrentSession(session)) return
        if (revision === vaultStatusRevision.current && typeof h.sealed === 'boolean') {
          setSealed(h.sealed)
        }
        // Зону задает панель, а не браузер: журнал должен читаться одинаково у
        // всех, кто в него смотрит.
        setTimeZone(h.timezone ?? 'UTC')
      })
      .catch(() => {})
    return () => { active = false }
  }, [user, view, sealedTick])

  function toggleTheme() {
    const next = !light
    setLight(next)
    if (next) {
      document.documentElement.setAttribute('data-theme', 'light')
      localStorage.setItem(THEME_KEY, 'light')
    } else {
      document.documentElement.removeAttribute('data-theme')
      localStorage.setItem(THEME_KEY, 'dark')
    }
  }

  // Через сколько минут бездействия закрывать сессию. 0 - не закрывать; это
  // состояние по умолчанию, потому что на своем компьютере такой выход только
  // мешает.
  // Бездействие считается по всем вкладкам сразу: отметка о последнем
  // действии общая (ACTIVE_KEY), и фоновая вкладка не выходит, пока в соседней
  // работают.
  const logoutRef = useRef((_revoke?: boolean) => {})
  logoutRef.current = logout
  useEffect(() => {
    if (!user || !idleMinutes) return
    const session = sessionStamp()
    let last = Date.now()
    let shared = 0
    const share = () => {
      // Не на каждое движение: запись в хранилище будит все вкладки.
      if (last - shared < 5_000) return
      shared = last
      markActive(last)
    }
    // Срок вышел - выход. true - сессию только что закрыли. Чужую сессию
    // (токен уже сменился, эффект вот-вот пересоздастся) не трогаем.
    const expire = () => {
      if (!isCurrentSession(session)) return false
      if (Date.now() - Math.max(last, lastActive()) < idleMinutes * 60_000) return false
      // Без отзыва на сервере: он закрыл бы и сессии этой учетки на других
      // устройствах из-за того, что здесь простояла одна вкладка. Токен из
      // этого браузера уходит и так.
      logoutRef.current(false)
      return true
    }
    // Сначала срок, потом отметка. Раньше любое действие сразу обновляло
    // отметку, а срок проверял только таймер раз в полминуты: после сна или
    // блокировки экрана первое же движение мыши продлевало давно истекшую
    // сессию, и выход по бездействию не срабатывал вовсе.
    const touch = (event: Event) => {
      if (expire()) {
        // Действие, разбудившее панель после срока, не должно ничего сделать
        // в старом экране: слушаем в фазе захвата и дальше его не пускаем.
        event.stopPropagation()
        return
      }
      last = Date.now()
      share()
    }
    // Возврат на вкладку - не действие человека (вкладку могли открыть
    // программно или просто переключиться мимо), но срок при этом проверяем
    // сразу, не дожидаясь таймера.
    const onVisible = () => {
      if (document.visibilityState === 'visible') expire()
    }
    share()
    const events = ['mousedown', 'keydown', 'wheel', 'touchstart']
    const opts = { capture: true, passive: true }
    for (const name of events) window.addEventListener(name, touch, opts)
    document.addEventListener('visibilitychange', onVisible)
    const timer = window.setInterval(expire, 30_000)
    return () => {
      for (const name of events) window.removeEventListener(name, touch, opts)
      document.removeEventListener('visibilitychange', onVisible)
      window.clearInterval(timer)
    }
  }, [user, idleMinutes])

  // "Выйти" из меню: с несохраненными долями на экране сначала спросить.
  async function askLogout() {
    const session = sessionStamp()
    const guard = leaveGuard()
    if (guard && !(await guard())) return
    if (isCurrentSession(session)) logout()
  }

  function logout(revoke = true) {
    // Выход по бездействию и после смены пароля спросить не может: защита
    // ухода снимается, иначе ее вопрос всплывал над экраном входа.
    const token = getToken()
    setToken(null)
    // Токен отзываем и на сервере, иначе украденная копия жила бы до своего
    // срока. Ответа не ждем: локальный выход не зависит от связи. Соседние
    // вкладки узнают о выходе из события storage и сервер не трогают - отзыв
    // шлет только та, что выходит.
    if (revoke) revokeToken(token)
    clearSession()
    setView({ kind: 'projects' })
  }

  // Имя окружения в адресе - человеческое, а работает панель с номером. Ищем
  // номер, когда проект уже загружен: до этого показывать "не найдено" рано.

  if (loading) return null
  if (!user && unreachable !== null) {
    return (
      <div className="login-wrap">
        <div className="card login-card stack">
          <div className="login-brand">
            <BrandLogo where="login" branding={branding} />
          </div>
          <h2>{unreachable.refused ? t('Панель отказала во входе') : t('Нет связи с панелью')}</h2>
          <p className="muted small">{unreachable.text}</p>
          <p className="muted small">
            {unreachable.refused
              ? t('Можно выйти и войти под другой учётной записью или с разрешённого адреса.')
              : t('Сессия при этом не закончилась: когда панель ответит, работа продолжится с того же места.')}
          </p>
          <button
            onClick={() => {
              setLoading(true)
              void load()
            }}
          >
            {t('Повторить')}
          </button>
          {unreachable.refused && (
            <button className="ghost" onClick={() => logout()}>
              {t('Выйти')}
            </button>
          )}
        </div>
      </div>
    )
  }
  if (!auth) return <LoginPage onLogin={load} branding={branding} />

  const SUB: Partial<Record<View['kind'], View['kind']>> = {
    project: 'projects',
    env: 'projects',
    server: 'servers',
  }

  const menuItem = (kind: Section, title: string) =>
    canOpen(kind, auth) ? (
      <button
        key={kind}
        className="menu-item"
        onClick={() => {
          setView({ kind })
          setMenuOpen(false)
        }}
      >
        {title}
      </button>
    ) : null

  const tab = (kind: Section, title: string) => {
    const letter = Object.entries(HOTKEYS).find(([key, target]) => target === kind && key < 'а')
    return canOpen(kind, auth) ? (
      <button
        key={kind}
        className={`tab${(SUB[view.kind] ?? view.kind) === kind ? ' tab-active' : ''}`}
        title={letter ? `g ${letter[0]}` : undefined}
        onClick={() => setView({ kind })}
      >
        {title}
      </button>
    ) : null
  }

  return (
    <AuthProvider value={auth}>
      <div className="shell">
        <header className="header">
          <button
            className="brand-link"
            onClick={() => setView({ kind: 'projects' })}
            title={t('На главную')}
          >
            <BrandLogo where="header" branding={branding} />
          </button>

          {/* Разделы здесь же, рядом со знаком: отдельная строка под шапкой
              стоила высоты, а разделов три. На узком экране строка
              прокручивается вбок, а не переносится. */}
          <nav className="tabs" aria-label={t('Разделы')}>
            {tab('projects', t('Проекты'))}
            {tab('access', t('Доступ'))}
            {tab('servers', t('Серверы'))}
          </nav>

          <span className="spacer" />
          {/* На узком экране обе кнопки переезжают в меню: втроем с шестеренкой
              они занимали отдельную строку. */}
          <button className="ghost wide-only" onClick={toggleTheme}>
            {t('Тема')}
          </button>
          <button
            className="ghost wide-only"
            onClick={() => setLang(lang === 'ru' ? 'en' : 'ru')}
          >
            {lang === 'ru' ? 'EN' : 'RU'}
          </button>
          <div className="menu-wrap">
            <button
              className="ghost icon-btn"
              onClick={() => setMenuOpen((v) => !v)}
              aria-label={t('Меню')}
              aria-expanded={menuOpen}
            >
              <span className="menu-gear">⚙</span>
            </button>
            {menuOpen && (
              <>
                <div className="menu-catcher" onClick={() => setMenuOpen(false)} />
                <div className="menu-pop menu-pop-right">
                  <div className="menu-role-badge">
                    {auth.username} · {t(auth.role_title)}
                  </div>
                  <div className="menu-divider narrow-only" />
                  <button
                    className="menu-item narrow-only"
                    onClick={() => {
                      toggleTheme()
                      setMenuOpen(false)
                    }}
                  >
                    {t('Тема')}
                  </button>
                  <button
                    className="menu-item narrow-only"
                    onClick={() => {
                      setLang(lang === 'ru' ? 'en' : 'ru')
                      setMenuOpen(false)
                    }}
                  >
                    {lang === 'ru' ? 'English' : 'Русский'}
                  </button>
                  <div className="menu-divider" />
                  {/* Разделы, куда ходят по поводу: сейф открывают, когда
                      панель заперли, журнал - когда разбираются, перенос -
                      однажды. В строке наверху они были оглавлением, а не
                      дорогой. */}
                  {menuItem('vault', t('Сейф'))}
                  {menuItem('users', t('Учётные записи'))}
                  {menuItem('audit', t('Журнал'))}
                  {menuItem('ops', t('Обслуживание'))}
                  {menuItem('migrate', t('Перенос'))}
                  <div className="menu-divider" />
                  <button
                    className="menu-item"
                    onClick={() => {
                      setChangingPassword(true)
                      setMenuOpen(false)
                    }}
                  >
                    {t('Сменить пароль')}
                  </button>
                  <button
                    className="menu-item"
                    onClick={() => {
                      setTwoFactor(true)
                      setMenuOpen(false)
                    }}
                  >
                    {t('Двухфакторная аутентификация')}
                    {auth.totp_enabled && <span className="tag">{t('вкл')}</span>}
                  </button>
                  <button
                    className="menu-item"
                    onClick={() => {
                      setHotkeys(true)
                      setMenuOpen(false)
                    }}
                  >
                    {t('Сочетания клавиш')}
                  </button>
                  {/* Выход по бездействию: настройка браузера, а не панели -
                      она не знает, кто еще ходит мимо этого экрана. */}
                  <button
                    className="menu-item"
                    onClick={() => {
                      const next = idleMinutes === 0 ? 15 : idleMinutes === 15 ? 60 : 0
                      setIdleMinutes(next)
                      localStorage.setItem(IDLE_KEY, String(next))
                    }}
                  >
                    {t('Выход при бездействии')}:{' '}
                    {idleMinutes === 0 ? t('выключен') : `${idleMinutes} ${t('мин')}`}
                  </button>
                  <div className="menu-divider" />
                  {/* "О панели" - внизу, рядом с выходом: туда заходят раз, а не
                      каждый день, и в середине меню она стояла между настройками. */}
                  <button
                    className="menu-item"
                    onClick={() => {
                      setAbout(true)
                      setMenuOpen(false)
                    }}
                  >
                    {t('О панели Sekvyr')}
                  </button>
                  <button className="menu-item menu-item-danger" onClick={() => void askLogout()}>
                    {t('Выйти')}
                  </button>
                </div>
              </>
            )}
          </div>
        </header>

        {/* Строки адреса над страницей нет: заголовок проекта и так называет
            группу, проект и открытое окружение, а плашка с тем же путем над ним
            повторяла его. */}

        {sealed && (
          <div className="banner">
            {t('Панель заперта: чтобы читать значения, введите корневой ключ.')}{' '}
            {auth.isManager && (
              <button className="ghost small-btn" onClick={() => setView({ kind: 'vault' })}>
                {t('Отпереть')}
              </button>
            )}
          </div>
        )}

        <main className="content content-wide">
          {view.kind === 'projects' && (
            <ProjectsPage
              onOpen={(group, slug, env, query) =>
                setView(
                  env
                    ? { kind: 'env', group, slug, env, query }
                    : { kind: 'project', group, slug },
                )
              }
              onOpenServers={() => setView({ kind: 'servers' })}
            />
          )}
          {(view.kind === 'project' || view.kind === 'env') && (
            // Свой экземпляр на каждый проект: пока новый проект грузится,
            // старый список окружений не должен решать, какое открыть. Иначе
            // переход из shop/stage в billing/dev?q=... приводил на billing/prod
            // без поиска.
            <ProjectPage
              key={`${view.group}/${view.slug}`}
              group={view.group}
              slug={view.slug}
              envName={view.kind === 'env' ? view.env : undefined}
              initialQuery={view.kind === 'env' ? view.query : undefined}
              shareView={view.kind === 'env' ? view : undefined}
              onEnvChosen={(name, replace) =>
                setView(
                  { kind: 'env', group: view.group, slug: view.slug, env: name },
                  replace,
                )
              }
              onMoved={(group, slug) =>
                setView(
                  view.kind === 'env'
                    ? { ...view, group, slug }
                    : { kind: 'project', group, slug },
                  true,
                )
              }
              onDeleted={() => setView({ kind: 'projects' })}
              onOpenServer={(m) => setView({ kind: 'server', name: m.name, id: m.id })}
            />
          )}
          {view.kind === 'vault' && (
            <VaultPage onStatus={onVaultStatus} />
          )}
          {view.kind === 'access' && (
            <AccessPage
              onOpenServer={(m) => setView({ kind: 'server', name: m.name, id: m.id })}
            />
          )}
          {view.kind === 'users' && <UsersPage />}
          {view.kind === 'servers' && (
            <ServersPage onOpen={(m) => setView({ kind: 'server', name: m.name, id: m.id })} />
          )}
          {view.kind === 'server' && (
            <ServerPage
              key={view.id ?? view.name}
              name={view.name}
              id={view.id}
              onBack={() => setView({ kind: 'servers' })}
              onGo={(next) => setView(next)}
            />
          )}
          {view.kind === 'audit' && <AuditPage />}
          {view.kind === 'ops' && <OpsPage />}
          {view.kind === 'migrate' && <MigratePage />}
        </main>
      </div>

      {about && (
        <AboutModal
          onClose={() => setAbout(false)}
          branding={branding}
          brandingStatus={brandingStatus}
          onRefreshBranding={refreshBranding}
          onBranding={changeBranding}
        />
      )}
      {hotkeys && (
        <Hotkeys
          onClose={() => setHotkeys(false)}
          canNavigate={(key) => {
            const kind = HOTKEYS[key]
            return kind !== undefined && canOpen(kind, auth)
          }}
        />
      )}

      {palette && (
        <Palette onClose={() => setPalette(false)} onGo={(next) => setView(next)} />
      )}

      {twoFactor && (
        <TwoFactorModal
          enabled={auth.totp_enabled}
          onClose={() => setTwoFactor(false)}
          onChanged={() => {
            setTwoFactor(false)
            void load()
          }}
        />
      )}

      {changingPassword && (
        <PasswordModal
          onClose={() => setChangingPassword(false)}
          onChanged={() => {
            // пароль сменился - прежний токен уже недействителен, входим заново
            setChangingPassword(false)
            logout()
          }}
        />
      )}
    </AuthProvider>
  )
}
