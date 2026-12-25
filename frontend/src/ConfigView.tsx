import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { readAllValues, type SecretValueRow } from './api'
import { copyToClipboard, forgetLater } from './clipboard'
import {
  buildTree,
  clashing,
  printTree,
  printTreePhp,
  sectionPhp,
  sectionText,
  sections,
  type ConfigEntry,
} from './configTree'
import { plural, useI18n } from './i18n'
import { HIDE_AFTER_MS } from './SecretModals'
import { ModalBackdrop } from './ModalBackdrop'
import { useEscape } from './useEscape'
import { useOperationScope } from './useOperationScope'

/* Конфиг окружения целиком, только для чтения.
 *
 * Ключи вида APP__COMPONENTS_JSON складываются в одно дерево, JSON-значения
 * раскрываются с отступами. Так видно весь конфиг приложения разом - чего не
 * хватает и что лишнее, - а не по ключу за раз.
 *
 * Значения едут тем же запросом, что и в окне "Все значения", и так же
 * пропадают с экрана, если окно долго не трогают.
 */

type Format = 'tree' | 'php'
// Вид запоминается: кто сверяет конфиг с PHP-файлом, открывает его так каждый раз.
const FORMAT_KEY = 'sekvyr.configFormat'

function savedFormat(): Format {
  try {
    return localStorage.getItem(FORMAT_KEY) === 'php' ? 'php' : 'tree'
  } catch {
    return 'tree'
  }
}
export function ConfigViewModal({
  envId,
  subject,
  onClose,
}: {
  envId: number
  subject: string
  onClose: () => void
}) {
  const { t } = useI18n()
  const startOperation = useOperationScope(envId)
  const [rows, setRows] = useState<SecretValueRow[]>([])
  const [loading, setLoading] = useState(true)
  const [refused, setRefused] = useState(false)
  const [hidden, setHidden] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState('')
  const [section, setSection] = useState('')
  const [path, setPath] = useState('')
  const [filter, setFilter] = useState('')
  const [format, setFormat] = useState<Format>(savedFormat)
  // Каждое движение в окне продлевает показ: конфиг читают долго, и прятать
  // его посреди чтения нельзя. Но окно, оставленное открытым, гаснет.
  const [touched, setTouched] = useState(0)
  const lastTouch = useRef(0)

  useEscape(onClose)

  const fetchAll = useCallback(() => {
    const current = startOperation()
    setLoading(true)
    setError('')
    readAllValues(envId)
      .then((values) => {
        if (!current()) return
        setRows(values)
        setHidden(false)
      })
      .catch((e) => {
        if (!current()) return
        setRefused(true)
        setError(e instanceof Error ? e.message : String(e))
      })
      .finally(() => {
        if (current()) setLoading(false)
      })
  }, [envId, startOperation])

  useEffect(() => {
    fetchAll()
  }, [fetchAll])

  useEffect(() => {
    if (loading || hidden || rows.length === 0) return
    const timer = window.setTimeout(() => {
      setHidden(true)
      setRows([])
      setResult('')
    }, HIDE_AFTER_MS)
    return () => window.clearTimeout(timer)
  }, [loading, hidden, rows.length, touched])

  function touch() {
    const now = Date.now()
    // Не перерисовывать окно на каждый пиксель движения мыши.
    if (now - lastTouch.current < 1000) return
    lastTouch.current = now
    setTouched(now)
  }

  const paths = useMemo(() => [...new Set(rows.map((row) => row.path))].sort(), [rows])
  const inherited = rows.filter((row) => row.inherited_from).length

  const entries: ConfigEntry[] = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    return rows.filter(
      (row) =>
        (!path || row.path === path) && (!needle || row.name.toLowerCase().includes(needle)),
    )
  }, [rows, path, filter])

  const groups = useMemo(() => sections(rows.filter((row) => !path || row.path === path)), [rows, path])
  const active = groups.includes(section) ? section : ''
  const twice = useMemo(() => clashing(entries), [entries])
  const text = useMemo(() => {
    if (format === 'php') return active ? sectionPhp(entries, active) : printTreePhp(buildTree(entries))
    return active ? sectionText(entries, active) : printTree(buildTree(entries))
  }, [entries, active, format])

  function pickFormat(next: Format) {
    setFormat(next)
    try {
      localStorage.setItem(FORMAT_KEY, next)
    } catch {
      // Без хранилища вид просто не запомнится.
    }
  }

  async function copy() {
    const current = startOperation()
    setResult('')
    setError('')
    const copied = await copyToClipboard(text, current)
    if (copied) forgetLater(text)
    if (!current()) return
    if (copied) setResult(t('Скопировано в буфер'))
    else setError(t('Скопировать не вышло'))
  }

  return (
    <ModalBackdrop>
      <div
        className="card modal modal-full stack"
        role="dialog"
        aria-modal="true"
        aria-label={t('Конфиг целиком')}
        onMouseMove={touch}
        onKeyDown={touch}
        onScroll={touch}
        onWheel={touch}
      >
        <h3>
          {t('Конфиг целиком')} {subject && <span className="muted">· {subject}</span>}
        </h3>
        <p className="muted small">
          {t('Ключи с __ в имени собраны в дерево, значения-JSON раскрыты. Значения не меняются.')}
        </p>

        {loading ? (
          <p className="muted">{t('Загружаем…')}</p>
        ) : refused ? null : hidden ? (
          <div className="row-actions">
            <p className="muted">{t('Значения скрыты: окно долго стояло без дела.')}</p>
            <button className="ghost small-btn" onClick={fetchAll}>
              {t('Показать снова')}
            </button>
          </div>
        ) : rows.length === 0 ? (
          <p className="muted">{t('Ключей пока нет')}</p>
        ) : (
          <>
            <div className="row-actions config-controls">
              {groups.length > 0 && (
                <div className="config-tabs" role="tablist" aria-label={t('Раздел')}>
                  <button
                    role="tab"
                    aria-selected={active === ''}
                    className={`tab${active === '' ? ' tab-active' : ''}`}
                    onClick={() => setSection('')}
                  >
                    {t('Всё')}
                  </button>
                  {groups.map((name) => (
                    <button
                      key={name}
                      role="tab"
                      aria-selected={active === name}
                      className={`tab mono${active === name ? ' tab-active' : ''}`}
                      onClick={() => setSection(name)}
                    >
                      {name}
                    </button>
                  ))}
                </div>
              )}
              {paths.length > 1 && (
                <select value={path} onChange={(e) => setPath(e.target.value)} aria-label={t('Папка')}>
                  <option value="">{t('все папки')}</option>
                  {paths.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              )}
              <div className="config-tabs config-format" role="group" aria-label={t('Вид')}>
                {(['tree', 'php'] as const).map((name) => (
                  <button
                    key={name}
                    aria-pressed={format === name}
                    className={`tab${format === name ? ' tab-active' : ''}`}
                    onClick={() => pickFormat(name)}
                  >
                    {name === 'tree' ? t('Дерево') : 'PHP'}
                  </button>
                ))}
              </div>
              <input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder={t('фильтр по ключам')}
                style={{ flex: 1, minWidth: 160 }}
              />
            </div>
            {format === 'php' && (
              <p className="muted small">
                {t('Те же ключи массивом PHP. Свой файл приложение собирает своим кодом: сверяйте значения, а не структуру.')}
              </p>
            )}
            <p className="muted small">
              {entries.length} {plural(entries.length, [t('ключ'), t('ключа'), t('ключей')])}
              {inherited > 0 && ` · ${inherited} ${t('из родительского окружения')}`}
            </p>
            {twice.length > 0 && (
              <p className="form-error">
                {t('Одно имя в разных папках, ниже значение только одной из них. Выберите папку, чтобы увидеть остальные:')}{' '}
                <span className="mono">
                  {twice.slice(0, 10).join(', ')}
                  {twice.length > 10 && ` … (${twice.length})`}
                </span>
              </p>
            )}
            <pre className="value-box config-text mono" data-testid="config-text">
              {text}
            </pre>
          </>
        )}

        {error && <p className="form-error">{error}</p>}
        {result && <p className="muted small">{result}</p>}

        <div className="row-actions dialog-actions">
          {!refused && !hidden && rows.length > 0 && (
            <button className="ghost" onClick={() => void copy()}>
              {t('Скопировать')}
            </button>
          )}
          <button className="ghost" onClick={onClose}>
            {t('Закрыть')}
          </button>
        </div>
      </div>
    </ModalBackdrop>
  )
}
