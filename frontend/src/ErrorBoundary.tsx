import { Component, type ReactNode } from 'react'
import { tr } from './i18n'

/* Ошибка отрисовки убирает с экрана все дерево React: вместо панели оставался
 * пустой белый лист без единого слова. Здесь вместо него - причина и выход.
 *
 * Текст самой ошибки не показываем: в него попадают куски того, что рисовали,
 * а рисуют здесь значения секретов.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="login-wrap">
        <div className="card login-card stack" role="alert">
          <h2>{tr('Страница не отрисовалась')}</h2>
          <p className="muted small">
            {tr('Это ошибка интерфейса, данные на сервере она не затронула. Несохраненное пропало.')}
          </p>
          <button onClick={() => window.location.reload()}>{tr('Обновить страницу')}</button>
          <button className="ghost" onClick={() => window.location.assign('/')}>
            {tr('На главную')}
          </button>
        </div>
      </div>
    )
  }
}
