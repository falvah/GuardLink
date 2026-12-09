import { ArrowLeft, ClipboardList, Database, Flag, Plus, Shield, Users } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Empty, ErrorState, Loading, PageIntro, Pagination, Panel, StatusBadge } from '../components/common'
import { SearchField, TablePanel, ThreatTable } from '../components/tables'
import { Button } from '../components/ui/button'
import { api, errorText, queryString, useApi } from '../lib/api'
import { useAuth } from '../lib/auth'
import { dateText, sourceLabel, statusLabel, threatLabel } from '../lib/format'
import type { Audit, Page, SecretThreat, Stats, Threat, ThreatStatus, User } from '../lib/types'
import { Evidence } from './result'

export function AdminQueue() {
  const [filters, setFilters] = useState({ status: 'pending', q: '', type: '', sort: 'new', page: 1 })
  const [adding, setAdding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const stats = useApi<Stats & { pending: number }>('/admin/stats')
  const result = useApi<Page<Threat>>('/admin/threats?' + queryString(filters))
  const navigate = useNavigate()
  function update(key: 'q' | 'type' | 'status' | 'sort', value: string) {
    setFilters((last) => ({ ...last, [key]: value, page: 1 }))
  }
  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = Object.fromEntries(new FormData(event.currentTarget).entries())
    setBusy(true); setError('')
    try {
      const row = await api<{ id: number }>('/admin/threats', 'POST', form)
      navigate(`/admin/threats/${row.id}`)
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  return <><PageIntro label="Администрирование" title="Модерация угроз" description="Проверяйте заявки, управляйте статусами и публикацией."
    action={<Button onClick={() => setAdding(!adding)} variant={adding ? 'secondary' : 'primary'}>{!adding && <Plus size={16} />}{adding ? 'Закрыть форму' : 'Добавить угрозу'}</Button>} />
    {stats.error && <ErrorState text={stats.error} retry={stats.reload} />}
    {stats.data && <div className="dashboard-stats">{([
      [Flag, 'Ожидают решения', stats.data.pending], [Shield, 'Подтверждённые угрозы', stats.data.threats], [Users, 'Активные участники', stats.data.members],
      [Database, 'Всего проверок', stats.data.checks],
    ] as const).map(([Icon, name, value]) => <div key={name} className="panel mini-stat"><span className="feature-icon"><Icon size={18} /></span><strong>{value}</strong><small>{name}</small></div>)}</div>}
    {adding && <Panel title="Новая запись"><form className="form-stack bounded-form" onSubmit={add}>
      <label>URL<input name="url" required maxLength={2048} placeholder="https://example.com" inputMode="url" /></label>
      <label>Тип угрозы<select name="type">{Object.entries(threatLabel).map(([key, text]) => <option key={key} value={key}>{text}</option>)}</select></label>
      <label>Описание<textarea name="description" rows={3} required minLength={8} maxLength={1000} /></label>
      {error && <ErrorState text={error} />}<Button type="submit" disabled={busy}>Создать заявку</Button>
    </form></Panel>}
    <TablePanel><div className="toolbar">
      <SearchField value={filters.q} onChange={(value) => update('q', value)} label="Поиск по URL" placeholder="Поиск по URL" />
      <select aria-label="Статус" value={filters.status} onChange={(event) => update('status', event.target.value)}>
        <option value="">Любой статус</option><option value="pending">{statusLabel.pending}</option><option value="confirmed">{statusLabel.confirmed}</option><option value="rejected">{statusLabel.rejected}</option>
      </select>
      <select aria-label="Тип угрозы" value={filters.type} onChange={(event) => update('type', event.target.value)}>
        <option value="">Все типы</option>{Object.entries(threatLabel).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
      </select>
      <select aria-label="Сортировка" value={filters.sort} onChange={(event) => update('sort', event.target.value)}>
        <option value="new">Новые события</option><option value="old">Старые события</option><option value="detected">По дате заявки</option>
      </select>
    </div>
    {result.loading && <Loading />}{result.error && <ErrorState text={result.error} retry={result.reload} />}
    {result.data && <><ThreatTable items={result.data.items} context="admin" /><Pagination {...result.data} onPage={(page) => setFilters((last) => ({ ...last, page }))} /></>}
    </TablePanel></>
}

function DecisionForm({ item, reload }: { item: SecretThreat; reload: () => void }) {
  const [published, setPublished] = useState(Boolean(item.published))
  const [status, setStatus] = useState<ThreatStatus>(item.status)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  async function decide(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const field = event.currentTarget
    setBusy(true); setError(''); setSaved(false)
    try {
      await api(`/admin/threats/${item.id}`, 'PATCH', { status, comment: form.get('comment'), published: status === 'confirmed' && published })
      field.reset(); setSaved(true); reload()
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  return <Panel title="Решение модератора"><form className="form-stack bounded-form" onSubmit={decide}>
    <label>Статус<select value={status} onChange={(event) => setStatus(event.target.value as ThreatStatus)}>
      <option value="pending">Оставить на модерации</option><option value="confirmed">Подтвердить</option><option value="rejected">Отклонить</option>
    </select></label>
    <label>Комментарий<textarea name="comment" rows={3} maxLength={1000} placeholder="Основание решения" /></label>
    <label className="checkbox-field"><input type="checkbox" checked={status === 'confirmed' && published} disabled={status !== 'confirmed'} onChange={(event) => setPublished(event.target.checked)} />Разрешить публичный показ обезвреженного домена</label>
    {error && <ErrorState text={error} />}{saved && <div className="feedback success" role="status">Решение сохранено.</div>}
    <Button type="submit" disabled={busy}>Сохранить решение</Button>
  </form></Panel>
}

export function AdminThreat() {
  const { id } = useParams()
  const result = useApi<SecretThreat>(id ? `/admin/threats/${id}` : null)
  return <>
    <Link className="back-link" to="/admin"><ArrowLeft size={16} />К модерации</Link>
    <PageIntro label="Модерация" title={`Заявка #${id}`} action={result.data && <StatusBadge status={result.data.status} />} />
    {result.loading && <Loading />}{result.error && <ErrorState text={result.error} retry={result.reload} />}
    {result.data && <>
      <Panel title="Сведения об угрозе"><div className="panel-padding admin-evidence">
        <code>{result.data.url}</code><p>{result.data.description}</p>
        <span>{threatLabel[result.data.type]} · {sourceLabel[result.data.source]} · {dateText(result.data.created_at, true)}</span>
      </div></Panel>
      {result.data.evidence && <Evidence data={result.data.evidence} />}
      <DecisionForm key={result.data.id} item={result.data} reload={result.reload} />
      <Panel title="История статусов"><ol className="timeline">{result.data.history.map((item) => <li key={item.id}>
        <StatusBadge status={item.status} /><time>{dateText(item.created_at, true)}</time>
        <small>{item.changed_by ? `Аккаунт #${item.changed_by}` : 'Система'}{item.published ? ' · Опубликована' : ''}</small>
        {item.comment && <p>{item.comment}</p>}
      </li>)}</ol></Panel>
    </>}
  </>
}

function UserRow({ item, reload }: { item: User; reload: () => void }) {
  const { user } = useAuth()
  const [role, setRole] = useState(item.role)
  const [active, setActive] = useState(item.active)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function save() {
    setBusy(true); setError('')
    try { await api(`/admin/users/${item.id}`, 'PATCH', { role, active }); reload() }
    catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  const own = user?.id === item.id
  return <tr>
    <td className="table-url"><strong>{item.username}</strong><small>{item.email}</small></td>
    <td>{dateText(item.created_at)}</td>
    <td><select disabled={own || busy} aria-label={`Роль ${item.username}`} value={role} onChange={(event) => setRole(event.target.value as User['role'])}>
      <option value="user">Участник</option><option value="admin">Администратор</option>
    </select></td>
    <td><select disabled={own || busy} aria-label={`Доступ ${item.username}`} value={String(active)} onChange={(event) => setActive(event.target.value === 'true')}>
      <option value="true">Активен</option><option value="false">Заблокирован</option>
    </select></td>
    <td>{own ? <small>Ваш аккаунт</small> : <Button size="compact" variant="secondary" disabled={busy || (role === item.role && active === item.active)} onClick={save}>Сохранить</Button>}{error && <small className="row-error" role="alert">{error}</small>}</td>
  </tr>
}

export function AdminUsers() {
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const result = useApi<Page<User>>('/admin/users?' + queryString({ q, page }))
  return <><PageIntro label="Администрирование" title="Пользователи" description="Управляйте ролями и блокировкой аккаунтов." />
    <TablePanel><div className="toolbar"><SearchField value={q} onChange={(value) => { setQ(value); setPage(1) }} label="Поиск пользователей" placeholder="Имя пользователя или почта" /></div>
      {result.loading && <Loading />}{result.error && <ErrorState text={result.error} retry={result.reload} />}
      {result.data && <>{result.data.items.length ? <div className="table-scroll" tabIndex={0} role="region" aria-label="Таблица пользователей"><table><thead><tr><th>Пользователь</th><th>Регистрация</th><th>Роль</th><th>Доступ</th><th>Действие</th></tr></thead>
        <tbody>{result.data.items.map((item) => <UserRow key={item.id} item={item} reload={result.reload} />)}</tbody></table></div> : <Empty title="Пользователи не найдены" />}
        <Pagination {...result.data} onPage={setPage} /></>}
    </TablePanel></>
}

const auditLabels: Record<string, string> = {
  login: 'Вход', logout: 'Выход', login_failed: 'Неудачный вход', register: 'Регистрация',
  admin_provisioned: 'Назначение администратора', password_changed: 'Изменение пароля',
  threat_created: 'Создание заявки', threat_confirmed: 'Подтверждение угрозы', threat_rejected: 'Отклонение заявки',
  threat_pending: 'Возврат на модерацию', user_user_active: 'Доступ участника', user_admin_active: 'Доступ администратора',
  user_user_blocked: 'Блокировка участника', user_admin_blocked: 'Блокировка администратора',
}

export function AdminAudit() {
  const [page, setPage] = useState(1)
  const result = useApi<Page<Audit>>(`/admin/audit?page=${page}`)
  return <><PageIntro label="Администрирование" title="Журнал действий" description="События модерации, управления доступом и входа." />
    <TablePanel><div className="panel-heading"><h2><ClipboardList size={18} /> События</h2></div>
      {result.loading && <Loading />}{result.error && <ErrorState text={result.error} retry={result.reload} />}
      {result.data && <>{result.data.items.length ? <div className="table-scroll" tabIndex={0} role="region" aria-label="Таблица журнала действий"><table><thead><tr><th>Время</th><th>Действие</th><th>Инициатор</th><th>Объект</th></tr></thead>
        <tbody>{result.data.items.map((item) => <tr key={item.id}><td>{dateText(item.created_at, true)}</td><td>{auditLabels[item.action] || item.action}</td>
          <td className="mono">{item.actor_id ? `#${item.actor_id}` : '—'}</td><td>{item.target_id ? item.target_type === 'threat'
            ? <Link to={`/admin/threats/${item.target_id}`}>Угроза #{item.target_id}</Link>
            : `Аккаунт #${item.target_id}` : '—'}</td></tr>)}</tbody></table></div> : <Empty title="События отсутствуют" />}
        <Pagination {...result.data} onPage={setPage} /></>}
    </TablePanel></>
}
