import { Activity, ArrowRight, Award, ChartNoAxesColumn, Flag, LockKeyhole, Radar, RotateCw, ScanLine, Shield, Target } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Empty, ErrorState, Loading, PageIntro, Pagination, Panel, Progress } from '../components/common'
import { ScanForm } from '../components/scan'
import { CheckTable, SearchField, TablePanel, ThreatTable } from '../components/tables'
import { Button } from '../components/ui/button'
import { api, errorText, queryString, useApi } from '../lib/api'
import { MIN_PASSWORD_LENGTH, passwordLengthError, useAuth } from '../lib/auth'
import { dateText, numberFormat, riskLabel } from '../lib/format'
import type { Achievement, Check, CheckDetail, Level, Overview, Page, Reward, Threat, User } from '../lib/types'

function LevelCard({ level }: { level: Level }) {
  return <div className="panel level-card"><div className="level-icon"><Shield size={25} /></div><div className="level-content">
    <small>Уровень {level.number}</small><strong>{level.name}</strong>
    <Progress value={level.next ? level.xp - level.minimum : 1} total={level.next ? level.next - level.minimum : 1} label="Прогресс до следующего уровня" />
    <div><span className="mono">{numberFormat.format(level.xp)} XP</span><span>{level.next ? `До следующего уровня · ${level.next - level.xp} XP` : 'Максимальный уровень'}</span></div>
  </div></div>
}

const achievementIcons = { scan: ScanLine, flag: Flag, radar: Radar, shield: Shield, chart: ChartNoAxesColumn, award: Award }

function AchievementCard({ item }: { item: Achievement }) {
  const Icon = achievementIcons[item.icon as keyof typeof achievementIcons] || Target
  return <article className={`panel achievement-card ${item.unlocked_at ? 'earned' : ''}`}>
    <div className="achievement-top"><span className="feature-icon"><Icon size={22} /></span>
      <span className={`badge ${item.unlocked_at ? 'status-confirmed' : 'status-unknown'}`}>{item.unlocked_at ? 'Получено' : <><LockKeyhole size={12} /> Заблокировано</>}</span></div>
    <h3>{item.name}</h3><p>{item.description}</p>
    <Progress value={item.progress} total={item.target} label={item.name} />
    <div className="achievement-bottom"><span className="mono">{item.progress} / {item.target}</span>
      <span>{item.unlocked_at ? dateText(item.unlocked_at) : item.xp > 0 ? `+${item.xp} XP` : ''}</span></div>
  </article>
}

export function Dashboard() {
  const { user } = useAuth()
  const result = useApi<Overview>('/me/overview')
  return <>
    <PageIntro label="Личный кабинет" title={`Привет, ${user?.username || ''}`} description="Ваши проверки, заявки и вклад в базу GuardLink."
      action={<Button asChild><Link to="/dashboard/scan"><ScanLine size={17} />Проверить ссылку</Link></Button>} />
    {result.loading && <Loading />}
    {result.error && <ErrorState text={result.error} retry={result.reload} />}
    {result.data && <>
      <div className="dashboard-stats">{([
        [Activity, 'Проверок', result.data.checks], [Flag, 'Отправлено угроз', result.data.reports], [Shield, 'Подтверждённых угроз', result.data.confirmed],
      ] as const).map(([Icon, name, value]) => <div key={name} className="panel mini-stat"><span className="feature-icon"><Icon size={18} /></span>
        <strong>{numberFormat.format(value)}</strong><small>{name}</small></div>)}</div>
      <div className="dashboard-middle">
        <Panel title="Активность" detail="Количество проверок за последние семь дней (UTC)">
          <div className="activity-chart">
            <ResponsiveContainer width="100%" height={200} minWidth={0}>
              <LineChart data={result.data.activity} margin={{ left: -18, right: 12, top: 10, bottom: 0 }}>
                <CartesianGrid stroke="var(--border)" vertical={false} strokeDasharray="3 4" />
                <XAxis dataKey="date" tickFormatter={(value: string) => value.slice(8)} tick={{ fill: 'var(--muted)', fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: 'var(--muted)', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip labelFormatter={(value) => String(value)} contentStyle={{ background: 'var(--card)', borderColor: 'var(--border)', borderRadius: 8, color: 'var(--foreground)' }} />
                <Line name="Проверки" type="monotone" dataKey="checks" stroke="var(--accent)" strokeWidth={2} dot={{ r: 3 }} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>
        <LevelCard level={result.data.level} />
      </div>
      <TablePanel><div className="panel-heading"><h2>Последние проверки</h2><Button asChild variant="ghost" size="compact"><Link to="/dashboard/history">Вся история <ArrowRight size={15} /></Link></Button></div><CheckTable items={result.data.recent} /></TablePanel>
      <div className="section-heading-row"><h2>Последние достижения</h2><Button asChild variant="ghost" size="compact"><Link to="/dashboard/achievements">Все достижения <ArrowRight size={15} /></Link></Button></div>
      {result.data.achievements.length ? <div className="feature-grid">{result.data.achievements.map((item) => <AchievementCard key={item.id} item={item} />)}</div> : <Panel><Empty title="Первые достижения впереди" text="Выполните проверку, чтобы открыть первое достижение." /></Panel>}
    </>}
  </>
}

export function AccountScan() {
  return <><PageIntro title="Проверить ссылку" description="Результат автоматически сохранится в вашей истории." /><Panel className="account-scan"><ScanForm /></Panel></>
}

export function HistoryPage() {
  const [filters, setFilters] = useState({ q: '', risk: '', sort: 'new', start: '', end: '', page: 1 })
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const result = useApi<Page<Check>>('/me/history?' + queryString(filters))
  const navigate = useNavigate()
  function update(key: 'q' | 'risk' | 'sort' | 'start' | 'end', value: string) {
    setFilters((last) => ({ ...last, [key]: value, page: 1 }))
  }
  async function repeat(id: string) {
    setBusy(id); setError('')
    try {
      const checked = await api<CheckDetail>(`/checks/${id}/repeat`, 'POST')
      navigate(`/checks/${checked.id}`)
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy('') }
  }
  return <><PageIntro title="История проверок" description="Просматривайте отчёты и запускайте повторный анализ. Даты и время указаны по UTC." />
    {error && <ErrorState text={error} />}
    <TablePanel><div className="toolbar">
      <SearchField value={filters.q} onChange={(value) => update('q', value)} label="Поиск по URL" placeholder="Поиск по URL" />
      <select aria-label="Уровень риска" value={filters.risk} onChange={(event) => update('risk', event.target.value)}>
        <option value="">Любой риск</option>{Object.entries(riskLabel).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
      </select>
      <select aria-label="Сортировка" value={filters.sort} onChange={(event) => update('sort', event.target.value)}>
        <option value="new">Сначала новые</option><option value="old">Сначала старые</option><option value="risk">По риску</option>
      </select>
    </div><div className="toolbar date-toolbar">
      <label>С <input type="date" value={filters.start} max={filters.end || undefined} onChange={(event) => update('start', event.target.value)} /></label>
      <label>По <input type="date" value={filters.end} min={filters.start || undefined} onChange={(event) => update('end', event.target.value)} /></label>
      <Button size="compact" variant="ghost" onClick={() => setFilters({ q: '', risk: '', sort: 'new', start: '', end: '', page: 1 })}><RotateCw size={14} /> Сбросить</Button>
    </div>
    {result.loading && <Loading />}
    {result.error && <ErrorState text={result.error} retry={result.reload} />}
    {result.data && <><CheckTable items={result.data.items} repeat={repeat} pending={busy} /><Pagination {...result.data} onPage={(page) => setFilters((last) => ({ ...last, page }))} /></>}
    </TablePanel></>
}

export function MyReports() {
  const [page, setPage] = useState(1)
  const result = useApi<Page<Threat>>(`/me/reports?page=${page}`)
  return <><PageIntro title="Мои угрозы" description="Отслеживайте статус отправленных заявок."
    action={<Button asChild variant="secondary"><Link to="/dashboard/scan"><ScanLine size={16} />Проверить ссылку</Link></Button>} />
    <TablePanel>{result.loading && <Loading />}{result.error && <ErrorState text={result.error} retry={result.reload} />}
      {result.data && <><ThreatTable items={result.data.items} context="personal" /><Pagination {...result.data} onPage={setPage} /></>}
    </TablePanel></>
}

export function Achievements() {
  const result = useApi<{ items: Achievement[]; level: Level }>('/me/achievements')
  const rewards = useApi<{ items: Reward[] }>('/me/rewards')
  return <><PageIntro title="Достижения" description="Прогресс, уровни и опыт за подтверждённые угрозы." />
    {result.loading && <Loading />}
    {result.error && <ErrorState text={result.error} retry={result.reload} />}
    {result.data && <><LevelCard level={result.data.level} /><div className="feature-grid achievement-grid">{result.data.items.map((item) => <AchievementCard key={item.id} item={item} />)}</div></>}
    <Panel title="История XP" detail="Последние начисления за подтверждённые угрозы.">
      {rewards.loading && <Loading />}{rewards.error && <ErrorState text={rewards.error} retry={rewards.reload} />}
      {rewards.data && (rewards.data.items.length ? <ul className="reward-list">{rewards.data.items.map((item) => <li key={item.threat_id}><span>Заявка #{item.threat_id}</span><small>{dateText(item.created_at, true)}</small><strong>+{item.amount} XP</strong></li>)}</ul> : <Empty title="Начислений пока нет" />)}
    </Panel></>
}

export function AccountSettings() {
  const { user, setUser } = useAuth()
  const [username, setUsername] = useState(user?.username || '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const formElement = event.currentTarget
    const form = new FormData(formElement)
    const current = String(form.get('current_password') ?? '')
    const password = String(form.get('new_password') ?? '')
    setError('')
    setSaved(false)
    if (password !== form.get('confirm_password')) {
      setError('Пароли не совпадают.')
      return
    }
    if (current || password) {
      const lengthError = passwordLengthError(current) || passwordLengthError(password, MIN_PASSWORD_LENGTH)
      if (lengthError) {
        setError(lengthError)
        return
      }
    }
    setBusy(true)
    try {
      const response = await api<{ user: User }>('/auth/profile', 'PATCH', {
        username: form.get('username'), ...(current || password ? { current_password: current, new_password: password } : {}),
      })
      setUser(response.user)
      formElement.reset()
      setUsername(response.user.username)
      setSaved(true)
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  return <><PageIntro title="Настройки" description="Управляйте профилем и паролем." />
    <Panel title="Данные профиля"><form className="form-stack bounded-form" onSubmit={submit}>
      <label>Имя пользователя<input name="username" pattern={String.raw`[\p{L}\p{N}_.\-]+`} title="От 3 до 32 символов: буквы, цифры, точка, дефис или подчёркивание" required value={username} onChange={(event) => setUsername(event.target.value)} minLength={3} maxLength={32} autoComplete="username" /></label>
      <label>Электронная почта<input value={user?.email || ''} readOnly /></label>
      <label>Текущий пароль<input name="current_password" type="password" autoComplete="current-password" /></label>
      <label>Новый пароль<input name="new_password" type="password" autoComplete="new-password" placeholder={`Минимум ${MIN_PASSWORD_LENGTH} символов`} /></label>
      <label>Повторите новый пароль<input name="confirm_password" type="password" autoComplete="new-password" /></label>
      {error && <ErrorState text={error} />}{saved && <div role="status" className="feedback success">Настройки сохранены.</div>}
      <Button type="submit" disabled={busy}>Сохранить</Button>
    </form></Panel></>
}
