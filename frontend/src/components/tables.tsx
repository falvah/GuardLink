import { ArrowUpRight, RotateCw, Search } from 'lucide-react'
import { Link } from 'react-router-dom'
import { dateText, sourceLabel, threatLabel } from '../lib/format'
import type { Check, Threat } from '../lib/types'
import { Empty, Panel, RiskBadge, StatusBadge } from './common'
import { Button } from './ui/button'

export function SearchField({ value, onChange, label, placeholder }: {
  value: string; onChange: (value: string) => void; label: string; placeholder: string
}) {
  return <label className="search-field"><Search size={17} /><span className="sr-only">{label}</span>
    <input value={value} maxLength={120} placeholder={placeholder} onChange={(event) => onChange(event.target.value)} />
  </label>
}

export function ThreatTable({ items, context = 'public', filtered = false }: {
  items: Threat[]; context?: 'public' | 'admin' | 'personal'; filtered?: boolean
}) {
  if (!items.length && context === 'public' && !filtered) return <Empty title="Опубликованных угроз пока нет" text="Проверьте ссылку и отправьте заявку из отчёта. Здесь появятся домены, которые модератор подтвердил и разрешил опубликовать." />
  if (!items.length && context === 'personal') return <Empty title="Вы пока не отправляли заявки" text="Откройте результат проверки и нажмите «Создать заявку»." />
  if (!items.length) return <Empty title="Угрозы не найдены" text="Здесь появятся записи, соответствующие выбранным условиям." />
  return <div className="table-scroll" tabIndex={0} role="region" aria-label="Таблица угроз"><table>
    <thead><tr><th>Обезвреженный URL</th><th>Тип</th><th>Обнаружена</th><th>Подтверждена</th>{context !== 'public' && <th>Статус</th>}<th>Источник</th>{context !== 'public' && <th className="table-action">Действие</th>}</tr></thead>
    <tbody>{items.map((item) => <tr key={item.id}>
      <td className="table-url"><code>{item.url}</code>{context === 'personal' && <small>{item.description}</small>}</td>
      <td><span className="type-tag">{threatLabel[item.type]}</span></td><td>{dateText(item.created_at)}</td>
      <td>{dateText(item.confirmed_at)}</td>{context !== 'public' && <td><StatusBadge status={item.status} /></td>}<td>{sourceLabel[item.source]}</td>
      {context === 'admin' && <td className="table-action"><Button variant="ghost" size="icon" asChild><Link aria-label={`Открыть заявку ${item.id}`} to={`/admin/threats/${item.id}`}><ArrowUpRight size={17} /></Link></Button></td>}
      {context === 'personal' && <td className="table-action">{item.evidence_check_id && <Button variant="ghost" size="icon" asChild><Link aria-label="Открыть проверку" to={`/checks/${item.evidence_check_id}`}><ArrowUpRight size={17} /></Link></Button>}</td>}
    </tr>)}</tbody>
  </table></div>
}

export function CheckTable({ items, repeat, pending }: { items: Check[]; repeat?: (id: string) => void; pending?: string }) {
  if (!items.length) return <Empty title="Проверок пока нет" text="Сохранённые результаты будут доступны здесь." />
  return <div className="table-scroll" tabIndex={0} role="region" aria-label="Таблица проверок"><table>
    <thead><tr><th>URL</th><th>Риск</th><th>Оценка</th><th>Время проверки (UTC)</th><th className="table-action">Действия</th></tr></thead>
    <tbody>{items.map((item) => <tr key={item.id}>
      <td className="table-url"><code>{item.url}</code></td><td><RiskBadge risk={item.risk} /></td>
      <td className="mono">{item.risk_score}/100</td><td>{dateText(item.created_at, true, 'UTC')}</td>
      <td className="table-action"><div className="row-actions">{repeat && <Button variant="ghost" size="icon" aria-label="Повторить анализ" disabled={Boolean(pending)} onClick={() => repeat(item.id)}><RotateCw size={15} className={pending === item.id ? 'spin' : ''} /></Button>}
        <Button variant="ghost" size="icon" asChild><Link to={`/checks/${item.id}`} aria-label="Подробнее о проверке"><ArrowUpRight size={16} /></Link></Button></div></td>
    </tr>)}</tbody>
  </table></div>
}

export function TablePanel({ children }: { children: React.ReactNode }) {
  return <Panel className="table-panel">{children}</Panel>
}
