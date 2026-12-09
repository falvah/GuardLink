import { AlertCircle, ArrowLeft, ArrowRight, Inbox, LoaderCircle } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from './ui/button'
import { riskLabel, statusLabel } from '../lib/format'
import type { Risk, ThreatStatus } from '../lib/types'

export function Loading({ text = 'Загрузка…' }: { text?: string }) {
  return <div className="feedback loading" role="status"><LoaderCircle className="spin" size={20} /> {text}</div>
}

export function ErrorState({ text, retry }: { text: string; retry?: () => void }) {
  return <div className="feedback error" role="alert"><AlertCircle size={18} /><span>{text}</span>
    {retry && <Button variant="secondary" size="compact" onClick={retry}>Повторить</Button>}</div>
}

export function Empty({ title, text }: { title: string; text?: string }) {
  return <div className="empty"><Inbox size={25} /><strong>{title}</strong>{text && <p>{text}</p>}</div>
}

export function Panel({ title, detail, action, children, className = '' }: {
  title?: string; detail?: string; action?: ReactNode; children: ReactNode; className?: string
}) {
  return <section className={`panel ${className}`}>
    {title && <div className="panel-heading"><div><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{action}</div>}
    {children}
  </section>
}

export function PageIntro({ label, title, description, action }: {
  label?: string; title: string; description?: string; action?: ReactNode
}) {
  return <div className="page-intro"><div>{label && <div className="eyebrow">{label}</div>}<h1>{title}</h1>
    {description && <p>{description}</p>}</div>{action}</div>
}

export function RiskBadge({ risk }: { risk: Risk }) {
  return <span className={`badge risk-${risk}`}><i />{riskLabel[risk]}</span>
}

export function StatusBadge({ status }: { status: ThreatStatus | 'unknown' }) {
  return <span className={`badge status-${status}`}><i />{statusLabel[status]}</span>
}

export function Pagination({ page, total, limit, onPage }: {
  page: number; total: number; limit: number; onPage: (value: number) => void
}) {
  const pages = Math.max(1, Math.ceil(total / limit))
  return <div className="pagination">
    <span>Всего записей · {total}</span><div>
      <Button variant="secondary" size="icon" aria-label="Предыдущая страница" disabled={page <= 1} onClick={() => onPage(page - 1)}><ArrowLeft size={16} /></Button>
      <span>{page} / {pages}</span>
      <Button variant="secondary" size="icon" aria-label="Следующая страница" disabled={page >= pages} onClick={() => onPage(page + 1)}><ArrowRight size={16} /></Button>
    </div>
  </div>
}

export function Progress({ value, total, label }: { value: number; total: number; label: string }) {
  return <progress className="progress" value={Math.min(value, total || 1)} max={total || 1} aria-label={label} />
}
