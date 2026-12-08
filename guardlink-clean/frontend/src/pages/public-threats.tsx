import { Database } from 'lucide-react'
import { useState } from 'react'
import { ErrorState, Loading, PageIntro, Pagination } from '../components/common'
import { SearchField, TablePanel, ThreatTable } from '../components/tables'
import { queryString, useApi } from '../lib/api'
import { threatLabel } from '../lib/format'
import type { Page, Threat } from '../lib/types'

export function PublicThreats() {
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [sort, setSort] = useState('new')
  const [page, setPage] = useState(1)
  const result = useApi<Page<Threat>>('/threats?' + queryString({ q, type, sort, page }), true)
  return <div className="container standard-page">
    <div className="page-symbol"><Database size={25} /></div>
    <PageIntro title="База угроз" description="Подтверждённые модераторами записи. Адреса обезврежены, параметры и пути скрыты." />
    <TablePanel>
      <div className="toolbar">
        <SearchField value={q} onChange={(value) => { setQ(value); setPage(1) }} label="Поиск по домену" placeholder="Поиск по домену" />
        <select aria-label="Тип угрозы" value={type} onChange={(event) => { setType(event.target.value); setPage(1) }}>
          <option value="">Все типы</option>{Object.entries(threatLabel).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
        </select>
        <select aria-label="Сортировка" value={sort} onChange={(event) => { setSort(event.target.value); setPage(1) }}>
          <option value="new">Недавно подтверждённые</option><option value="old">Ранее подтверждённые</option><option value="detected">По дате обнаружения</option>
        </select>
      </div>
      {result.loading && <Loading />}
      {result.error && <ErrorState text={result.error} retry={result.reload} />}
      {result.data && <><ThreatTable items={result.data.items} filtered={Boolean(q.trim() || type || result.data.total)} /><Pagination {...result.data} onPage={setPage} /></>}
    </TablePanel>
  </div>
}
