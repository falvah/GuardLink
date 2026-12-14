import { Activity, ArrowLeft, ArrowUpRight, Database, Flag, Globe2, RotateCw, ShieldCheck } from 'lucide-react'
import { useState, type CSSProperties, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ErrorState, Loading, PageIntro, Panel, RiskBadge, StatusBadge } from '../components/common'
import { Button } from '../components/ui/button'
import { api, errorText, useApi } from '../lib/api'
import { useAuth } from '../lib/auth'
import { dateText, threatLabel } from '../lib/format'
import type { CheckDetail, FeedResult, ThreatType } from '../lib/types'

const feedStatus: Record<FeedResult['status'], string> = {
  match: 'Найдено совпадение',
  no_match: 'Совпадений нет',
  no_feed: 'Список пока недоступен',
  unknown: 'Нет данных в отчёте',
}

const catalogSource: Record<string, string> = {
  bank_of_russia: 'Реестр Банка России',
  cisa: 'Федеральный реестр .gov',
  guardlink: 'Каталог брендов GuardLink',
}

function knownThreat(data: CheckDetail) {
  return data.local_status === 'confirmed' || data.sources.some((source) => source.status === 'match')
}

export function Evidence({ data, showUrl = false }: { data: CheckDetail; showUrl?: boolean }) {
  const ringStyle = { '--score': `${data.risk_score}%` } as CSSProperties
  const known = knownThreat(data)
  const high = data.risk === 'high' || data.risk === 'critical'
  const conclusion = known ? 'Ссылка совпала с известной угрозой'
    : high ? 'Несколько признаков указывают на высокий риск'
    : data.reasons.length ? 'Обнаружены подозрительные признаки' : 'Подозрительных признаков не обнаружено'
  const explanation = data.local_status === 'confirmed' ? 'Полный адрес найден во внутренней базе GuardLink.'
    : known ? 'Совпадение сохранено в архиве этой проверки.'
    : 'Оценка учитывает признаки в тексте адреса. Содержимое страницы остаётся за пределами анализа.'
  const signals = new Set(data.reasons.map((reason) => reason.code))
  const possibleImpersonation = ['brand', 'brand_subdomain', 'brand_path', 'domain_in_subdomain', 'lure_phrase']
    .some((signal) => signals.has(signal))
  const advice = known || high ? 'Не открывайте ссылку. Если нужен этот сайт, найдите его официальный адрес самостоятельно.'
    : signals.has('disguised_file') || signals.has('executable') ? 'Уточните у отправителя, что это за файл. Не скачивайте и не запускайте его без подтверждения.'
    : possibleImpersonation ? 'Не вводите пароль или данные карты по этой ссылке. Откройте нужный сервис по известному вам адресу.'
    : signals.has('redirect') ? 'Сверьте основной домен. Если нужен конкретный сервис, откройте его по известному вам адресу.'
    : 'Если сомневаетесь, уточните у отправителя, откуда ссылка, и откройте нужный сайт по известному адресу.'
  return <div className="result-content">
    <Panel title="Оценка риска">
      <div className="result-verdict">
        <div className={`score-ring risk-${data.risk}`} style={ringStyle} role="img" aria-label={`Оценка риска ${data.risk_score} из 100`}>
          <div><strong>{data.risk_score}</strong><span>из 100</span></div>
        </div>
        <div className="verdict-text">
          <RiskBadge risk={data.risk} />
          <h3>{conclusion}</h3>
          <p>{explanation}</p>
          <p className="result-advice">{advice}</p>
        </div>
      </div>
    </Panel>
    {showUrl && (data.url.length > 120
      ? <details className="result-url"><summary>Показать полный адрес из отчёта</summary><code>{data.url}</code></details>
      : <div className="result-url"><ShieldCheck size={18} /><code>{data.url}</code></div>)}
    <div className="result-evidence-grid">
      {data.website && <Panel title="Домен ссылки">
        <div className="domain-summary">
          <Globe2 size={20} aria-hidden="true" />
          <div>
            <code>{data.website.domain}</code>
            <p>{data.website.catalog_domain
              ? <>Есть запись в каталоге{data.website.catalog_domain !== data.website.domain && (
                <> для <strong>{data.website.catalog_domain}</strong></>
              )}</>
              : 'Домен отсутствует в каталоге официальных адресов.'}</p>
            {data.website.catalog_source && <small>{catalogSource[data.website.catalog_source]}</small>}
          </div>
        </div>
      </Panel>}
      <Panel title="Локальная проверка">
        <div className="source-list">
          <div><Database size={18} /><span><strong>База GuardLink</strong>
            <small>{data.local_updated_at ? `Обновлено ${dateText(data.local_updated_at, true)}` : 'Дата обновления отсутствует'}</small>
          </span><StatusBadge status={data.local_status} /></div>
          <div><Activity size={18} /><span><strong>Анализ адреса</strong></span>
            <small>{data.reasons.some((reason) => reason.source === 'Эвристика') ? 'Есть признаки риска' : 'Признаков риска нет'}</small>
          </div>
        </div>
      </Panel>
    </div>
    {data.sources.length > 0 && <details className="result-url">
      <summary>Архив внешних источников этой проверки</summary>
      <div className="source-list">
        {data.sources.map((source) => <div key={source.code}>
          <Database size={18} /><span><strong>{source.name}</strong>
            <small>{source.updated_at ? `Обновлено ${dateText(source.updated_at, true)}` : 'Дата обновления отсутствует'}
              {source.cached && ' · Сохранённая копия'}</small>
          </span><small className={source.status === 'match' ? 'source-match' : ''}>{feedStatus[source.status]}</small>
        </div>)}
      </div>
    </details>}
    <Panel title="Причины оценки" detail={`Проверено ${dateText(data.created_at, true)}`}>
      {data.reasons.length > 0 ? <ul className="reason-list">{data.reasons.map((item) => <li key={item.code}>
        <span className="reason-icon"><Flag size={16} /></span><div><strong>{item.name}</strong><small>{item.source}</small><p>{item.description}</p></div>
        <span className="mono reason-points">{item.contribution > 0 ? `+${item.contribution}` : '0'}</span>
      </li>)}</ul> : <p className="source-notice">Сигналов, повышающих оценку риска, не обнаружено.</p>}
    </Panel>
  </div>
}

export function ResultPage() {
  const { id } = useParams()
  const auth = useAuth()
  const result = useApi<CheckDetail>(id ? `/checks/${id}` : null)
  const navigate = useNavigate()
  const [busy, setBusy] = useState('')
  const [repeatError, setRepeatError] = useState('')
  const [reportError, setReportError] = useState('')
  const [report, setReport] = useState(false)
  const [sent, setSent] = useState(false)
  if (result.loading) return <div className="container standard-page"><Loading text="Загружаем отчёт…" /></div>
  if (!result.data) return <div className="container standard-page"><ErrorState text={result.error || 'Проверка не найдена.'} retry={result.reload} /><div className="inline-actions"><Button asChild><Link to="/#scan">Новая проверка</Link></Button></div></div>
  const data = result.data

  async function repeat() {
    setBusy('repeat')
    setRepeatError('')
    try {
      const updated = await api<CheckDetail>(`/checks/${data.id}/repeat`, 'POST')
      navigate(`/checks/${updated.id}`)
    } catch (cause) { setRepeatError(errorText(cause)) }
    finally { setBusy('') }
  }

  async function submitReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setBusy('report')
    setReportError('')
    try {
      await api('/reports', 'POST', { check_id: data.id, type: form.get('type') as ThreatType, description: form.get('description') })
      setSent(true); setReport(false)
    } catch (cause) { setReportError(errorText(cause)) }
    finally { setBusy('') }
  }

  return <div className="container standard-page result-page">
    <Link className="back-link" to="/#scan"><ArrowLeft size={16} /> Новая проверка</Link>
    <PageIntro title="Результат проверки" action={<div className="inline-actions">
      <Button variant="secondary" disabled={Boolean(busy)} onClick={repeat}><RotateCw size={16} className={busy === 'repeat' ? 'spin' : ''} />Повторить анализ</Button>
    </div>} />
    {repeatError && <ErrorState text={repeatError} />}
    <Evidence data={data} showUrl />
    {auth.user && !knownThreat(data) && <Panel title="Сообщить об угрозе" detail="Отправьте этот адрес и объясните, что вызвало подозрения.">
      {sent ? <div className="feedback success" role="status"><ShieldCheck size={18} /> Заявка отправлена на модерацию. <Link to="/dashboard/reports">Мои угрозы <ArrowUpRight size={14} /></Link></div>
      : report ? <form className="form-stack bounded-form" onSubmit={submitReport}>
        <label>Тип угрозы<select name="type">{Object.entries(threatLabel).map(([key, text]) => <option key={key} value={key}>{text}</option>)}</select></label>
        <label>Почему адрес подозрителен<textarea name="description" rows={3} required minLength={8} maxLength={1000} placeholder="Опишите признаки, которые заметили" /></label>
        {reportError && <ErrorState text={reportError} />}
        <div className="inline-actions"><Button type="submit" disabled={Boolean(busy)}>Отправить на модерацию</Button><Button variant="secondary" disabled={busy === 'report'} onClick={() => { setReportError(''); setReport(false) }}>Отмена</Button></div>
      </form> : <Button className="panel-action" onClick={() => setReport(true)}><Flag size={16} />Создать заявку</Button>}
    </Panel>}
  </div>
}
