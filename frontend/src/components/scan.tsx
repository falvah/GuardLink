import { ArrowRight, Check, Link2, LoaderCircle } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { errorText, scanUrl, type ScanStep } from '../lib/api'
import { ErrorState } from './common'
import { Button } from './ui/button'

const steps: [ScanStep, string][] = [
  ['database', 'Внутренняя база угроз'],
  ['heuristics', 'Признаки фишинга'],
]

export function ScanForm() {
  const navigate = useNavigate()
  const activeScan = useRef<AbortController | null>(null)
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<ScanStep[]>([])
  const [error, setError] = useState('')
  useEffect(() => () => activeScan.current?.abort(), [])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (activeScan.current) return
    const controller = new AbortController()
    activeScan.current = controller
    setBusy(true)
    setProgress([])
    setError('')
    try {
      const result = await scanUrl(url.trim(), controller.signal, (step) => {
        setProgress((current) => [...current, step])
      })
      if (!controller.signal.aborted) navigate(`/checks/${result.id}`)
    } catch (cause) {
      if (!controller.signal.aborted) setError(errorText(cause))
    } finally {
      activeScan.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }
  return <form className="scan-form" onSubmit={submit}>
    <label className="sr-only" htmlFor="url-input">Адрес для проверки</label>
    <div className="scan-input">
      <Link2 size={20} className="url-icon" />
      <input id="url-input" required readOnly={busy} maxLength={2048} value={url} onChange={(event) => setUrl(event.target.value)}
        aria-describedby="scan-privacy"
        placeholder="https://example.com" inputMode="url" autoCapitalize="none" autoComplete="off" spellCheck={false} />
      <Button type="submit" disabled={busy}>
        {busy ? <LoaderCircle className="spin" size={17} /> : <ArrowRight size={17} />}
        {busy ? 'Проверяем…' : 'Проверить'}
      </Button>
    </div>
    <small id="scan-privacy">GuardLink сохраняет адрес. Избегайте ссылок с паролями и одноразовыми токенами.</small>
    {busy && <ul className="scan-progress" aria-live="polite">
      {steps.map(([key, title]) => {
        const done = progress.includes(key)
        const Icon = done ? Check : LoaderCircle
        return <li key={key}><Icon size={15} className={done ? 'step-done' : 'spin'} />
          <span>{title}</span><small>{done ? 'Готово' : 'Проверяем…'}</small>
        </li>
      })}
    </ul>}
    {error && <ErrorState text={error} />}
  </form>
}
