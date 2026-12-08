import { useCallback, useEffect, useState } from 'react'

class ApiError extends Error {}

export async function api<T>(url: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-GuardLink-Request'] = '1'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const response = await fetch('/api' + url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    signal,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data) {
    throw new ApiError(data?.detail || 'Сервис временно недоступен. Попробуйте ещё раз.')
  }
  return data as T
}

export function errorText(error: unknown) {
  return error instanceof ApiError ? error.message : 'Не удалось подключиться к GuardLink.'
}

export function useApi<T>(url: string | null, refreshOnFocus = false) {
  const [record, setRecord] = useState<{ url: string; data?: T; error?: string }>()
  const [version, setVersion] = useState(0)
  const reload = useCallback(() => setVersion((old) => old + 1), [])
  useEffect(() => {
    if (!url) return
    const controller = new AbortController()
    api<T>(url, 'GET', undefined, controller.signal).then(
      (data) => { if (!controller.signal.aborted) setRecord({ url, data }) },
      (error: unknown) => { if (!controller.signal.aborted) setRecord({ url, error: errorText(error) }) },
    )
    return () => controller.abort()
  }, [url, version])
  useEffect(() => {
    if (!refreshOnFocus) return
    window.addEventListener('focus', reload)
    return () => window.removeEventListener('focus', reload)
  }, [refreshOnFocus, reload])
  const active = record?.url === url ? record : undefined
  return { data: active?.data, error: active?.error, loading: Boolean(url && !active), reload }
}

export function queryString(params: Record<string, string | number | undefined>) {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value))
  }
  return search.toString()
}

export type ScanStep = 'database' | 'heuristics'

export async function scanUrl(url: string, signal: AbortSignal, onStep: (step: ScanStep) => void) {
  const response = await fetch('/api/checks', {
    method: 'POST',
    headers: {
      Accept: 'application/x-ndjson',
      'Content-Type': 'application/json',
      'X-GuardLink-Request': '1',
    },
    body: JSON.stringify({ url }),
    signal,
  })
  if (!response.ok || !response.body) {
    const data = await response.json().catch(() => null)
    throw new ApiError(data?.detail || 'Не удалось начать проверку.')
  }

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
  let pending = ''
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      pending += value
      const lines = pending.split('\n')
      pending = lines.pop() ?? ''
      for (const line of lines) {
        const event = JSON.parse(line) as { step?: ScanStep; status?: string; result?: { id: string }; error?: string }
        if (event.error) throw new ApiError(event.error)
        if (event.step && event.status === 'done') onStep(event.step)
        if (event.result) return event.result
      }
    }
    throw new ApiError('Проверка прервалась. Попробуйте ещё раз.')
  } finally {
    await reader.cancel().catch(() => undefined)
  }
}
