import type { Risk, ThreatStatus, ThreatType } from './types'

export const riskLabel: Record<Risk, string> = {
  low: 'Низкий', moderate: 'Умеренный', high: 'Высокий', critical: 'Критический',
}
export const threatLabel: Record<ThreatType, string> = {
  phishing: 'Фишинг', malware: 'Вредоносное ПО', fraud: 'Мошенничество', other: 'Другое',
}
export const statusLabel: Record<ThreatStatus | 'unknown', string> = {
  pending: 'На модерации', confirmed: 'Подтверждена', rejected: 'Отклонена', unknown: 'Нет совпадения',
}
export const sourceLabel = { community: 'Сообщество', admin: 'Модератор', demo: 'Демо' }
export const numberFormat = new Intl.NumberFormat('ru-RU')
export function dateText(value: string | null | undefined, detailed = false) {
  if (!value) return '—'
  return new Intl.DateTimeFormat('ru-RU', detailed
    ? { dateStyle: 'medium', timeStyle: 'short' }
    : { day: 'numeric', month: 'short', year: 'numeric' }).format(new Date(value))
}
