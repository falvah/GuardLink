export type Risk = 'low' | 'moderate' | 'high' | 'critical'
export type ThreatType = 'phishing' | 'malware' | 'fraud' | 'other'
export type ThreatStatus = 'pending' | 'confirmed' | 'rejected'

export interface User {
  id: number
  username: string
  email: string
  role: 'user' | 'admin'
  active: boolean
  created_at: string
}

export interface Page<T> {
  items: T[]
  total: number
  page: number
  limit: number
}

export interface Stats {
  checks: number
  threats: number
  members: number
}

export interface Threat {
  id: number
  url: string
  type: ThreatType
  status: ThreatStatus
  source: 'community' | 'admin' | 'demo' | 'phishing_db'
  created_at: string
  confirmed_at: string | null
  description?: string
  evidence_check_id?: string | null
  published?: boolean
  reported_by?: number | null
}

export interface Event {
  id: number
  status: ThreatStatus
  comment: string
  published: boolean
  changed_by: number | null
  created_at: string
}

export interface SecretThreat extends Threat {
  evidence: CheckDetail | null
  history: Event[]
}

export interface Audit {
  id: number
  actor_id: number | null
  action: string
  target_type: string
  target_id: number | null
  created_at: string
}

export interface Check {
  id: string
  url: string
  risk_score: number
  risk: Risk
  created_at: string
  local_status: ThreatStatus | 'unknown'
}

export interface FeedResult {
  code: string
  name: string
  status: 'match' | 'no_match' | 'no_feed' | 'unknown'
  updated_at: string | null
  cached: boolean
}

export interface Reason {
  code: string
  name: string
  source: string
  description: string
  contribution: number
}

export interface CheckDetail extends Check {
  website?: { domain: string; catalog_domain: string | null; catalog_source?: string | null }
  reasons: Reason[]
  sources: FeedResult[]
  local_updated_at: string | null
}

export interface Level {
  number: number
  name: string
  xp: number
  minimum: number
  next: number | null
}

export interface Achievement {
  id: number
  name: string
  description: string
  icon: string
  xp: number
  target: number
  progress: number
  unlocked_at: string | null
}

export interface Overview {
  checks: number
  confirmed: number
  reports: number
  level: Level
  recent: Check[]
  activity: { date: string; checks: number }[]
  achievements: Achievement[]
}

export interface Reward {
  threat_id: number
  amount: number
  created_at: string
}
