import '@fontsource-variable/inter'
import '@fontsource/jetbrains-mono/400.css'
import './styles.css'
import { lazy, StrictMode, Suspense, useEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, Route, Routes, useLocation, useParams } from 'react-router-dom'
import { Loading, PageIntro } from './components/common'
import { SiteLayout, Workspace } from './components/layout'
import { Button } from './components/ui/button'
import { AuthProvider } from './lib/auth'
import { About, Home } from './pages/home'
import { AuthPage } from './pages/auth'
import { PublicThreats } from './pages/public-threats'

const ResultPage = lazy(() => import('./pages/result').then((page) => ({ default: page.ResultPage })))
const AccountScan = lazy(() => import('./pages/account').then((page) => ({ default: page.AccountScan })))
const AccountSettings = lazy(() => import('./pages/account').then((page) => ({ default: page.AccountSettings })))
const Achievements = lazy(() => import('./pages/account').then((page) => ({ default: page.Achievements })))
const Dashboard = lazy(() => import('./pages/account').then((page) => ({ default: page.Dashboard })))
const HistoryPage = lazy(() => import('./pages/account').then((page) => ({ default: page.HistoryPage })))
const MyReports = lazy(() => import('./pages/account').then((page) => ({ default: page.MyReports })))
const AdminAudit = lazy(() => import('./pages/admin').then((page) => ({ default: page.AdminAudit })))
const AdminQueue = lazy(() => import('./pages/admin').then((page) => ({ default: page.AdminQueue })))
const AdminThreat = lazy(() => import('./pages/admin').then((page) => ({ default: page.AdminThreat })))
const AdminUsers = lazy(() => import('./pages/admin').then((page) => ({ default: page.AdminUsers })))

document.documentElement.dataset.theme = localStorage.getItem('guardlink-theme') === 'light' ? 'light' : 'dark'

function ScrollToTop() {
  const { pathname, hash } = useLocation()
  useEffect(() => {
    const anchor = hash && document.getElementById(hash.slice(1))
    if (anchor) anchor.scrollIntoView()
    else window.scrollTo(0, 0)
  }, [pathname, hash])
  return null
}

function ResultRoute() {
  const { id } = useParams()
  return <ResultPage key={id} />
}

function MissingPage() {
  return <div className="container standard-page"><PageIntro title="Страница не найдена" /><Button asChild><Link to="/">На главную</Link></Button></div>
}

createRoot(document.getElementById('root')!).render(
  <StrictMode><BrowserRouter><AuthProvider><ScrollToTop /><Suspense fallback={<div className="container standard-page"><Loading /></div>}><Routes>
    <Route element={<SiteLayout />}>
      <Route index element={<Home />} />
      <Route path="about" element={<About />} />
      <Route path="threats" element={<PublicThreats />} />
      <Route path="login" element={<AuthPage key="login" />} />
      <Route path="register" element={<AuthPage key="register" register />} />
      <Route path="checks/:id" element={<ResultRoute />} />
      <Route path="dashboard" element={<Workspace />}>
        <Route index element={<Dashboard />} />
        <Route path="scan" element={<AccountScan />} />
        <Route path="history" element={<HistoryPage />} />
        <Route path="reports" element={<MyReports />} />
        <Route path="achievements" element={<Achievements />} />
        <Route path="settings" element={<AccountSettings />} />
      </Route>
      <Route path="admin" element={<Workspace admin />}>
        <Route index element={<AdminQueue />} />
        <Route path="threats/:id" element={<AdminThreat />} />
        <Route path="users" element={<AdminUsers />} />
        <Route path="audit" element={<AdminAudit />} />
      </Route>
      <Route path="*" element={<MissingPage />} />
    </Route>
  </Routes></Suspense></AuthProvider></BrowserRouter></StrictMode>,
)
