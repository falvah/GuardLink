import { Award, Database, Flag, History, LayoutDashboard, LogOut, Menu, Moon, ScanLine, Settings, Shield, Sun, Users, X } from 'lucide-react'
import { useState } from 'react'
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { api, errorText } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Button } from './ui/button'
import { ErrorState, Loading } from './common'

export function Logo() {
  return <Link className="logo" to="/" aria-label="GuardLink, главная"><img src="/guardlink.svg" alt="" width="34" height="34" /><span>Guard<span>Link</span></span></Link>
}

function Theme() {
  const [light, setLight] = useState(() => document.documentElement.dataset.theme === 'light')
  return <Button variant="ghost" size="icon" className="theme-button" aria-label={light ? 'Тёмная тема' : 'Светлая тема'} onClick={() => {
    const theme = light ? 'dark' : 'light'
    document.documentElement.dataset.theme = theme
    localStorage.setItem('guardlink-theme', theme)
    setLight(!light)
  }}>{light ? <Moon size={18} /> : <Sun size={18} />}</Button>
}

export function Header() {
  const { user } = useAuth()
  const [open, setOpen] = useState(false)
  const location = useLocation()
  return <header className="site-header"><div className="container nav-container">
    <Logo />
    <nav className={`main-nav ${open ? 'open' : ''}`} aria-label="Основная навигация">
      <Link to="/#scan" className={location.pathname === '/' || location.pathname.startsWith('/checks/') ? 'active' : ''} onClick={() => setOpen(false)}>Проверка ссылок</Link>
      <NavLink to="/threats" onClick={() => setOpen(false)}>База угроз</NavLink>
      <NavLink to={user ? '/dashboard' : '/login'} onClick={() => setOpen(false)}>Личный кабинет</NavLink>
    </nav>
    <div className="header-actions">
      <Theme />
      <Button size="icon" variant="ghost" className="menu-toggle" aria-label="Меню" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? <X size={20} /> : <Menu size={20} />}</Button>
    </div>
  </div></header>
}

export function SiteLayout() {
  return <><Header />
    <main id="main"><Outlet /></main>
    <footer className="site-footer"><div className="container footer-inner">
      <small>GuardLink · учебный проект</small>
    </div></footer></>
}

const accountLinks = [
  ['', LayoutDashboard, 'Обзор'], ['scan', ScanLine, 'Проверить ссылку'], ['history', History, 'История проверок'],
  ['reports', Flag, 'Мои угрозы'], ['achievements', Award, 'Достижения'], ['settings', Settings, 'Настройки'],
] as const
const adminLinks = [
  ['', Shield, 'Модерация'], ['users', Users, 'Пользователи'], ['audit', History, 'Журнал действий'],
] as const

export function Workspace({ admin = false }: { admin?: boolean }) {
  const auth = useAuth()
  const navigate = useNavigate()
  const [signoutError, setSignoutError] = useState('')
  const [signingOut, setSigningOut] = useState(false)
  const location = useLocation()
  if (auth.loading) return <Loading />
  if (auth.error) return <ErrorState text={auth.error} retry={() => window.location.reload()} />
  if (!auth.user) return <Navigate to="/login" state={{ next: location.pathname }} replace />
  if (admin && auth.user.role !== 'admin') return <Navigate to="/dashboard" replace />
  const root = admin ? '/admin' : '/dashboard'
  async function logout() {
    setSigningOut(true)
    setSignoutError('')
    try {
      await api('/auth/logout', 'POST')
      auth.setUser(null)
      navigate('/')
    } catch (error) { setSignoutError(errorText(error)) }
    finally { setSigningOut(false) }
  }
  return <div className="container workspace">
    <aside className="sidebar">
      <div className="sidebar-profile"><span className="avatar large">{auth.user.username[0].toUpperCase()}</span>
        <div><strong>{auth.user.username}</strong><small>{admin ? 'Администрирование' : 'Личный кабинет'}</small></div></div>
      <nav aria-label={admin ? 'Управление' : 'Личный кабинет'} className="sidebar-nav">
        {(admin ? adminLinks : accountLinks).map(([path, Icon, text]) => <NavLink key={path} to={path ? `${root}/${path}` : root} end={!path}>
          <Icon size={17} />{text}
        </NavLink>)}
        {auth.user.role === 'admin' && <Link className="sidebar-switch" to={admin ? '/dashboard' : '/admin'}><Database size={16} />{admin ? 'Личный кабинет' : 'Администрирование'}</Link>}
      </nav>
      <Button variant="ghost" className="logout" onClick={logout} disabled={signingOut}><LogOut size={17} />Выйти</Button>
      {signoutError && <ErrorState text={signoutError} />}
    </aside>
    <div className="workspace-main"><Outlet /></div>
  </div>
}
