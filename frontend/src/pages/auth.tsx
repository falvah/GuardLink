import { ArrowRight, Eye, EyeOff, LoaderCircle, LockKeyhole } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { ErrorState, Loading } from '../components/common'
import { Button } from '../components/ui/button'
import { api, errorText } from '../lib/api'
import { MIN_PASSWORD_LENGTH, passwordLengthError, useAuth } from '../lib/auth'
import type { User } from '../lib/types'

export function AuthPage({ register = false }: { register?: boolean }) {
  const { user, loading, setUser } = useAuth()
  const location = useLocation()
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const next = typeof location.state?.next === 'string' && /^\/(?:dashboard|admin|checks)(?:\/|$)/.test(location.state.next)
    ? location.state.next : '/dashboard'
  if (loading) return <div className="container auth-frame"><Loading /></div>
  if (user) return <Navigate to={next} replace />
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const password = String(form.get('password') ?? '')
    const lengthError = passwordLengthError(password, register ? MIN_PASSWORD_LENGTH : 1)
    if (lengthError) {
      setError(lengthError)
      return
    }
    if (register && password !== form.get('confirm_password')) {
      setError('Пароли не совпадают.')
      return
    }
    const payload = { email: form.get('email'), password, ...(register && { username: form.get('username') }) }
    setBusy(true)
    setError('')
    try {
      const response = await api<{ user: User }>(`/auth/${register ? 'register' : 'login'}`, 'POST', payload)
      setUser(response.user)
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  return <div className="container auth-frame">
    <section className="panel auth-card">
      <div className="page-symbol"><LockKeyhole size={22} /></div><h1>{register ? 'Создать аккаунт' : 'Вход в GuardLink'}</h1>
      <p>{register ? 'Сохраняйте проверки и сообщайте о новых угрозах.' : 'Откройте историю проверок и достижения.'}</p>
      <form className="form-stack" onSubmit={submit}>
        {register && <label>Имя пользователя<input name="username" pattern={String.raw`[\p{L}\p{N}_.\-]+`} title="От 3 до 32 символов: буквы, цифры, точка, дефис или подчёркивание" required autoComplete="username" minLength={3} maxLength={32} placeholder="Имя пользователя" /></label>}
        <label>Электронная почта<input type="text" inputMode="email" name="email" required autoComplete={register ? 'email' : 'username'} autoCapitalize="none" spellCheck={false} placeholder="name@example.com" /></label>
        <label>Пароль<span className="password-field"><input type={show ? 'text' : 'password'} name="password" required
          autoComplete={register ? 'new-password' : 'current-password'}
          placeholder={register ? `Минимум ${MIN_PASSWORD_LENGTH} символов` : 'Ваш пароль'} />
          <Button size="icon" variant="ghost" aria-label={show ? 'Скрыть пароль' : 'Показать пароль'} onClick={() => setShow(!show)}>{show ? <EyeOff size={17} /> : <Eye size={17} />}</Button></span></label>
        {register && <label>Повторите пароль<input name="confirm_password" type={show ? 'text' : 'password'} required autoComplete="new-password" /></label>}
        {error && <ErrorState text={error} />}
        <Button type="submit" disabled={busy}>{register ? 'Создать аккаунт' : 'Войти'}{busy ? <LoaderCircle className="spin" size={17} /> : <ArrowRight size={17} />}</Button>
      </form>
      <div className="auth-switch">{register ? 'Уже есть аккаунт?' : 'Ещё нет аккаунта?'} <Link to={register ? '/login' : '/register'} state={location.state}>{register ? 'Войти' : 'Зарегистрироваться'}</Link></div>
    </section>
  </div>
}
