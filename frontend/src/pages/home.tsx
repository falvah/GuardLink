import { Link } from 'react-router-dom'
import { PageIntro } from '../components/common'
import { Logo } from '../components/layout'
import { ScanForm } from '../components/scan'
import { Button } from '../components/ui/button'

export function Home() {
  return <section className="hero">
    <div className="container hero-inner">
      <Logo />
      <h1>Проверь ссылку,<br />прежде чем <em>доверять ей</em></h1>
      <p className="hero-summary">GuardLink проверит адрес по своей базе угроз и каталогу официальных доменов, затем объяснит оценку риска.</p>
      <div id="scan"><ScanForm /></div>
    </div>
  </section>
}

export function About() {
  return <div className="container standard-page">
    <PageIntro title="О GuardLink"
      description="GuardLink проверяет ссылку по собственной базе угроз, сверяет домен с локальным каталогом и анализирует признаки фишинга в адресе. Проверка выполняется полностью локально." />
    <Button asChild><Link to="/">Проверить ссылку</Link></Button>
  </div>
}
