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
      <p className="hero-summary">Вставьте ссылку, чтобы проверить её по базам угроз и увидеть признаки фишинга.</p>
      <div id="scan"><ScanForm /></div>
    </div>
  </section>
}

export function About() {
  return <div className="container standard-page">
    <PageIntro title="О GuardLink"
      description="GuardLink анализирует адрес и сверяет его с базой сообщества и локальными копиями OpenPhish и Phishing.Database." />
    <Button asChild><Link to="/">Проверить ссылку</Link></Button>
  </div>
}
