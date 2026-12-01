import { useEffect, useRef, useState } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import remarkMath from 'remark-math'
import remarkBreaks from 'remark-breaks'
import rehypeKatex from 'rehype-katex'
import 'katex/dist/katex.min.css'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, Mic, Pause, Play, Plus, Send, Square } from 'lucide-react'
import { Busy, Empty, Failure, PageHead, Panel } from '../components/ui'
import { useCopy } from '../locales/i18n'
import { api, json } from '../services/api'
import type { Page } from './Inventory'

interface SpeechResult { results: ArrayLike<ArrayLike<{ transcript: string }>> }
interface Recognition {
  lang: string
  interimResults: boolean
  onresult: ((event: SpeechResult) => void) | null
  onend: (() => void) | null
  onerror: (() => void) | null
  start: () => void
  stop: () => void
  abort: () => void
}
type SpeechWindow = Window & { SpeechRecognition?: new () => Recognition; webkitSpeechRecognition?: new () => Recognition }
interface Message { id: string; role: 'user' | 'assistant'; body: string }
interface Conversation { id: string; title: string; messages?: Message[] }

export function Assistant() {
  const { copy, language } = useCopy()
  const client = useQueryClient()
  const [conversation, select] = useState<string | null>(null)
  const [text, write] = useState('')
  const [speechLanguage, setSpeechLanguage] = useState<string | undefined>()
  const [listening, setListening] = useState(false)
  const [voiceError, setVoiceError] = useState(false)
  const [copied, setCopied] = useState<string | null>(null)
  const recognition = useRef<Recognition | null>(null)
  const Speech = (window as SpeechWindow).SpeechRecognition ?? (window as SpeechWindow).webkitSpeechRecognition
  const hasSpeech = 'speechSynthesis' in window
  const voiceLang = speechLanguage ?? (language === 'es' ? 'es-PE' : 'en-US')
  const list = useQuery({ queryKey: ['assistant', 'list'], queryFn: () => api<Page<Conversation>>('/assistant/conversations') })
  const detail = useQuery({ enabled: Boolean(conversation), queryKey: ['assistant', conversation],
    queryFn: () => api<Conversation>('/assistant/conversations/' + conversation) })
  const send = useMutation({
    mutationFn: (message: string) => api<{ conversation_id: string; messages: Message[] }>('/assistant/chat',
      json({ message, conversation_id: conversation, language })),
    onSuccess: ({ conversation_id }) => {
      write(''); select(conversation_id)
      void client.invalidateQueries({ queryKey: ['assistant'] })
    },
  })
  useEffect(() => () => { recognition.current?.abort(); if ('speechSynthesis' in window) window.speechSynthesis.cancel() }, [])
  function dictate() {
    if (listening) { recognition.current?.stop(); return }
    if (!Speech) return
    const speech = new Speech()
    speech.lang = voiceLang
    speech.interimResults = false
    speech.onresult = (event) => {
      const transcription = Array.from(event.results, (result) => result[0].transcript).join(' ')
      write((previous) => [previous, transcription].filter(Boolean).join(' ').slice(0, 1800))
    }
    speech.onend = () => setListening(false)
    speech.onerror = () => { setVoiceError(true); setListening(false) }
    recognition.current = speech
    try {
      setVoiceError(false)
      speech.start()
      setListening(true)
    } catch {
      setVoiceError(true)
    }
  }
  function speak(body: string) {
    if (!hasSpeech) return
    const utterance = new SpeechSynthesisUtterance(body)
    utterance.lang = voiceLang
    window.speechSynthesis.cancel()
    window.speechSynthesis.speak(utterance)
  }
  async function copyMessage(message: Message) {
    try { await navigator.clipboard.writeText(message.body); setCopied(message.id) }
    catch { setCopied(null) }
  }
  const suggestions = [
    copy('Explica el umbral robusto.', 'Explain the robust threshold.'),
    copy('¿Cuántos activos hay?', 'How many assets are registered?'),
    copy('¿Qué significan KEV, EPSS y CVSS?', 'What do KEV, EPSS and CVSS mean?'),
  ]
  return <>
    <PageHead title="CyberRisk Assistant" description={copy('Consulta decisiones, señales y auditorías del motor.', 'Look up decisions, signals and engine audits.')} />
    <div className="assistant-grid">
      <Panel title={copy('Conversaciones', 'Conversations')}
        actions={<button className="icon-button" aria-label={copy('Nueva conversación', 'New conversation')} disabled={send.isPending}
          onClick={() => { select(null); write(''); send.reset() }}><Plus size={17} /></button>}>
        {list.isPending && <Busy />}<Failure error={list.error} />
        <div className="command panel-body">{list.data?.items.map((item) =>
          <button className="command-item" aria-pressed={conversation === item.id} key={item.id}
            disabled={send.isPending} onClick={() => { select(item.id); write(''); send.reset() }}>{item.title}</button>)}</div>
      </Panel>
      <Panel title={detail.data?.title ?? copy('Nueva consulta', 'New conversation')} detail={copy('Proveedor determinista', 'Deterministic provider')}>
        {conversation && detail.isPending && <Busy />}<Failure error={detail.error ?? send.error} />
        <div className="message-list" aria-live="polite">
          {!detail.data?.messages?.length && <Empty>{copy('Escribe una pregunta o elige una sugerencia.', 'Type a question or select a suggestion.')}</Empty>}
          {detail.data?.messages?.map((message) => <article className={'message ' + message.role} key={message.id}>
            <header>{message.role === 'assistant' ? 'CyberRisk Assistant' : copy('Tú', 'You')}</header>{message.role === 'assistant' ? <div className="assistant-markdown"><Markdown skipHtml remarkPlugins={[remarkGfm, remarkMath, remarkBreaks]} rehypePlugins={[rehypeKatex]}>{message.body}</Markdown></div> : <p>{message.body}</p>}
            {message.role === 'assistant' && <div className="inline space-top">
              <button className="icon-button" aria-label={copy('Copiar', 'Copy')} onClick={() => void copyMessage(message)}><Copy size={15} /></button>
              {hasSpeech && <button className="icon-button" aria-label={copy('Leer en voz alta', 'Read aloud')} onClick={() => speak(message.body)}><Play size={15} /></button>}
              {copied === message.id && <span className="muted" role="status">{copy('Copiado', 'Copied')}</span>}
            </div>}
          </article>)}
        </div>
        {!conversation && <div className="toolbar">{suggestions.map((suggestion) => <button className="button" key={suggestion} onClick={() => write(suggestion)}>{suggestion}</button>)}</div>}
        <form className="form-stack panel-body" onSubmit={(event) => { event.preventDefault(); if (text.trim()) send.mutate(text.trim()) }}>
          <label>{copy('Mensaje', 'Message')}<textarea value={text} onChange={(event) => write(event.target.value)} maxLength={1800} rows={3} /></label>
          <div className="input-actions">
            <button className="button primary" disabled={!text.trim() || send.isPending}><Send size={15} />{copy('Enviar', 'Send')}</button>
            {Speech && <button type="button" className="button" onClick={dictate}><Mic size={15} />{listening ? copy('Detener escucha', 'Stop listening') : copy('Dictar con micrófono', 'Dictate with microphone')}</button>}
            {hasSpeech && <>
              <button type="button" className="icon-button" aria-label={copy('Pausar o reanudar voz', 'Pause or resume voice')} onClick={() => {
                const speech = window.speechSynthesis; if (speech.paused) speech.resume(); else speech.pause()
              }}><Pause size={15} /></button>
              <button type="button" className="icon-button" aria-label={copy('Detener voz', 'Stop voice')} onClick={() => window.speechSynthesis.cancel()}><Square size={15} /></button>
            </>}
          </div>
          {(Speech || hasSpeech) && <label>{copy('Idioma de voz', 'Voice language')}<select value={voiceLang} onChange={(event) => setSpeechLanguage(event.target.value)}>
            <option value="es-PE">Español (PE)</option><option value="en-US">English (US)</option>
          </select></label>}
          {!Speech && <p className="article">{copy('Este navegador admite consultas escritas. El dictado requiere un navegador con reconocimiento de voz.', 'Written chat works in this browser. Dictation requires browser speech recognition.')}</p>}
          {voiceError && <p role="alert" className="notice danger">{copy('No se pudo usar el micrófono. Puedes seguir escribiendo.', 'The microphone could not be used. You can continue typing.')}</p>}
        </form>
      </Panel>
    </div>
  </>
}
