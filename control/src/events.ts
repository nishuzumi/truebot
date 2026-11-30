// Docker events keep network isolation in sync after starts and close public previews after stops.
// The caller reconciles state on reconnect because events between connections can be lost.
import { request } from 'node:http'
import { GATEWAY_CONTAINER } from './gateway.ts'

export interface BoxEvent {
  action: 'start' | 'stop' | 'die'
  box: string | undefined
  name: string
  id: string
}

/**
 * Splits newline-delimited JSON into box lifecycle events and the incomplete tail.
 */
export function parseEvents(text: string): { events: BoxEvent[]; rest: string } {
  const lines = text.split('\n')
  const rest = lines.pop() ?? ''
  const events: BoxEvent[] = []
  for (const line of lines) {
    if (!line.trim()) continue
    let event: { Type?: string; Action?: string; status?: string; id?: string; Actor?: { ID?: string; Attributes?: Record<string, string> } }
    try {
      event = JSON.parse(line)
    } catch {
      continue
    }
    const action = event.Action ?? event.status
    if ((event.Type ?? 'container') !== 'container' || (action !== 'start' && action !== 'stop' && action !== 'die')) continue
    const attributes = event.Actor?.Attributes ?? {}
    if (attributes.name === GATEWAY_CONTAINER) {
      if (action === 'start') events.push({ action, box: undefined, name: GATEWAY_CONTAINER, id: event.Actor?.ID ?? event.id ?? '' })
      continue
    }
    if (attributes.provisioner !== '1') continue
    events.push({ action, box: attributes['provisioner.name'], name: attributes.name ?? '', id: event.Actor?.ID ?? event.id ?? '' })
  }
  return { events, rest }
}

export interface Watcher {
  stop(): void
}

/**
 * Calls `onEvent` for each box lifecycle event and `onReconnect` when the stream opens or reconnects.
 */
export function watchBoxEvents(
  onEvent: (event: BoxEvent) => void,
  onReconnect: () => void,
  log: (message: string) => void,
  socketPath = process.env.DOCKER_SOCK ?? '/var/run/docker.sock',
  retryMs = 3000,
): Watcher {
  let stopped = false
  let current: ReturnType<typeof request> | null = null
  let timer: NodeJS.Timeout | null = null
  // Filter labels locally so a gateway that only has provisioner.gateway also reaches this stream.
  const filters = encodeURIComponent(JSON.stringify({ type: ['container'], event: ['start', 'stop', 'die'] }))
  const again = (why: string): void => {
    if (stopped || timer) return
    log(`docker events: ${why}; reconnecting in ${retryMs} ms`)
    timer = setTimeout(() => {
      timer = null
      open()
    }, retryMs)
    timer.unref()
  }
  const open = (): void => {
    if (stopped) return
    let rest = ''
    current = request({ socketPath, path: `/events?filters=${filters}`, method: 'GET', headers: { host: 'docker' } }, res => {
      if ((res.statusCode ?? 0) >= 400) {
        res.resume()
        again(`status ${res.statusCode}`)
        return
      }
      onReconnect()
      res.setEncoding('utf8')
      res.on('data', (chunk: string) => {
        const parsed = parseEvents(rest + chunk)
        rest = parsed.rest
        for (const event of parsed.events) onEvent(event)
      })
      res.on('end', () => again('stream ended'))
      res.on('error', error => again(error.message))
    })
    current.on('error', error => again(error.message))
    current.end()
  }
  open()
  return {
    stop() {
      stopped = true
      if (timer) clearTimeout(timer)
      current?.destroy()
    },
  }
}
