import { randomUUID } from 'node:crypto'
import type { Server } from 'node:http'
import type { P2pSignaling } from './p2p.js'
import { WebSocket, WebSocketServer } from 'ws'
import {
  AGENT_SHARE_CAPABILITY,
  AGENT_SHARE_SCOPE,
  ATTENTION_SIGNAL_CAPABILITY,
  ICE_PREFETCH_CAPABILITY,
  FAST_LAN_CAPABILITY,
  PROTOCOL_VERSION,
  createControlFrame,
  decodeControlFrame,
  hostAttentionSignalPayloadSchema,
  MAX_CONTROL_FRAME_BYTES,
  MAX_RELAY_FRAME_BYTES,
  parseWireJson,
  SERVER_SHUTDOWN_CLOSE_CODE,
  SERVER_SHUTDOWN_CLOSE_REASON,
  type AttentionDigest,
  type ControlFrame,
  type HelloPayload,
  type ConnectRequestPayload,
  type SecureHandshakePayload,
  type RelayPayload,
  type TransportSelectedPayload,
} from '@ds-harness-remote/protocol'
import { AGENT_SHARE_LEASE_MS, ApiError, Store } from './store.js'
import { Logger, type LogLevel } from './logger.js'
import { normalizeGatewayOptions, normalizeMaxFramesPerSec, parseMaxUploadBytes, parseWebrtcFallbackTimeoutMs, type GatewayTimingOptions } from './config.js'

export interface GatewayOptions extends GatewayTimingOptions {
  p2p?: P2pSignaling
  maxFramesPerSec?: number
  logLevel?: LogLevel
  logger?: Logger
  /** Advertise `transport.turn` (and accept TURN credential requests). */
  turnEnabled?: boolean
  /** Allow WebRTC transports on the main Control connection. */
  webrtcEnabled?: boolean
  webrtcFallbackTimeoutMs?: number
  /** Optional TURN/Relay file-transfer limit handed to the Host per connection. */
  maxUploadBytes?: number
  /** Called when an online Host updates its accepted `AttentionDigest`. */
  onAttentionSignal?: (hostId: string, hostName: string, digest: AttentionDigest) => void
  /** Called when a Host disconnects, is replaced, or is invalidated. */
  onAttentionClear?: (hostId: string) => void
}

/**
 * Connection lifecycle. Frames are only ever interpreted in `awaiting_hello`
 * or `authenticated`; `closing`/`closed` exists so a hello that loses the race
 * against the handshake deadline can never authenticate, register a peer,
 * touch the store or replace a healthy socket.
 */
type ConnectionState = 'awaiting_hello' | 'authenticated' | 'closing' | 'closed'

// Fork: `account` is the owning account (email or dsh-device:<uuid>);
// upstream #1091 adds `modern` for multi-host link handling; upstream LAN
// fast connect adds `fastLan` on Link (gateway-selected, Host cannot forge).
type Peer = { ws: WebSocket; id: string; account: string; role: 'host' | 'client'; capabilities: string[]; version: string; modern: boolean; lastPong: number; pendingNonces: string[]; evictedTombstoneUntil?: number; share?: { grantId: string; hostDeviceId: string } }
type Link = { fastLan: boolean; id: string; host: string; client: string; hostPeer: Peer; clientPeer: Peer; stage: 'pending' | 'accepted' | 'handshake' | 'ready'; created: number; counters: Map<string, number>; preferredTransports: TransportName[]; iceCandidates: number; share?: { grantId: string; leaseExpiresAt: number; nextRenewAt: number } }
type DroppedLink = { host: string; client: string; expiresAt: number; droppedFrames: number }
type HostAttentionState = { digest?: AttentionDigest; lastRevision: number; tokens: number; lastRefillAt: number }

/** Bounded concurrency limits for parallel Client Control WebSockets. */
const MAX_CLIENT_SOCKETS_PER_DEVICE = 16
const MAX_CLIENT_LINKS_PER_DEVICE = 16
const MAX_PROVISIONAL_LINKS_PER_PAIR = 3

/** Keep tombstones long enough for late in-flight frames to drain without CONNECTION_NOT_FOUND storms. */
const DROPPED_LINK_TTL_MS = 300_000
const MAX_DROPPED_LINKS_PER_HOST = 64
const MAX_DROPPED_LINKS = 16_384

/** Per-host silent token-bucket throttle for `host.attention.signal` (never disconnects Host). */
const ATTENTION_SIGNAL_BURST = 5
const ATTENTION_SIGNAL_REFILL_PER_SEC = 1

/** Protocol v1 default: at most 256 ICE candidates per logical connection. */
export const MAX_ICE_CANDIDATES_PER_CONNECTION = 256
/** Per-socket byte budget per rate window; excess authenticated frames queue instead of disconnecting. */
const MAX_BYTES_PER_SEC = 16 * MAX_RELAY_FRAME_BYTES
/** Hard bounds on the per-socket throttle queue (the socket is paused well before these). */
const MAX_QUEUED_FRAMES = 8192
const MAX_QUEUED_BYTES = 64 * MAX_RELAY_FRAME_BYTES
/** Default fallback budget when TURN is enabled (or WebRTC is disabled). */
const WEBRTC_FALLBACK_TIMEOUT_MS = 12_000
/** Shorter fallback budget when only direct LAN/P2P paths are available without TURN. */
const DIRECT_ONLY_WEBRTC_FALLBACK_TIMEOUT_MS = 3_000
const SUPPORTED_TRANSPORTS = ['transport.lan', 'transport.p2p', 'transport.turn', 'transport.relay'] as const
const TRANSPORT_NAMES = ['lan', 'p2p', 'turn', 'relay'] as const
type TransportName = (typeof TRANSPORT_NAMES)[number]

const MODERN_HOST_CAPABILITIES = new Set([
  'transport.relay.attach',
  'transport.webrtc.resume.v1',
  'transport.relay.resume.v1',
  ATTENTION_SIGNAL_CAPABILITY,
  'agent.backends.v1',
  'dsh.go.agents.v1',
  'dshgo.agents-only.v1',
])

function modernHost(version: string): boolean {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+.*)?$/.exec(version)
  if (!match) return false
  const [major, minor, patch] = match.slice(1).map(Number)
  return major! > 0 || (minor! > 2 || (minor === 2 && patch! >= 15))
}

function isModernHostPeer(version: string, offeredCapabilities: readonly string[]): boolean {
  if (modernHost(version)) return true
  if (version.startsWith('dsh-go/') || version.includes('+dsh-go')) return true
  return offeredCapabilities.some(capability => MODERN_HOST_CAPABILITIES.has(capability))
}

const SAFE_TEXT = /^[A-Za-z0-9_.:-]+$/
const SAFE_PATH = /^[A-Za-z0-9/._~-]*$/
const SAFE_ADDRESS = /^[0-9a-fA-F:.]{2,45}$/
const SAFE_ERROR_NAME = /^[A-Za-z][A-Za-z0-9]{0,31}$/
const SAFE_ERROR_CODE = /^[A-Z0-9_]{1,32}$/

/** Diagnostics must never echo client-supplied text verbatim. */
function safeText(value: unknown, max = 64): string | undefined {
  return typeof value === 'string' && SAFE_TEXT.test(value) ? value.slice(0, max) : undefined
}

/** Parse the upgrade request path, dropping the query string (it may carry a token). */
function requestPath(rawUrl: string | undefined): string {
  if (typeof rawUrl !== 'string' || rawUrl === '') return ''
  const end = rawUrl.search(/[?#]/)
  const path = end === -1 ? rawUrl : rawUrl.slice(0, end)
  return SAFE_PATH.test(path) ? path.slice(0, 64) : '<invalid>'
}

function socketAddress(socket: unknown): string | undefined {
  try {
    const address = (socket as { remoteAddress?: unknown } | null)?.remoteAddress
    return typeof address === 'string' && SAFE_ADDRESS.test(address) ? address : undefined
  } catch {
    return undefined
  }
}

function errorName(error: unknown): string {
  try {
    const name = error instanceof Error ? error.name : undefined
    return typeof name === 'string' && SAFE_ERROR_NAME.test(name) ? name : 'Error'
  } catch {
    return 'Error'
  }
}

function errorCode(error: unknown): string | undefined {
  try {
    const code = (error as { code?: unknown } | null | undefined)?.code
    return typeof code === 'string' && SAFE_ERROR_CODE.test(code) ? code : undefined
  } catch {
    return undefined
  }
}

export class Gateway {
  readonly peers = new Map<string, Peer>()
  private readonly clientSockets = new Map<string, Set<Peer>>()
  private links = new Map<string, Link>()
  private droppedLinks = new Map<string, DroppedLink>()
  private attentionStates = new Map<string, HostAttentionState>()
  private wss = new WebSocketServer({ noServer: true, maxPayload: MAX_RELAY_FRAME_BYTES, perMessageDeflate: false })
  private heartbeat: ReturnType<typeof setInterval>
  private closed = false
  private readonly onAttentionSignal?: (hostId: string, hostName: string, digest: AttentionDigest) => void
  private readonly onAttentionClear?: (hostId: string) => void
  readonly turnEnabled: boolean
  readonly webrtcEnabled: boolean
  private readonly webrtcFallbackTimeoutMs?: number
  private readonly maxUploadBytes?: number
  readonly helloTimeoutMs: number
  readonly heartbeatIntervalMs: number
  readonly heartbeatDisconnectMs: number
  readonly forceTerminateGraceMs: number
  readonly maxFramesPerSec: number
  readonly logger: Logger

  constructor(server: Server, private store: Store, origin: string, options: GatewayOptions = {}) {
    // One normalization path for CLI and programmatic callers: NaN, Infinity,
    // negatives and out-of-range values degrade to documented defaults instead
    // of becoming 1ms timers.
    const timing = normalizeGatewayOptions(options)
    this.helloTimeoutMs = timing.helloTimeoutMs
    this.heartbeatIntervalMs = timing.heartbeatIntervalMs
    this.heartbeatDisconnectMs = timing.heartbeatDisconnectMs
    this.forceTerminateGraceMs = timing.forceTerminateGraceMs
    this.maxFramesPerSec = normalizeMaxFramesPerSec(options.maxFramesPerSec)
    this.logger = options.logger ?? new Logger('gateway', options.logLevel ?? 'info')
    this.turnEnabled = options.turnEnabled === true
    this.webrtcEnabled = options.webrtcEnabled !== false
    this.webrtcFallbackTimeoutMs = parseWebrtcFallbackTimeoutMs(options.webrtcFallbackTimeoutMs)
    this.maxUploadBytes = parseMaxUploadBytes(options.maxUploadBytes)
    this.onAttentionSignal = options.onAttentionSignal
    this.onAttentionClear = options.onAttentionClear
    const publicUrl = new URL(origin)
    const portlessOrigin = publicUrl.port === '' ? undefined : `${publicUrl.protocol}//${publicUrl.hostname}`

    store.onInvalidate = id => this.disconnect(id, 'AUTH_INVALID')
    store.onRevokePair = (hostId, clientId) => this.disconnectPair(hostId, clientId, 'MEMBERSHIP_REQUIRED')
    store.onAgentShareRevoke = grantId => {
      for (const link of [...this.links.values()]) {
        if (link.share?.grantId === grantId) this.drop(link, 'AGENT_SHARE_REVOKED')
      }
    }
    server.on('upgrade', (req, socket, head) => {
      const path = requestPath(req.url)
      // The route still requires an exact match: a query string is rejected
      // (exactly as before) but only its parsed pathname is ever logged.
      const pathRejected = req.url !== '/ws/v1/connect'
      const requestOrigin = req.headers.origin
      // HarmonyOS NetStack omits the port from its generated Origin. Browser
      // WebSocket clients cannot set the companion header.
      const harmonyOrigin = portlessOrigin !== undefined && requestOrigin === portlessOrigin
        && req.headers['x-dsh-native-origin'] === origin
      const originRejected = Boolean(requestOrigin) && requestOrigin !== origin && !harmonyOrigin
      if (options.p2p && req.url === '/ws/v1/p2p' && !originRejected) {
        options.p2p.upgrade(req, socket, head)
        return
      }
      if (pathRejected || originRejected || this.wss.clients.size >= 256) {
        this.logger.warn('ws_upgrade_rejected', {
          // Parsed pathname only: the raw URL may carry credentials in its query.
          path: path === '' ? 'unknown' : path,
          reason: pathRejected
            ? 'invalid_url'
            : originRejected
              ? 'origin_mismatch'
              : 'connection_limit_reached',
          clientCount: this.wss.clients.size,
          hasOrigin: Boolean(req.headers.origin),
          remoteAddress: socketAddress(socket),
        })
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
        return
      }
      this.wss.handleUpgrade(req, socket, head, ws => this.accept(ws))
    })
    this.heartbeat = setInterval(() => {
      if (this.closed) return
      for (const peer of this.allPeers()) {
        if (Date.now() - peer.lastPong > this.heartbeatDisconnectMs) {
          this.logger.warn('ws_heartbeat_timeout', {
            peerId: peer.id,
            role: peer.role,
            lastPong: peer.lastPong,
            elapsedMs: Date.now() - peer.lastPong,
            thresholdMs: this.heartbeatDisconnectMs,
          })
          this.disconnectPeer(peer, 'CONNECTION_FAILED')
          continue
        }
        const nonce = randomUUID()
        peer.pendingNonces.push(nonce)
        if (peer.pendingNonces.length > 2) peer.pendingNonces.shift()
        this.send(peer, createControlFrame('ping', { nonce }))
      }
      for (const link of [...this.links.values()]) {
        if (link.stage !== 'ready' && Date.now() - link.created > 30_000) { this.drop(link, 'CONNECTION_FAILED'); continue }
        if (link.share) {
          const now = Date.now()
          const grant = this.store.agentShareGrantFor(link.share.grantId, link.client, link.host)
          if (!grant) { this.drop(link, 'AGENT_SHARE_REVOKED'); continue }
          if (now >= link.share.nextRenewAt && this.isPeerActive(link.hostPeer)) {
            link.share.leaseExpiresAt = Math.min(now + AGENT_SHARE_LEASE_MS, grant.expiresAt)
            link.share.nextRenewAt = now + 60_000
            this.send(link.hostPeer, createControlFrame('agent-share.lease', {
              connectionId: link.id, grantId: link.share.grantId, leaseExpiresAt: link.share.leaseExpiresAt,
            }))
          }
        }
      }
      this.pruneDroppedLinks(Date.now())
    }, this.heartbeatIntervalMs)
    this.heartbeat.unref()
  }

  private pruneDroppedLinks(now: number): void {
    for (const [id, entry] of this.droppedLinks) {
      if (entry.expiresAt <= now) this.droppedLinks.delete(id)
    }
  }

  private allPeers(): Peer[] {
    const active: Peer[] = []
    for (const peer of this.peers.values()) {
      if (peer.role === 'host') active.push(peer)
    }
    for (const sockets of this.clientSockets.values()) {
      for (const peer of sockets) active.push(peer)
    }
    return active
  }

  private isPeerActive(peer: Peer): boolean {
    if (peer.role === 'client') {
      return this.clientSockets.get(peer.id)?.has(peer) === true
    }
    return this.peers.get(peer.id) === peer
  }

  private evictDroppedLink(id: string, entry: DroppedLink, now: number): void {
    this.droppedLinks.delete(id)
    if (entry.expiresAt <= now) return
    const hostPeer = this.peers.get(entry.host)
    if (hostPeer) hostPeer.evictedTombstoneUntil = Math.max(hostPeer.evictedTombstoneUntil ?? 0, entry.expiresAt)
    const clientPeers = this.clientSockets.get(entry.client)
    if (clientPeers) {
      for (const p of clientPeers) {
        p.evictedTombstoneUntil = Math.max(p.evictedTombstoneUntil ?? 0, entry.expiresAt)
      }
    }
  }

  private recordDroppedLink(link: Link): void {
    const now = Date.now()
    this.pruneDroppedLinks(now)
    this.droppedLinks.delete(link.id)
    let hostCount = 0
    let oldestForHost: [string, DroppedLink] | undefined
    for (const [id, entry] of this.droppedLinks) {
      if (entry.host === link.host) {
        if (oldestForHost === undefined) oldestForHost = [id, entry]
        hostCount += 1
      }
    }
    if (hostCount >= MAX_DROPPED_LINKS_PER_HOST && oldestForHost !== undefined) {
      this.evictDroppedLink(oldestForHost[0], oldestForHost[1], now)
    }
    while (this.droppedLinks.size >= MAX_DROPPED_LINKS) {
      const oldest = this.droppedLinks.entries().next().value as [string, DroppedLink] | undefined
      if (oldest === undefined) break
      this.evictDroppedLink(oldest[0], oldest[1], now)
    }
    this.droppedLinks.set(link.id, {
      host: link.host,
      client: link.client,
      expiresAt: now + DROPPED_LINK_TTL_MS,
      droppedFrames: 0,
    })
  }

  private isDroppedLinkFrame(peer: Peer, frame: ControlFrame): boolean {
    if (frame.type === 'ping' || frame.type === 'pong' || frame.type === 'connect.request' || frame.type === 'host.attention.signal') return false
    const p = frame.payload as Record<string, unknown>
    const id = p.connectionId
    if (typeof id !== 'string' || this.links.has(id)) return false
    const now = Date.now()
    const dropped = this.droppedLinks.get(id)
    if (!dropped) {
      return peer.evictedTombstoneUntil !== undefined && now < peer.evictedTombstoneUntil
    }
    if (dropped.expiresAt <= now) {
      this.droppedLinks.delete(id)
      return false
    }
    if (peer.id !== dropped.host && peer.id !== dropped.client) return false
    dropped.droppedFrames += 1
    if (dropped.droppedFrames === 1) {
      this.logger.debug('ws_stale_link_frames_dropped', {
        peerId: peer.id,
        role: peer.role,
        connectionId: safeText(id),
      })
    }
    return true
  }

  droppedLinkFrameCount(connectionId: string): number {
    return this.droppedLinks.get(connectionId)?.droppedFrames ?? 0
  }

  private send(peer: Peer, frame: ControlFrame): void {
    if (peer.ws.readyState !== WebSocket.OPEN) return
    if (peer.ws.bufferedAmount > 4 * MAX_RELAY_FRAME_BYTES) { this.disconnectPeer(peer, 'SLOW_CONSUMER'); return }
    peer.ws.send(JSON.stringify(frame))
  }
  private drop(link: Link, code: string): void {
    this.links.delete(link.id)
    this.recordDroppedLink(link)
    const retryable = code !== 'MEMBERSHIP_REQUIRED' && code !== 'AGENT_SHARE_REVOKED' && code !== 'AGENT_SHARE_FORBIDDEN'
    if (this.isPeerActive(link.hostPeer) && link.hostPeer.modern) {
      this.send(link.hostPeer, createControlFrame('error', { code, message: code, connectionId: link.id, retryable }))
    }
    if (this.isPeerActive(link.clientPeer)) {
      this.send(link.clientPeer, createControlFrame('error', { code, message: code, connectionId: link.id, retryable }))
    }
  }
  private closePeerSocket(peer: Peer, code: string): void {
    this.logger.info('ws_peer_disconnected', { peerId: peer.id, code })
    try {
      peer.ws.close(code === 'CONNECTION_REPLACED' ? 4003 : 4001, code)
    } catch {
      // Socket already closing: the grace below still forces termination.
    }
    const timer = setTimeout(() => {
      if (peer.ws.readyState !== WebSocket.CLOSED) peer.ws.terminate()
    }, this.forceTerminateGraceMs)
    timer.unref()
  }
  private disconnectPeer(peer: Peer, code: string): void {
    if (peer.role === 'host') {
      if (this.peers.get(peer.id) === peer) this.disconnect(peer.id, code)
      return
    }
    const sockets = this.clientSockets.get(peer.id)
    if (!sockets || !sockets.has(peer)) return
    sockets.delete(peer)
    if (sockets.size === 0) {
      this.clientSockets.delete(peer.id)
      this.peers.delete(peer.id)
    } else if (this.peers.get(peer.id) === peer) {
      const next = sockets.values().next().value as Peer | undefined
      if (next) this.peers.set(peer.id, next)
      else this.peers.delete(peer.id)
    }
    for (const link of [...this.links.values()]) {
      if (link.clientPeer === peer) this.drop(link, code)
    }
    this.closePeerSocket(peer, code)
  }
  disconnect(id: string, code: string): void {
    const clientSet = this.clientSockets.get(id)
    if (clientSet !== undefined) {
      const targets = [...clientSet]
      this.clientSockets.delete(id)
      this.peers.delete(id)
      for (const link of [...this.links.values()]) {
        if (link.host === id || link.client === id) this.drop(link, code)
      }
      for (const peer of targets) this.closePeerSocket(peer, code)
      return
    }
    const peer = this.peers.get(id)
    this.peers.delete(id)
    this.attentionStates.delete(id)
    this.onAttentionClear?.(id)
    for (const link of [...this.links.values()]) if (link.host === id || link.client === id) this.drop(link, code)
    if (!peer) return
    this.closePeerSocket(peer, code)
  }
  disconnectPair(hostId: string, clientId: string, code: string): void {
    for (const link of [...this.links.values()]) {
      if (link.host === hostId && link.client === clientId) this.drop(link, code)
    }
  }

  /**
   * Authorize a REST `/api/v1/turn/credentials` request. Only the two live
   * devices of an active logical connection may obtain credentials: either
   * while the connection is being established (`accepted`/`handshake`) or
   * during an authenticated in-band transport upgrade (`ready`) when the link
   * negotiated at least one WebRTC transport (`lan`/`p2p`/`turn`).
   */
  authorizeIce(deviceId: string, connectionId: string): boolean {
    if (!this.webrtcEnabled) return false
    const link = this.links.get(connectionId)
    if (link === undefined) return false
    if (link.host !== deviceId && link.client !== deviceId) return false
    if (link.stage === 'pending') return false
    if (link.stage === 'ready' && !link.preferredTransports.some(transport => transport !== 'relay')) {
      return false
    }
    return this.isPeerActive(link.hostPeer) && this.isPeerActive(link.clientPeer)
  }
  attentionDigest(deviceId: string): AttentionDigest | undefined {
    if (!this.peers.has(deviceId)) return undefined
    const digest = this.attentionStates.get(deviceId)?.digest
    return digest ? { ...digest } : undefined
  }
  private supportedCapabilities(): string[] {
    return [
      ...(this.webrtcEnabled
        ? SUPPORTED_TRANSPORTS.filter(capability => capability !== 'transport.turn' || this.turnEnabled)
        : ['transport.relay']),
      ATTENTION_SIGNAL_CAPABILITY,
      AGENT_SHARE_CAPABILITY,
    ]
  }
  private negotiatedCapabilities(offered: readonly string[]): string[] {
    return this.supportedCapabilities().filter(capability => offered.includes(capability))
  }

  private accept(ws: WebSocket): void {
    let state: ConnectionState = 'awaiting_hello'
    let peer: Peer | undefined
    let deadline: ReturnType<typeof setTimeout> | undefined
    let graceTimer: ReturnType<typeof setTimeout> | undefined

    // Timer cleanup is idempotent: every path (auth, timeout, close) can call
    // it any number of times without leaving a scheduled callback behind.
    const clearDeadline = (): void => {
      if (deadline === undefined) return
      clearTimeout(deadline)
      deadline = undefined
    }
    const clearGrace = (): void => {
      if (graceTimer === undefined) return
      clearTimeout(graceTimer)
      graceTimer = undefined
    }
    const terminateSoon = (target: WebSocket): void => {
      clearGrace()
      graceTimer = setTimeout(() => {
        graceTimer = undefined
        if (target.readyState !== WebSocket.CLOSED) target.terminate()
      }, this.forceTerminateGraceMs)
      graceTimer.unref()
    }

    this.logger.debug('ws_connection_accepted', { clientCount: this.wss.clients.size })

    deadline = setTimeout(() => {
      deadline = undefined
      if (state !== 'awaiting_hello') return
      // Close the door before closing the socket: any hello still in flight is
      // then discarded by the frame guard instead of authenticating late.
      state = 'closing'
      this.logger.warn('ws_hello_timeout', { timeoutMs: this.helloTimeoutMs, readyState: ws.readyState })
      if (ws.readyState === WebSocket.OPEN) {
        try {
          const frame = createControlFrame('error', {
            code: 'HELLO_TIMEOUT',
            message: `Hello handshake timed out after ${this.helloTimeoutMs}ms`,
            retryable: true,
          })
          ws.send(JSON.stringify(frame))
        } catch (error) {
          this.logger.warn('ws_hello_timeout_send_failed', { errorName: errorName(error) })
        }
      }
      try {
        ws.close(4001, 'CONNECTION_FAILED')
      } catch {
        // ws might not be closable in some edge states; the grace below terminates it.
      }
      terminateSoon(ws)
    }, this.helloTimeoutMs)
    deadline.unref()

    let windowStart = Date.now(), frames = 0, bytes = 0, droppedFrames = 0, droppedBytes = 0
    // Authenticated frames that exceed the per-second frame/byte budget are
    // queued and the socket is paused (TCP backpressure) until the next
    // window, instead of tearing down the whole Host/Client control
    // connection. A sync burst therefore slows down; it does not disconnect
    // every logical link on the socket. The queue is hard-bounded: on
    // overflow only the offending logical connection is dropped.
    type QueuedFrame = { raw: unknown; binary: boolean; frameBytes: number }
    const queue: QueuedFrame[] = []
    let queuedBytes = 0
    let throttleTimer: ReturnType<typeof setTimeout> | undefined
    let loggedThrottleWindow = -1
    let loggedDroppedWindow = -1
    const clearThrottle = (): void => {
      if (throttleTimer !== undefined) clearTimeout(throttleTimer)
      throttleTimer = undefined
      queue.length = 0
      queuedBytes = 0
    }
    const resetWindowIfNeeded = (): void => {
      if (Date.now() - windowStart < 1000) return
      windowStart = Date.now()
      frames = 0
      bytes = 0
      droppedFrames = 0
      droppedBytes = 0
    }
    const frameConnectionId = (raw: unknown): string | undefined => {
      try {
        if (!Buffer.isBuffer(raw)) return undefined
        const parsed = parseWireJson(raw) as { payload?: { connectionId?: unknown } }
        return typeof parsed.payload?.connectionId === 'string' ? parsed.payload.connectionId : undefined
      } catch {
        return undefined
      }
    }
    ws.on('error', (error) => {
      // Error messages can embed payload fragments: log the class and errno only.
      this.logger.warn('ws_socket_error', {
        peerId: peer?.id,
        errorName: errorName(error),
        errorCode: errorCode(error),
      })
    })
    ws.on('close', (code, reason) => {
      state = 'closed'
      clearDeadline()
      clearGrace()
      clearThrottle()
      this.logger.info('ws_connection_closed', {
        ...(peer ? { peerId: peer.id, role: peer.role } : {}),
        code,
        // The close reason is arbitrary client text: report only its presence.
        hasReason: Buffer.isBuffer(reason) ? reason.length > 0 : false,
      })
      if (peer && this.isPeerActive(peer)) this.disconnectPeer(peer, 'CONNECTION_FAILED')
    })
    const processFrame = (entry: QueuedFrame): void => {
      // Frames arriving after the handshake deadline are dropped before any
      // parsing, authentication or store access can happen.
      if (state !== 'awaiting_hello' && state !== 'authenticated') return
      if (ws.readyState !== WebSocket.OPEN) return
      let frame: ControlFrame | undefined
      try {
        // Upstream #1307 raw-frame validation, adapted to the throttle
        // queue: only a real Buffer is a control frame, and its byte
        // length (not a re-encoded string length) is the budget charge.
        if (entry.binary || !Buffer.isBuffer(entry.raw)) throw new ApiError('INVALID_MESSAGE')
        const raw = entry.raw
        const frameBytes = raw.byteLength
        resetWindowIfNeeded()
        const maxDroppedFrames = Math.max(this.maxFramesPerSec * 2, 1024)
        const maxDroppedBytes = 8 * MAX_RELAY_FRAME_BYTES
        if (state === 'awaiting_hello') {
          frames += 1
          bytes += frameBytes
          if (frames > this.maxFramesPerSec || bytes > MAX_BYTES_PER_SEC) {
            // Pre-auth floods have no established peer to protect: reject the
            // socket, but log which budget tripped and by how much.
            this.logger.warn('ws_rate_limited', {
              reason: frames > this.maxFramesPerSec && bytes > MAX_BYTES_PER_SEC
                ? 'frames+bytes'
                : frames > this.maxFramesPerSec ? 'frames' : 'bytes',
              frames,
              bytes,
              frameBytes,
              maxFramesPerSec: this.maxFramesPerSec,
              maxBytesPerSec: MAX_BYTES_PER_SEC,
            })
            throw new ApiError('RATE_LIMITED')
          }
        }
        const parsed = parseWireJson(raw)
        if (
          parsed !== null
          && typeof parsed === 'object'
          && !Array.isArray(parsed)
          && 'v' in parsed
          && typeof parsed.v === 'number'
          && Number.isSafeInteger(parsed.v)
          && parsed.v !== PROTOCOL_VERSION
        ) {
          throw new ApiError('UNSUPPORTED_VERSION')
        }
        frame = decodeControlFrame(raw)
        if (state === 'awaiting_hello') {
          if (frame.type !== 'hello') throw new ApiError('AUTH_REQUIRED')
          const p = frame.payload as HelloPayload
          const saved = this.store.authenticate(p.accessToken)
          const device = saved.descriptor
          if (device.deviceId !== p.deviceId || device.role !== p.role) throw new ApiError('AUTH_INVALID')
          if (!p.protocols.includes(1)) throw new ApiError('UNSUPPORTED_VERSION')
          // Agent Share: a dedicated client socket bound to one grant+host.
          // The protocol schema already forbids recovery tickets here.
          if (p.share !== undefined) {
            if (device.role !== 'client' || !p.capabilities.includes(AGENT_SHARE_CAPABILITY)
              || !this.store.agentShareGrantFor(p.share.grantId, device.deviceId, p.share.hostDeviceId)) {
              throw new ApiError('AGENT_SHARE_FORBIDDEN')
            }
          }
          // Re-assert the state: if the deadline fired while credentials were
          // checked, the timeout wins and none of the side effects below run.
          if (state !== 'awaiting_hello') return
          if (device.role === 'client') {
            const existingSockets = this.clientSockets.get(device.deviceId)
            if (existingSockets !== undefined && existingSockets.size >= MAX_CLIENT_SOCKETS_PER_DEVICE) {
              throw new ApiError('RATE_LIMITED')
            }
          }
          state = 'authenticated'
          clearDeadline()
          if (device.role === 'host') {
            this.disconnect(device.deviceId, 'CONNECTION_REPLACED')
          }
          // Keep the negotiated set (what hello.ack advertises), so a link can
          // never coordinate a transport this Server did not offer — e.g. TURN
          // while no TURN deployment is configured.
          const peerVersion = p.clientVersion ?? device.clientVersion
          peer = {
            ws,
            id: device.deviceId,
            account: saved.account,
            role: device.role,
            capabilities: this.negotiatedCapabilities(p.capabilities),
            version: peerVersion,
            modern: device.role === 'host' ? isModernHostPeer(peerVersion, p.capabilities) : true,
            lastPong: Date.now(),
            pendingNonces: [],
            ...(p.share !== undefined ? { share: { grantId: p.share.grantId, hostDeviceId: p.share.hostDeviceId } } : {}),
          }
          if (peer.role === 'client') {
            let sockets = this.clientSockets.get(peer.id)
            if (sockets === undefined) {
              sockets = new Set()
              this.clientSockets.set(peer.id, sockets)
            }
            sockets.add(peer)
          }
          this.peers.set(peer.id, peer)
          this.store.touch(peer.id, peer.account, p.clientVersion, p.harnessVersion)
          this.logger.info('ws_hello_authenticated', {
            deviceId: safeText(peer.id),
            role: peer.role,
            clientVersion: safeText(peer.version),
            capabilities: peer.capabilities.filter(capability => typeof capability === 'string' && SAFE_TEXT.test(capability)).slice(0, 8),
          })
          const webrtcEnabled = peer.capabilities.some(capability =>
            capability === 'transport.lan' || capability === 'transport.p2p' || capability === 'transport.turn')
          // Static ICE configuration is independent of which device asks first.
          if (peer.role === 'host' && webrtcEnabled && p.capabilities.includes(ICE_PREFETCH_CAPABILITY)) {
            peer.capabilities.push(ICE_PREFETCH_CAPABILITY)
          }
          if (peer.capabilities.includes('transport.lan') && p.capabilities.includes(FAST_LAN_CAPABILITY)) {
            peer.capabilities.push(FAST_LAN_CAPABILITY)
          }
          const webrtcFallbackTimeoutMs = this.webrtcFallbackTimeoutMs
            ?? (webrtcEnabled && !this.turnEnabled ? DIRECT_ONLY_WEBRTC_FALLBACK_TIMEOUT_MS : WEBRTC_FALLBACK_TIMEOUT_MS)
          this.send(peer, createControlFrame('hello.ack', {
            protocol: 1,
            serverVersion: 'self-hosted/0.1.0',
            connectionSessionId: randomUUID(),
            heartbeatIntervalMs: this.heartbeatIntervalMs,
            maxControlFrameBytes: MAX_CONTROL_FRAME_BYTES,
            maxRelayFrameBytes: MAX_RELAY_FRAME_BYTES,
            capabilities: peer.capabilities,
            webrtcEnabled,
            webrtcFallbackTimeoutMs,
          }))
          return
        }
        if (frame.type === 'hello') throw new ApiError('INVALID_MESSAGE')
        if (!peer || !this.isPeerActive(peer)) throw new ApiError('AUTH_INVALID')
        this.store.get(peer.id, peer.account)
        if (this.isDroppedLinkFrame(peer, frame)) {
          // Late frames for an already-dropped link are absorbed silently.
          // Even a sustained stale flood only loses those frames; it must not
          // disconnect the peer's other, healthy links.
          droppedFrames += 1
          droppedBytes += frameBytes
          if ((droppedFrames > maxDroppedFrames || droppedBytes > maxDroppedBytes)
            && loggedDroppedWindow !== windowStart) {
            loggedDroppedWindow = windowStart
            this.logger.warn('ws_rate_limited_dropped', {
              peerId: peer.id,
              role: peer.role,
              reason: droppedFrames > maxDroppedFrames && droppedBytes > maxDroppedBytes
                ? 'frames+bytes'
                : droppedFrames > maxDroppedFrames ? 'frames' : 'bytes',
              droppedFrames,
              droppedBytes,
              maxDroppedFrames,
              maxDroppedBytes,
            })
          }
          return
        }
        frames += 1
        bytes += frameBytes
        this.handle(peer, frame)
      } catch (error) {
        const code = error instanceof ApiError ? error.code : 'INVALID_MESSAGE'
        this.logger.warn('ws_message_error', {
          code,
          peerId: peer?.id,
          frames,
          bytes,
          queuedFrames: queue.length,
          queuedBytes,
          // Never log error.message: JSON parse failures echo the payload.
          errorName: errorName(error),
        })
        // Valid connection-scoped failures must not close the Host's other
        // clients — including RATE_LIMITED on one logical connection.
        const connectionId = (frame?.payload as { connectionId?: unknown } | undefined)?.connectionId
        if (peer && typeof connectionId === 'string') {
          const link = this.links.get(connectionId)
          if (link && (link.hostPeer === peer || link.clientPeer === peer)) { this.drop(link, code); return }
          this.send(peer, createControlFrame('error', { code, message: code, connectionId, retryable: code === 'RATE_LIMITED' }))
          return
        }
        state = 'closing'
        clearDeadline()
        clearThrottle()
        if (ws.readyState === WebSocket.OPEN) {
          try { ws.send(JSON.stringify(createControlFrame('error', { code, message: code, retryable: false }))) } catch { /* closing anyway */ }
        }
        if (peer) this.disconnectPeer(peer, code)
        else {
          try { ws.close(4001, code) } catch { /* terminate below */ }
          terminateSoon(ws)
        }
      }
    }
    const drainQueue = (): void => {
      while (queue.length > 0) {
        if (state !== 'awaiting_hello' && state !== 'authenticated') { clearThrottle(); return }
        resetWindowIfNeeded()
        const head = queue[0]!
        if (state === 'authenticated'
          && (frames + 1 > this.maxFramesPerSec || bytes + head.frameBytes > MAX_BYTES_PER_SEC)) {
          if (loggedThrottleWindow !== windowStart) {
            loggedThrottleWindow = windowStart
            this.logger.warn('ws_rate_limited_throttled', {
              peerId: peer?.id,
              role: peer?.role,
              reason: frames + 1 > this.maxFramesPerSec && bytes + head.frameBytes > MAX_BYTES_PER_SEC
                ? 'frames+bytes'
                : frames + 1 > this.maxFramesPerSec ? 'frames' : 'bytes',
              frames,
              bytes,
              frameBytes: head.frameBytes,
              maxFramesPerSec: this.maxFramesPerSec,
              maxBytesPerSec: MAX_BYTES_PER_SEC,
              queuedFrames: queue.length,
              queuedBytes,
            })
          }
          try { ws.pause() } catch { /* socket already closing */ }
          if (throttleTimer === undefined) {
            throttleTimer = setTimeout(() => {
              throttleTimer = undefined
              resetWindowIfNeeded()
              try { ws.resume() } catch { /* socket already closing */ }
              drainQueue()
            }, Math.max(1, windowStart + 1000 - Date.now()))
            throttleTimer.unref()
          }
          return
        }
        queue.shift()
        queuedBytes -= head.frameBytes
        processFrame(head)
      }
      try { if (ws.isPaused) ws.resume() } catch { /* socket already closing */ }
    }
    const enqueueFrame = (entry: QueuedFrame): void => {
      // Heartbeat pong replies bypass a throttled queue so a data burst
      // cannot starve liveness checks into a heartbeat disconnect.
      // Peer-initiated pings stay queued and rate-limited like any frame.
      if (queue.length > 0 && state === 'authenticated' && !entry.binary) {
        try {
          const type = Buffer.isBuffer(entry.raw) ? (parseWireJson(entry.raw) as { type?: unknown }).type : undefined
          if (type === 'pong') { processFrame(entry); return }
        } catch { /* fall through to the queue; processFrame reports it */ }
      }
      if (queue.length + 1 > MAX_QUEUED_FRAMES || queuedBytes + entry.frameBytes > MAX_QUEUED_BYTES) {
        const connectionId = entry.binary ? undefined : frameConnectionId(entry.raw)
        this.logger.warn('ws_rate_limit_queue_overflow', {
          peerId: peer?.id,
          role: peer?.role,
          queuedFrames: queue.length,
          queuedBytes,
          frameBytes: entry.frameBytes,
          connectionId: safeText(connectionId),
        })
        const link = connectionId === undefined ? undefined : this.links.get(connectionId)
        if (peer && link && (link.hostPeer === peer || link.clientPeer === peer)) {
          // Isolate the flood to its logical connection: drop that link and
          // purge its queued frames; the peer and its other links stay up.
          this.drop(link, 'RATE_LIMITED')
          for (let i = queue.length - 1; i >= 0; i -= 1) {
            if (frameConnectionId(queue[i]!.raw) === connectionId) {
              queuedBytes -= queue[i]!.frameBytes
              queue.splice(i, 1)
            }
          }
          drainQueue()
          return
        }
        // No logical connection to isolate (control-frame flood): close only
        // this socket.
        state = 'closing'
        clearDeadline()
        clearThrottle()
        if (ws.readyState === WebSocket.OPEN) {
          try { ws.send(JSON.stringify(createControlFrame('error', { code: 'RATE_LIMITED', message: 'RATE_LIMITED', retryable: true }))) } catch { /* closing anyway */ }
        }
        if (peer) this.disconnectPeer(peer, 'RATE_LIMITED')
        else {
          try { ws.close(4001, 'RATE_LIMITED') } catch { /* terminate below */ }
          terminateSoon(ws)
        }
        return
      }
      queue.push(entry)
      queuedBytes += entry.frameBytes
      drainQueue()
    }
    ws.on('message', (raw, binary) => {
      if (state !== 'awaiting_hello' && state !== 'authenticated') return
      if (ws.readyState !== WebSocket.OPEN) return
      const frameBytes = Buffer.isBuffer(raw)
        ? raw.byteLength
        : Array.isArray(raw)
          ? raw.reduce((sum, part) => sum + (Buffer.isBuffer(part) ? part.byteLength : 0), 0)
          : raw instanceof ArrayBuffer ? raw.byteLength : 0
      enqueueFrame({ raw, binary, frameBytes })
    })
  }
  private handle(peer: Peer, frame: ControlFrame): void {
    const p = frame.payload as Record<string, unknown>
    if (frame.type === 'ping') { this.send(peer, createControlFrame('pong', { nonce: p.nonce })); return }
    if (frame.type === 'pong') {
      const nonce = typeof p.nonce === 'string' ? p.nonce : undefined
      if (nonce !== undefined) {
        const index = peer.pendingNonces.indexOf(nonce)
        if (index !== -1) {
          peer.lastPong = Date.now()
          peer.pendingNonces.splice(0, index + 1)
        }
      }
      return
    }
    if (frame.type === 'connect.request') {
      const request = frame.payload as ConnectRequestPayload
      if (peer.role !== 'client') throw new ApiError('MEMBERSHIP_REQUIRED')
      const targetDevice = this.store.getRaw(request.hostDeviceId)
      // Agent Share: hello binding and connect grant must agree exactly;
      // a share socket may not drop the grant or change target, and a
      // normal socket may not present one.
      let shareGrant: ReturnType<Store['agentShareGrantFor']>
      if (peer.share !== undefined || request.grantId !== undefined) {
        shareGrant = peer.share !== undefined && request.grantId === peer.share.grantId
          && request.hostDeviceId === peer.share.hostDeviceId
          ? this.store.agentShareGrantFor(peer.share.grantId, peer.id, request.hostDeviceId)
          : undefined
        if (!shareGrant) {
          this.send(peer, createControlFrame('error', { code: 'AGENT_SHARE_FORBIDDEN', message: 'AGENT_SHARE_FORBIDDEN', retryable: false }))
          return
        }
      }
      // Fork account isolation: another account's host falls through to the
      // HOST_OFFLINE branch below; only same-account targets fail here with
      // MEMBERSHIP_REQUIRED. No connectionId yet, so send the error frame
      // instead of throwing, which would close the Client's other Host links.
      if (!shareGrant && targetDevice && targetDevice.account === peer.account
        && (targetDevice.revoked || !this.store.membershipFor(peer.id, request.hostDeviceId))) {
        this.send(peer, createControlFrame('error', { code: 'MEMBERSHIP_REQUIRED', message: 'MEMBERSHIP_REQUIRED', retryable: false }))
        return
      }
      const candidateHost = this.peers.get(request.hostDeviceId)
      if (candidateHost && Date.now() - candidateHost.lastPong > this.heartbeatDisconnectMs) {
        this.logger.warn('ws_heartbeat_timeout', {
          peerId: candidateHost.id,
          role: candidateHost.role,
          lastPong: candidateHost.lastPong,
          elapsedMs: Date.now() - candidateHost.lastPong,
          thresholdMs: this.heartbeatDisconnectMs,
        })
        this.disconnect(candidateHost.id, 'CONNECTION_FAILED')
      }
      const host = this.peers.get(request.hostDeviceId)
      // A host of another account is indistinguishable from an offline host:
      // the client must not learn that it exists.
      if (!targetDevice || !host || host.role !== 'host' || (!shareGrant && host.account !== peer.account)) { this.send(peer, createControlFrame('error', { code: 'HOST_OFFLINE', message: 'Host is offline.', retryable: true })); return }
      if (shareGrant) {
        if (!host.capabilities.includes(AGENT_SHARE_CAPABILITY) || !peer.capabilities.includes(AGENT_SHARE_CAPABILITY)) {
          this.send(peer, createControlFrame('error', { code: 'AGENT_SHARE_FORBIDDEN', message: 'AGENT_SHARE_FORBIDDEN', retryable: false }))
          return
        }
      } else {
        this.store.get(host.id, peer.account)
      }
      if (!request.preferredTransports.includes('relay') || !peer.capabilities.includes('transport.relay') || !host.capabilities.includes('transport.relay')) throw new ApiError('CAPABILITY_NOT_SUPPORTED')
      // The link coordinates only transports both peers actually advertised;
      // the Host receives the same intersection so it never sees a transport
      // it could not have negotiated.
      const preferredTransports = [...new Set(request.preferredTransports)].filter(transport =>
        peer.capabilities.includes(`transport.${transport}`) && host.capabilities.includes(`transport.${transport}`))
      if (preferredTransports.length === 0) throw new ApiError('CAPABILITY_NOT_SUPPORTED')
      const isModernHost = host.modern
      const shouldDrop = (existing: Link) =>
        existing.host === host.id && (existing.clientPeer === peer || !isModernHost)
      let clientLinkCount = 0
      let provisionalPairCount = 0
      let survivingLinkCount = 0
      for (const existing of this.links.values()) {
        if (shouldDrop(existing)) continue
        survivingLinkCount += 1
        if (existing.client === peer.id) {
          clientLinkCount += 1
          if (isModernHost && existing.host === host.id && existing.stage !== 'ready') provisionalPairCount += 1
        }
      }
      if (clientLinkCount >= MAX_CLIENT_LINKS_PER_DEVICE
        || (isModernHost && provisionalPairCount >= MAX_PROVISIONAL_LINKS_PER_PAIR)
        || survivingLinkCount >= 256) {
        // Reject only this connect.request. Throwing here would close the
        // Client socket and drop its other, healthy links with it.
        this.logger.warn('ws_rate_limited', {
          peerId: peer.id,
          role: peer.role,
          reason: 'links',
          clientLinkCount,
          provisionalPairCount,
          survivingLinkCount,
        })
        this.send(peer, createControlFrame('error', { code: 'RATE_LIMITED', message: 'RATE_LIMITED', retryable: true }))
        return
      }
      for (const old of [...this.links.values()]) {
        if (shouldDrop(old)) {
          this.drop(old, 'CONNECTION_REPLACED')
        }
      }
      const now = Date.now()
      const link: Link = {
        fastLan: !shareGrant && preferredTransports.includes('lan') && peer.capabilities.includes(FAST_LAN_CAPABILITY)
          && host.capabilities.includes(FAST_LAN_CAPABILITY),
        id: randomUUID(),
        host: host.id,
        client: peer.id,
        hostPeer: host,
        clientPeer: peer,
        stage: 'pending',
        created: now,
        counters: new Map(),
        preferredTransports,
        iceCandidates: 0,
        ...(shareGrant ? {
          share: {
            grantId: shareGrant.grantId,
            leaseExpiresAt: Math.min(now + AGENT_SHARE_LEASE_MS, shareGrant.expiresAt),
            nextRenewAt: now + 60_000,
          },
        } : {}),
      }
      this.links.set(link.id, link)
      this.send(host, createControlFrame('connect.incoming', {
        connectionId: link.id,
        clientDeviceId: peer.id,
        clientIdentityKey: this.store.getRaw(peer.id)!.descriptor.identityKey,
        ...(shareGrant && link.share
          ? { authorization: 'agent-share' as const, grantId: shareGrant.grantId, scope: AGENT_SHARE_SCOPE, leaseExpiresAt: link.share.leaseExpiresAt }
          : { authorization: 'account' as const }),
        preferredTransports: link.preferredTransports,
        ...(this.maxUploadBytes === undefined ? {} : { maxUploadBytes: this.maxUploadBytes }),
        ...(link.fastLan && { fastLan: true }),
      }))
      return
    }
    if (frame.type === 'host.attention.signal') {
      this.handleAttentionSignal(peer, frame.payload)
      return
    }
    const id = p.connectionId
    const link = typeof id === 'string' ? this.links.get(id) : undefined
    if (!link || (peer !== link.hostPeer && peer !== link.clientPeer)) throw new ApiError('CONNECTION_NOT_FOUND')
    const other = peer === link.hostPeer ? link.clientPeer : link.hostPeer
    const otherId = other.id
    if (link.share) {
      if (!this.store.agentShareGrantFor(link.share.grantId, link.client, link.host)) {
        this.drop(link, 'AGENT_SHARE_REVOKED')
        return
      }
    } else {
      this.store.get(otherId, peer.account)
    }
    if (!this.isPeerActive(other)) throw new ApiError('CONNECTION_FAILED')
    if (frame.type === 'connect.accepted' || frame.type === 'connect.rejected') {
      if (peer !== link.hostPeer || link.stage !== 'pending') throw new ApiError('INVALID_MESSAGE')
      // Only the gateway can select the probe for this pair.
      if ('fastLan' in p) throw new ApiError('INVALID_MESSAGE')
      if (frame.type === 'connect.rejected') {
        this.links.delete(link.id)
        this.recordDroppedLink(link)
        this.send(other, frame)
      } else {
        link.stage = 'accepted'
        this.send(other, createControlFrame('connect.accepted', {
          ...p, ...(peer.modern && { parallelConnections: true }), ...(link.fastLan && { fastLan: true }),
        }))
      }
      return
    }
    if (p.targetDeviceId !== otherId || link.stage === 'pending') throw new ApiError('CONNECTION_NOT_FOUND')
    if (frame.type.startsWith('signal.')) {
      this.forwardSignal(link, peer, other, frame)
      return
    }
    if (frame.type === 'transport.selected') {
      this.forwardTransportSelected(link, peer, other, frame.payload as TransportSelectedPayload)
      return
    }
    if (frame.type === 'secure.handshake') {
      const step = (frame.payload as SecureHandshakePayload).step
      if (step === 1 && peer === link.clientPeer && link.stage === 'accepted') link.stage = 'handshake'
      else if (step === 2 && peer === link.hostPeer && link.stage === 'handshake') {
        link.stage = 'ready'
        if (peer.modern) {
          for (const old of [...this.links.values()]) {
            if (old.id !== link.id && old.client === link.client && old.host === link.host && old.stage === 'ready') {
              this.drop(old, 'CONNECTION_REPLACED')
            }
          }
        }
      } else throw new ApiError('INVALID_MESSAGE')
    } else if (frame.type === 'relay') {
      const counter = (frame.payload as RelayPayload).counter
      if (link.stage !== 'ready' || counter <= (link.counters.get(peer.id) ?? -1)) throw new ApiError('INVALID_MESSAGE')
      link.counters.set(peer.id, counter)
    } else throw new ApiError('INVALID_MESSAGE')
    this.send(other, frame)
  }
  /**
   * Handle zero-plaintext `host.attention.signal` from an authenticated Host
   * that negotiated `attention.signal.v1`. Monotonic revisions always refresh
   * the cached `AttentionDigest` (so `/api/v1/devices` and `/presence` never
   * serve stale counts), while excess non-priority updates have their
   * downstream notification fan-out (`onAttentionSignal` / webhook) silently
   * throttled by a per-host token bucket instead of throwing `RATE_LIMITED`
   * (which would tear down the entire Host Control WebSocket).
   */
  private handleAttentionSignal(peer: Peer, rawPayload: unknown): void {
    if (peer.role !== 'host') throw new ApiError('MEMBERSHIP_REQUIRED')
    if (!peer.capabilities.includes(ATTENTION_SIGNAL_CAPABILITY)) throw new ApiError('CAPABILITY_NOT_SUPPORTED')
    const { digest } = hostAttentionSignalPayloadSchema.parse(rawPayload)
    const now = Date.now()
    let state = this.attentionStates.get(peer.id)
    if (state === undefined) {
      state = {
        lastRevision: -1,
        tokens: ATTENTION_SIGNAL_BURST,
        lastRefillAt: now,
      }
      this.attentionStates.set(peer.id, state)
    }
    if (digest.revision <= state.lastRevision) return

    state.lastRevision = digest.revision
    state.digest = digest

    const elapsedMs = Math.max(0, now - state.lastRefillAt)
    state.tokens = Math.min(
      ATTENTION_SIGNAL_BURST,
      state.tokens + (elapsedMs / 1000) * ATTENTION_SIGNAL_REFILL_PER_SEC,
    )
    state.lastRefillAt = now

    const isPriority = digest.urgency === 'critical' || digest.urgentKind === 'clear'
    if (state.tokens < 1 && !isPriority) {
      this.logger.debug('ws_attention_signal_throttled', {
        peerId: safeText(peer.id),
        revision: digest.revision,
      })
      return
    }

    state.tokens = Math.max(0, state.tokens - 1)
    const hostName = this.store.get(peer.id, peer.account).descriptor.name
    this.onAttentionSignal?.(peer.id, hostName, digest)
  }
  /**
   * Forward WebRTC signaling only while the logical connection is being
   * established, and only for a transport this link actually negotiated. A
   * relay-only link has no data plane to coordinate — the Host treats
   * unsolicited signaling as a protocol violation that closes its whole
   * Control connection and every tunnel on it, so such frames are dropped for
   * the Client to time out and fall back to Relay.
   */
  private forwardSignal(link: Link, peer: Peer, other: Peer, frame: ControlFrame): void {
    if (link.stage === 'ready') return
    if (!link.preferredTransports.some(transport => transport !== 'relay')) return
    if (frame.type === 'signal.offer') {
      if (peer.id !== link.client) throw new ApiError('INVALID_MESSAGE')
    } else if (frame.type === 'signal.answer') {
      if (peer.id !== link.host) throw new ApiError('INVALID_MESSAGE')
    } else if (frame.type === 'signal.ice') {
      if (++link.iceCandidates > MAX_ICE_CANDIDATES_PER_CONNECTION) throw new ApiError('INVALID_MESSAGE')
    } else {
      throw new ApiError('INVALID_MESSAGE')
    }
    this.send(other, frame)
  }
  /**
   * Forward the initiator's transport choice, gated on the transports the
   * link negotiated. `lan` is downgraded to `p2p` only when the link did not
   * negotiate `transport.lan` (old RC2 peers), as required by
   * docs/protocol.md. Relay keeps the legacy compatibility gate.
   */
  private forwardTransportSelected(link: Link, peer: Peer, other: Peer, payload: TransportSelectedPayload): void {
    // The protocol only lets the initiator (Client) select the transport. A
    // responder (Host) may also announce its own selection after its RTC data
    // channel opens; clients ignore it, so ignoring here is compatibility, not
    // a protocol violation. Throwing would drop the whole link and prevent the
    // Noise handshake from completing.
    if (peer.id !== link.client) return
    if (link.stage !== 'accepted' && link.stage !== 'handshake') throw new ApiError('INVALID_MESSAGE')
    const transport: TransportName = payload.transport
    if (!TRANSPORT_NAMES.includes(transport)) throw new ApiError('INVALID_MESSAGE')
    const selected = transport === 'lan'
      && !link.preferredTransports.includes('lan')
      && link.preferredTransports.includes('p2p')
      ? 'p2p'
      : transport
    if (!link.preferredTransports.includes(selected)) throw new ApiError('CAPABILITY_NOT_SUPPORTED')
    if (selected === 'relay' && !other.modern) return
    this.send(other, selected === transport
      ? createControlFrame('transport.selected', { ...payload })
      : createControlFrame('transport.selected', { ...payload, transport: selected }))
  }
  close(): void {
    if (this.closed) return
    this.closed = true
    clearInterval(this.heartbeat)
    this.logger.info('ws_gateway_closing', { clientCount: this.wss.clients.size })
    // A planned shutdown must not report each closing peer as CONNECTION_FAILED.
    for (const id of this.attentionStates.keys()) this.onAttentionClear?.(id)
    this.attentionStates.clear()
    this.clientSockets.clear()
    this.peers.clear()
    this.links.clear()
    this.droppedLinks.clear()
    for (const ws of this.wss.clients) {
      // Give resumable clients an explicit, unambiguous shutdown signal. A
      // process restart is different from heartbeat failure (4001) and from
      // replacement/authentication failures, so clients can retain only the
      // bounded lease-backed session state.
      try {
        if (ws.readyState === WebSocket.OPEN) ws.close(SERVER_SHUTDOWN_CLOSE_CODE, SERVER_SHUTDOWN_CLOSE_REASON)
        else ws.terminate()
      } catch {
        // Force termination below.
      }
      const timer = setTimeout(() => { if (ws.readyState !== WebSocket.CLOSED) ws.terminate() }, this.forceTerminateGraceMs)
      timer.unref()
    }
    this.wss.close()
  }
}
