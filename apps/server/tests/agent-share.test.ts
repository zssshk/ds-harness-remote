import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { WebSocket } from 'ws'
import { createControlFrame } from '@ds-harness-remote/protocol'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { createRemoteServer } from '../src/server.js'

// Cross-account Agent Share server side (fork). Synthetic data only.
const owner = 'owner@example.com', ownerPassword = 'owner-test-password'
const guest = 'guest@example.com', guestPassword = 'guest-test-password'
let app: ReturnType<typeof createRemoteServer>, dir: string, base: string

async function request(path: string, method = 'GET', body?: unknown, token?: string) {
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: response.status, data: await response.json() }
}
async function login(email: string, password: string) {
  const result = await request('/auth/login', 'POST', { email, password })
  expect(result.status).toBe(200)
  return result.data.token as string
}
async function registerDevice(token: string, role: 'host' | 'client') {
  const keys = generateKeyPair()
  const descriptor = { deviceId: randomUUID(), identityKey: keys.publicKey, name: `test-${role}`, role, platform: 'linux', clientVersion: '0.6.13' }
  const result = await request('/devices/register', 'POST', { v: 1, device: descriptor }, token)
  expect(result.status).toBe(200)
  return { ...descriptor, keys, ...result.data }
}
class Wire {
  messages: any[] = []
  waiters: (() => void)[] = []
  constructor(readonly ws: WebSocket) { ws.on('message', raw => { this.messages.push(JSON.parse(raw.toString())); for (const notify of this.waiters.splice(0)) notify() }) }
  send(type: Parameters<typeof createControlFrame>[0], payload: unknown) { this.ws.send(JSON.stringify(createControlFrame(type, payload))) }
  async next(type: string): Promise<any> {
    const until = Date.now() + 3000
    while (Date.now() < until) {
      const idx = this.messages.findIndex(m => m.type === type)
      if (idx >= 0) return this.messages.splice(idx, 1)[0].payload
      await new Promise<void>(resolve => { const timer = setTimeout(resolve, 50); this.waiters.push(() => { clearTimeout(timer); resolve() }) })
    }
    throw new Error(`Missing frame ${type}; got ${JSON.stringify(this.messages.map(m => m.type))}`)
  }
}
async function socket(d: Awaited<ReturnType<typeof registerDevice>>, capabilities: string[], share?: { grantId: string; hostDeviceId: string }) {
  const ws = new WebSocket(base.replace('http:', 'ws:') + '/ws/v1/connect')
  const wire = new Wire(ws); await once(ws, 'open')
  wire.send('hello', { role: d.role, deviceId: d.deviceId, accessToken: d.accessToken, protocols: [1], capabilities, clientVersion: d.clientVersion, ...(share ? { share } : {}) })
  const ack = await wire.next('hello.ack')
  return Object.assign(wire, { ack })
}
async function setup() {
  app = createRemoteServer({ account: owner, password: ownerPassword, dataFile: join(dir, 'state.json'), publicUrl: 'http://localhost:8080' })
  app.server.listen(0, '127.0.0.1'); await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
  const ownerToken = await login(owner, ownerPassword)
  expect((await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)).status).toBe(200)
  const guestToken = await login(guest, guestPassword)
  const host = await registerDevice(ownerToken, 'host')
  const ownerClient = await registerDevice(ownerToken, 'client')
  const guestClient = await registerDevice(guestToken, 'client')
  return { ownerToken, guestToken, host, ownerClient, guestClient }
}
async function makeGrant(host: Awaited<ReturnType<typeof registerDevice>>, client: Awaited<ReturnType<typeof registerDevice>>) {
  const invite = await request('/agent-shares/invites', 'POST', { hostDeviceId: host.deviceId }, host.accessToken)
  expect(invite.status).toBe(200)
  expect(invite.data.expiresAt).toBeGreaterThan(Date.now())
  expect(invite.data.expiresAt).toBeLessThanOrEqual(Date.now() + 10 * 60_000 + 1000)
  const accepted = await request('/agent-shares/invites/accept', 'POST', { code: invite.data.code, clientDeviceId: client.deviceId }, client.accessToken)
  expect(accepted.status).toBe(200)
  return { invite: invite.data, grant: accepted.data }
}

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'dsh-agent-share-')) })
afterEach(async () => { if (app?.server.listening) await app.close(); rmSync(dir, { recursive: true, force: true }) })

describe('agent share invites and grants', () => {
  it('issues a one-time invite, binds the grant cross-account, and lists both sides', async () => {
    const { host, ownerClient, guestClient } = await setup()
    const { invite, grant } = await makeGrant(host, guestClient)
    expect(grant).toMatchObject({
      hostDeviceId: host.deviceId, hostIdentityKey: host.identityKey,
      clientDeviceId: guestClient.deviceId,
    })
    expect(grant.expiresAt).toBeGreaterThan(Date.now() + 29 * 24 * 3600_000)
    // Code is consumed: replay is a uniform denial.
    const replay = await request('/agent-shares/invites/accept', 'POST', { code: invite.code, clientDeviceId: guestClient.deviceId }, guestClient.accessToken)
    expect(replay.status).toBe(403)
    expect(replay.data.error.code).toBe('AGENT_SHARE_FORBIDDEN')
    // Same-account accept is forbidden (normal membership covers that).
    const ownInvite = await request('/agent-shares/invites', 'POST', { hostDeviceId: host.deviceId }, host.accessToken)
    const own = await request('/agent-shares/invites/accept', 'POST', { code: ownInvite.data.code, clientDeviceId: ownerClient.deviceId }, ownerClient.accessToken)
    expect(own.status).toBe(403)
    // A client cannot invite; a host cannot accept; lists are role-scoped.
    expect((await request('/agent-shares/invites', 'POST', { hostDeviceId: guestClient.deviceId }, guestClient.accessToken)).status).toBe(403)
    expect((await request('/agent-shares/received', 'GET', undefined, host.accessToken)).status).toBe(403)
    const created = await request('/agent-shares/created', 'GET', undefined, host.accessToken)
    expect(created.data.items.map((g: any) => g.grantId)).toEqual([grant.grantId])
    const received = await request('/agent-shares/received', 'GET', undefined, guestClient.accessToken)
    expect(received.data.items.map((g: any) => g.grantId)).toEqual([grant.grantId])
    const none = await request('/agent-shares/received', 'GET', undefined, ownerClient.accessToken)
    expect(none.data.items).toEqual([])
  })

  it('caps active grants per sharing account at 5', async () => {
    const { host, guestClient } = await setup()
    for (let i = 0; i < 5; i++) await makeGrant(host, guestClient)
    const invite = await request('/agent-shares/invites', 'POST', { hostDeviceId: host.deviceId }, host.accessToken)
    const sixth = await request('/agent-shares/invites/accept', 'POST', { code: invite.data.code, clientDeviceId: guestClient.deviceId }, guestClient.accessToken)
    expect(sixth.status).toBe(409)
    expect(sixth.data.error.code).toBe('AGENT_SHARE_LIMIT')
  })

  it('device-directory stays same-account only', async () => {
    const { host, ownerClient, guestClient } = await setup()
    const own = await request('/device-directory', 'GET', undefined, ownerClient.accessToken)
    expect(own.status).toBe(200)
    expect(own.data.items.map((d: any) => d.deviceId)).toEqual([host.deviceId])
    expect(own.data.unavailableDeviceIds).toEqual([])
    const other = await request('/device-directory', 'GET', undefined, guestClient.accessToken)
    expect(other.data.items).toEqual([])
  })
})

describe('agent share gateway', () => {
  it('binds hello+connect to the grant, leases the host, and drops the link on revoke', async () => {
    const { ownerToken, guestToken, host, guestClient } = await setup()
    const { grant } = await makeGrant(host, guestClient)
    const hostWire = await socket(host, ['transport.relay', 'agent-share-v1'])
    expect(hostWire.ack.capabilities).toContain('agent-share-v1')
    const clientWire = await socket(guestClient, ['transport.relay', 'agent-share-v1'], { grantId: grant.grantId, hostDeviceId: host.deviceId })
    expect(clientWire.ack.capabilities).toContain('agent-share-v1')
    // Dropping the grantId on a share socket is forbidden.
    clientWire.send('connect.request', { hostDeviceId: host.deviceId, preferredTransports: ['relay'] })
    const denied = await clientWire.next('error')
    expect(denied.code).toBe('AGENT_SHARE_FORBIDDEN')
    expect(denied.retryable).toBe(false)
    // Proper share connect reaches the host with scope + bounded lease.
    const before = Date.now()
    clientWire.send('connect.request', { hostDeviceId: host.deviceId, grantId: grant.grantId, preferredTransports: ['relay'] })
    const incoming = await hostWire.next('connect.incoming')
    expect(incoming).toMatchObject({
      clientDeviceId: guestClient.deviceId,
      clientIdentityKey: guestClient.identityKey,
      authorization: 'agent-share',
      grantId: grant.grantId,
      scope: 'dsh-agent-share/sshDevice',
    })
    expect(incoming.leaseExpiresAt).toBeGreaterThan(before)
    expect(incoming.leaseExpiresAt).toBeLessThanOrEqual(before + 180_000 + 1000)
    hostWire.send('connect.accepted', { connectionId: incoming.connectionId })
    const accepted = await clientWire.next('connect.accepted')
    expect(accepted.connectionId).toBe(incoming.connectionId)
    // Handshake frames forward cross-account on the share link.
    clientWire.send('secure.handshake', { connectionId: incoming.connectionId, targetDeviceId: host.deviceId, step: 1, data: 'AA' })
    const step1 = await hostWire.next('secure.handshake')
    expect(step1.step).toBe(1)
    hostWire.send('secure.handshake', { connectionId: incoming.connectionId, targetDeviceId: guestClient.deviceId, step: 2, data: 'AQ' })
    expect((await clientWire.next('secure.handshake')).step).toBe(2)
    // The receiving account cannot revoke; the sharing account can, and
    // the live link is dropped with AGENT_SHARE_REVOKED.
    expect((await request(`/agent-shares/${grant.grantId}`, 'DELETE', undefined, guestToken)).status).toBe(403)
    expect((await request(`/agent-shares/${grant.grantId}`, 'DELETE', undefined, ownerToken)).status).toBe(200)
    const revoked = await hostWire.next('error')
    expect(revoked.code).toBe('AGENT_SHARE_REVOKED')
    expect(revoked.connectionId).toBe(incoming.connectionId)
    expect(revoked.retryable).toBe(false)
    const received = await request('/agent-shares/received', 'GET', undefined, guestClient.accessToken)
    expect(received.data.items).toEqual([])
    hostWire.ws.close(); clientWire.ws.close()
  })

  it('rejects a share hello with an unknown grant and a normal cross-account connect', async () => {
    const { host, guestClient } = await setup()
    const hostWire = await socket(host, ['transport.relay', 'agent-share-v1'])
    // Unknown grant in hello: error frame, no ack.
    const ws = new WebSocket(base.replace('http:', 'ws:') + '/ws/v1/connect')
    const wire = new Wire(ws); await once(ws, 'open')
    wire.send('hello', {
      role: 'client', deviceId: guestClient.deviceId, accessToken: guestClient.accessToken,
      protocols: [1], capabilities: ['transport.relay', 'agent-share-v1'],
      share: { grantId: randomUUID(), hostDeviceId: host.deviceId },
    })
    expect((await wire.next('error')).code).toBe('AGENT_SHARE_FORBIDDEN')
    ws.close()
    // Normal socket to another account's host still looks offline.
    const normal = await socket(guestClient, ['transport.relay'])
    normal.send('connect.request', { hostDeviceId: host.deviceId, preferredTransports: ['relay'] })
    expect((await normal.next('error')).code).toBe('HOST_OFFLINE')
    hostWire.ws.close(); normal.ws.close()
  })
})
