import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID, scryptSync } from 'node:crypto'
import { once } from 'node:events'
import { WebSocket } from 'ws'
import { createControlFrame } from '@ds-harness-remote/protocol'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { createRemoteServer } from '../src/server.js'
import { Store, hash, secret } from '../src/store.js'
import { computePairingProof } from '../src/pairing.js'

// Multi-account isolation tests (fork). All data is synthetic; nothing here
// touches a production relay or host.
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
async function start(account = owner, pass = ownerPassword) {
  app = createRemoteServer({ account, password: pass, dataFile: join(dir, 'state.json'), publicUrl: 'http://localhost:8080' })
  app.server.listen(0, '127.0.0.1'); await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
}
async function login(email: string, password: string) {
  const result = await request('/auth/login', 'POST', { email, password })
  expect(result.status).toBe(200)
  return result.data.token as string
}
async function registerDevice(token: string, role: 'host' | 'client' = 'client') {
  const keys = generateKeyPair()
  const descriptor = { deviceId: randomUUID(), identityKey: keys.publicKey, name: `test-${role}`, role, platform: 'linux', clientVersion: '0.6.4' }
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
    throw new Error(`Missing frame ${type}`)
  }
}
async function socket(d: Awaited<ReturnType<typeof registerDevice>>, capabilities = ['transport.relay']) {
  const ws = new WebSocket(base.replace('http:', 'ws:') + '/ws/v1/connect')
  const wire = new Wire(ws); await once(ws, 'open')
  wire.send('hello', { role: d.role, deviceId: d.deviceId, accessToken: d.accessToken, protocols: [1], capabilities, clientVersion: d.clientVersion })
  const ack = await wire.next('hello.ack')
  return Object.assign(wire, { ack })
}

beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'dsh-multi-account-')) })
afterEach(async () => { if (app?.server.listening) await app.close(); rmSync(dir, { recursive: true, force: true }) })

describe('v1 state migration', () => {
  it('migrates the old single account, devices and tokens without a password change', async () => {
    const salt = secret()
    const verifier = scryptSync(ownerPassword, salt, 32).toString('hex')
    const hostKeys = generateKeyPair(), clientKeys = generateKeyPair()
    const hostId = randomUUID(), clientId = randomUUID()
    const hostAccess = secret(), hostRefresh = secret(), clientAccess = secret(), clientRefresh = secret()
    const now = Date.now()
    const v1 = {
      version: 1, account: owner, salt, verifier,
      devices: {
        [hostId]: { descriptor: { deviceId: hostId, identityKey: hostKeys.publicKey, name: 'old-host', role: 'host', platform: 'linux', clientVersion: '0.6.8' }, revoked: false, lastSeenAt: 0 },
        [clientId]: { descriptor: { deviceId: clientId, identityKey: clientKeys.publicKey, name: 'old-client', role: 'client', platform: 'linux', clientVersion: '0.6.8' }, revoked: false, lastSeenAt: 0 },
      },
      tokens: {
        [hash(hostAccess)]: { kind: 'access', deviceId: hostId, expires: now + 3600_000, used: false },
        [hash(hostRefresh)]: { kind: 'refresh', deviceId: hostId, expires: now + 30 * 86400_000, used: false },
        [hash(clientAccess)]: { kind: 'access', deviceId: clientId, expires: now + 3600_000, used: false },
        [hash(clientRefresh)]: { kind: 'refresh', deviceId: clientId, expires: now + 30 * 86400_000, used: false },
      },
    }
    writeFileSync(join(dir, 'state.json'), JSON.stringify(v1))
    await start()
    const token = await login(owner, ownerPassword)
    const me = await request('/auth/me', 'GET', undefined, token)
    expect(me.data).toMatchObject({ account: owner, isAdmin: true })
    const devices = await request('/account/devices', 'GET', undefined, token)
    expect(devices.data.items.map((d: { deviceId: string }) => d.deviceId).sort()).toEqual([clientId, hostId].sort())
    // Pre-migration device bearer tokens keep working: no re-registration.
    expect((await request('/devices', 'GET', undefined, clientAccess)).status).toBe(200)
    expect((await request('/auth/refresh', 'POST', { deviceId: hostId, refreshToken: hostRefresh })).status).toBe(200)
    const migrated = JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8'))
    expect(migrated.version).toBe(2)
    expect(migrated.accounts[owner]).toMatchObject({ salt, verifier, isAdmin: true })
    expect(migrated.devices[hostId].account).toBe(owner)
    expect(migrated.tokens[hash(clientAccess)].account).toBe(owner)
    expect(JSON.stringify(migrated)).not.toContain(ownerPassword)
  })
})

describe('account isolation over REST', () => {
  it('keeps each account\'s devices invisible to the other account', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    const created = await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    expect(created.status).toBe(200)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    const ownerClient = await registerDevice(ownerToken, 'client')
    const guestHost = await registerDevice(guestToken, 'host')
    const guestClient = await registerDevice(guestToken, 'client')

    const ownerList = await request('/account/devices', 'GET', undefined, ownerToken)
    expect(ownerList.data.items.map((d: { deviceId: string }) => d.deviceId).sort()).toEqual([ownerHost.deviceId, ownerClient.deviceId].sort())
    const guestList = await request('/account/devices', 'GET', undefined, guestToken)
    expect(guestList.data.items.map((d: { deviceId: string }) => d.deviceId).sort()).toEqual([guestHost.deviceId, guestClient.deviceId].sort())

    // A client only sees hosts of its own account.
    const ownerHosts = await request('/devices', 'GET', undefined, ownerClient.accessToken)
    expect(ownerHosts.data.items.map((d: { deviceId: string }) => d.deviceId)).toEqual([ownerHost.deviceId])
    const guestHosts = await request('/devices', 'GET', undefined, guestClient.accessToken)
    expect(guestHosts.data.items.map((d: { deviceId: string }) => d.deviceId)).toEqual([guestHost.deviceId])

    // Cross-account single-device reads, renames and deletes all report
    // the device as not found — never as forbidden, so existence does not leak.
    expect((await request(`/devices/${guestHost.deviceId}`, 'GET', undefined, ownerClient.accessToken)).status).toBe(404)
    expect((await request(`/devices/${guestHost.deviceId}/presence`, 'GET', undefined, ownerClient.accessToken)).status).toBe(404)
    expect((await request(`/account/devices/${guestHost.deviceId}`, 'PATCH', { name: 'hijack' }, ownerToken)).status).toBe(404)
    expect((await request(`/account/devices/${guestHost.deviceId}`, 'DELETE', undefined, ownerToken)).status).toBe(404)
    expect((await request(`/devices/${guestHost.deviceId}/name`, 'POST', { name: 'hijack' }, ownerToken)).status).toBe(404)
    // The guest's devices are untouched by the failed attempts.
    expect((await request('/account/devices', 'GET', undefined, guestToken)).data.items).toHaveLength(2)
    // A host bearer cannot rename a client of the other account either.
    expect((await request(`/account/devices/${guestClient.deviceId}`, 'PATCH', { name: 'hijack' }, ownerClient.accessToken)).status).toBe(404)
  })

  it('keeps device tokens bound to their account', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    // A refresh token issued to the owner's host cannot be replayed as the
    // guest's device, and vice versa.
    const guestClient = await registerDevice(guestToken, 'client')
    expect((await request('/auth/refresh', 'POST', { deviceId: guestClient.deviceId, refreshToken: ownerHost.refreshToken })).status).toBe(401)
    expect((await request('/auth/refresh', 'POST', { deviceId: ownerHost.deviceId, refreshToken: ownerHost.refreshToken })).status).toBe(200)
  })
})

describe('account isolation over the gateway', () => {
  it('refuses a cross-account connect.request as HOST_OFFLINE and lets same-account connect', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    const ownerClient = await registerDevice(ownerToken, 'client')
    const guestClient = await registerDevice(guestToken, 'client')
    const hostWire = await socket(ownerHost)
    const ownerWire = await socket(ownerClient)
    const guestWire = await socket(guestClient)

    guestWire.send('connect.request', { hostDeviceId: ownerHost.deviceId, preferredTransports: ['relay'] })
    expect(await guestWire.next('error')).toMatchObject({ code: 'HOST_OFFLINE' })
    expect(hostWire.messages.filter(m => m.type === 'connect.incoming')).toHaveLength(0)

    ownerWire.send('connect.request', { hostDeviceId: ownerHost.deviceId, preferredTransports: ['relay'] })
    const incoming = await hostWire.next('connect.incoming')
    expect(incoming.clientDeviceId).toBe(ownerClient.deviceId)
    hostWire.send('connect.accepted', { connectionId: incoming.connectionId })
    expect((await ownerWire.next('connect.accepted')).connectionId).toBe(incoming.connectionId)
  })

  it('binds fast LAN and ICE prefetch to the authorized same-account link', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    const ownerClient = await registerDevice(ownerToken, 'client')
    const guestHost = await registerDevice(guestToken, 'host')
    const guestClient = await registerDevice(guestToken, 'client')
    const fast = ['transport.lan', 'transport.p2p', 'transport.relay', 'transport.lan.fast.v1', 'transport.ice.prefetch.v1']
    const legacy = ['transport.lan', 'transport.p2p', 'transport.relay']
    const ownerHostWire = await socket(ownerHost, fast)
    const ownerClientWire = await socket(ownerClient, fast)
    const guestHostWire = await socket(guestHost, fast)
    const guestClientWire = await socket(guestClient, legacy)

    // Capability echo is per authenticated peer: the owner's fast-LAN/ICE
    // support does not appear on the guest's legacy client, and ICE prefetch
    // is Host-only even when the owner client offered it.
    expect(ownerHostWire.ack.capabilities).toEqual(expect.arrayContaining(['transport.lan.fast.v1', 'transport.ice.prefetch.v1']))
    expect(ownerClientWire.ack.capabilities).toContain('transport.lan.fast.v1')
    expect(ownerClientWire.ack.capabilities).not.toContain('transport.ice.prefetch.v1')
    expect(guestClientWire.ack.capabilities).not.toContain('transport.lan.fast.v1')
    expect(guestClientWire.ack.capabilities).not.toContain('transport.ice.prefetch.v1')

    // Both peers support fast LAN, but they belong to different accounts:
    // no link (and therefore no fastLan selection) is created at all.
    ownerClientWire.send('connect.request', { hostDeviceId: guestHost.deviceId, preferredTransports: ['lan', 'p2p', 'relay'] })
    expect(await ownerClientWire.next('error')).toMatchObject({ code: 'HOST_OFFLINE' })
    expect(guestHostWire.messages.filter(m => m.type === 'connect.incoming')).toHaveLength(0)

    // The same mutual support inside one account is selected by the gateway
    // for both ends of that authorized link.
    ownerClientWire.send('connect.request', { hostDeviceId: ownerHost.deviceId, preferredTransports: ['lan', 'p2p', 'relay'] })
    const ownerIncoming = await ownerHostWire.next('connect.incoming')
    expect(ownerIncoming.fastLan).toBe(true)
    ownerHostWire.send('connect.accepted', { connectionId: ownerIncoming.connectionId })
    expect(await ownerClientWire.next('connect.accepted')).toMatchObject({ connectionId: ownerIncoming.connectionId, fastLan: true })

    // A legacy client in the other account still connects normally; the
    // fast host and the owner's earlier fast link do not leak fastLan in.
    guestClientWire.send('connect.request', { hostDeviceId: guestHost.deviceId, preferredTransports: ['lan', 'p2p', 'relay'] })
    const guestIncoming = await guestHostWire.next('connect.incoming')
    expect(guestIncoming.fastLan).toBeUndefined()
    guestHostWire.send('connect.accepted', { connectionId: guestIncoming.connectionId })
    const guestAccepted = await guestClientWire.next('connect.accepted')
    expect(guestAccepted.connectionId).toBe(guestIncoming.connectionId)
    expect(guestAccepted.fastLan).toBeUndefined()
  })
})

describe('admin account management', () => {
  it('lets admins create, list and delete accounts; non-admins get 403', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)

    expect((await request('/admin/accounts', 'GET', undefined, guestToken)).status).toBe(403)
    expect((await request('/admin/accounts', 'POST', { email: 'x@example.com', password: guestPassword }, guestToken)).status).toBe(403)

    const list = await request('/admin/accounts', 'GET', undefined, ownerToken)
    expect(list.status).toBe(200)
    expect(list.data.items.map((a: { email: string }) => a.email).sort()).toEqual([guest, owner].sort())
    expect(JSON.stringify(list.data)).not.toContain('verifier')
    expect(JSON.stringify(list.data)).not.toContain('salt')

    expect((await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)).status).toBe(409)
    expect((await request('/admin/accounts', 'POST', { email: 'bad', password: guestPassword }, ownerToken)).status).toBe(400)
    expect((await request('/admin/accounts', 'POST', { email: 'new@example.com', password: 'short' }, ownerToken)).status).toBe(400)

    // The admin cannot delete its own account, or an unknown one.
    expect((await request(`/admin/accounts/${encodeURIComponent(owner)}`, 'DELETE', undefined, ownerToken)).status).toBe(403)
    expect((await request('/admin/accounts/nope%40example.com', 'DELETE', undefined, ownerToken)).status).toBe(404)

    // Deleting an account revokes its devices and ends its logins.
    const guestHost = await registerDevice(guestToken, 'host')
    expect((await request(`/admin/accounts/${encodeURIComponent(guest)}`, 'DELETE', undefined, ownerToken)).status).toBe(200)
    expect((await request('/auth/login', 'POST', { email: guest, password: guestPassword })).status).toBe(401)
    expect((await request('/devices', 'GET', undefined, guestHost.accessToken)).status).toBe(401)
    expect((await request('/account/devices', 'GET', undefined, ownerToken)).data.items).toHaveLength(0)
  })

  it('supports self-service and admin password changes', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    let guestToken = await login(guest, guestPassword)

    expect((await request('/auth/password', 'POST', { currentPassword: 'wrong-password', newPassword: 'guest-new-password' }, guestToken)).status).toBe(401)
    expect((await request('/auth/password', 'POST', { currentPassword: guestPassword, newPassword: 'guest-new-password' }, guestToken)).status).toBe(200)
    // The password change ends the old web session, but device tokens live on.
    expect((await request('/auth/me', 'GET', undefined, guestToken)).status).toBe(401)
    expect((await request('/auth/login', 'POST', { email: guest, password: guestPassword })).status).toBe(401)
    guestToken = await login(guest, 'guest-new-password')

    // Admin reset: the old password stops working, the new one works.
    expect((await request(`/admin/accounts/${encodeURIComponent(guest)}/password`, 'POST', { password: 'guest-reset-password' }, ownerToken)).status).toBe(200)
    expect((await request('/auth/login', 'POST', { email: guest, password: 'guest-new-password' })).status).toBe(401)
    expect((await request('/auth/login', 'POST', { email: guest, password: 'guest-reset-password' })).status).toBe(200)
    expect((await request('/auth/me', 'GET', undefined, guestToken)).status).toBe(401)
  })

  it('rejects wrong passwords and unknown accounts at login', async () => {
    await start()
    expect((await request('/auth/login', 'POST', { email: owner, password: 'wrong-password' })).status).toBe(401)
    expect((await request('/auth/login', 'POST', { email: 'nobody@example.com', password: ownerPassword })).status).toBe(401)
    const token = await login(owner, ownerPassword)
    const me = await request('/auth/me', 'GET', undefined, token)
    expect(me.data).toMatchObject({ account: owner, isAdmin: true })
  })
})

describe('refresh history compaction account isolation', () => {
  it('compacts only the rotating account chain for the same device and expiry', async () => {
    const file = join(dir, 'state.json')
    let store = new Store(file, owner, ownerPassword)
    await store.createAccount(guest, guestPassword, false)
    const keys = generateKeyPair()
    const descriptor = { deviceId: randomUUID(), identityKey: keys.publicKey, name: 'test-client', role: 'client' as const, platform: 'linux', clientVersion: '0.6.11' }
    const initial = await store.register(descriptor, owner)
    const first = await store.refresh(descriptor.deviceId, initial.refreshToken)
    const second = await store.refresh(descriptor.deviceId, first.refreshToken)
    // Legacy/hand-edited rows: another account's spent and live refresh
    // chains sharing this deviceId and expiry must neither block nor be
    // compacted by the owner's rotation.
    const guestSpent = [secret(), secret()], guestLive = secret()
    const state = JSON.parse(readFileSync(file, 'utf8'))
    for (const token of guestSpent) {
      state.tokens[hash(token)] = { kind: 'refresh', deviceId: descriptor.deviceId, account: guest, expires: initial.refreshTokenExpiresAt, used: true }
    }
    state.tokens[hash(guestLive)] = { kind: 'refresh', deviceId: descriptor.deviceId, account: guest, expires: initial.refreshTokenExpiresAt, used: false }
    writeFileSync(file, JSON.stringify(state))
    store = new Store(file, owner, ownerPassword)
    const third = await store.refresh(descriptor.deviceId, second.refreshToken)
    const saved = JSON.parse(readFileSync(file, 'utf8'))
    for (const token of [...guestSpent, guestLive]) {
      expect(saved.tokens[hash(token)]).toMatchObject({ account: guest, deviceId: descriptor.deviceId })
    }
    const ownerSpent = [initial, first].map(pair => saved.tokens[hash(pair.refreshToken)]).filter(Boolean)
    expect(ownerSpent).toHaveLength(1)
    expect(ownerSpent[0]).toMatchObject({ account: owner, used: true })
    expect(ownerSpent[0].recovery).toBeUndefined()
    await expect(store.refresh(descriptor.deviceId, initial.refreshToken)).rejects.toThrow('AUTH_INVALID')
    expect(await store.refresh(descriptor.deviceId, second.refreshToken)).toEqual(third)
  })
})

describe('pairing (upstream #1091) under multi-account isolation', () => {
  async function pairingRequest(path: string, raw: string, proof?: string) {
    const response = await fetch(`${base}/api/v1${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(proof ? { 'X-DSH-Pairing-Proof': proof } : {}) },
      body: raw,
    })
    return { status: response.status, data: await response.json() }
  }
  async function pair(host: { deviceId: string; keys: ReturnType<typeof generateKeyPair>; name?: string },
    phone: { deviceId: string; keys: ReturnType<typeof generateKeyPair>; name?: string }) {
    const created = await request('/device-pairing/sessions', 'POST', {
      v: 1,
      device: { deviceId: host.deviceId, name: host.name ?? 'pair-host', role: 'host', platform: 'linux', identityKey: host.keys.publicKey, clientVersion: '0.6.12' },
    })
    expect(created.status).toBe(200)
    const session = created.data
    const claimPath = `/api/v1/device-pairing/sessions/${session.sessionId}/claim`
    const claimRaw = JSON.stringify({
      scanSecret: session.scanSecret,
      device: { deviceId: phone.deviceId, name: phone.name ?? 'pair-phone', role: 'client', platform: 'android', identityKey: phone.keys.publicKey },
    })
    const claimed = await pairingRequest(claimPath.slice('/api/v1'.length), claimRaw,
      computePairingProof(phone.keys.privateKey, session.serverPublicKey, session.sessionId, claimPath, claimRaw, 'mobile'))
    if (claimed.status !== 200) return { claimed, confirmed: claimed, mobileStatus: claimed }
    const confirmPath = `/api/v1/device-pairing/sessions/${session.sessionId}/host/confirm`
    const confirmRaw = JSON.stringify({ submissionId: randomUUID(), verificationCode: claimed.data.verificationCode })
    const confirmed = await pairingRequest(confirmPath.slice('/api/v1'.length), confirmRaw,
      computePairingProof(host.keys.privateKey, session.serverPublicKey, session.sessionId, confirmPath, confirmRaw, 'host'))
    expect(confirmed.status).toBe(200)
    const statusPath = `/api/v1/device-pairing/sessions/${session.sessionId}/mobile/status`
    const mobileStatus = await pairingRequest(statusPath.slice('/api/v1'.length), '{}',
      computePairingProof(phone.keys.privateKey, session.serverPublicKey, session.sessionId, statusPath, '{}', 'mobile'))
    return { claimed, confirmed, mobileStatus }
  }

  it('joins a new phone to the existing host account, scoped to that one host', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    const ownerHost2 = await registerDevice(ownerToken, 'host')
    const guestHost = await registerDevice(guestToken, 'host')
    const guestClient = await registerDevice(guestToken, 'client')

    const phone = { deviceId: randomUUID(), keys: generateKeyPair() }
    const { confirmed, mobileStatus } = await pair(
      { deviceId: ownerHost.deviceId, keys: ownerHost.keys, name: ownerHost.name }, phone)
    expect(confirmed.data.state).toBe('completed')
    expect(mobileStatus.data.credentials).toMatchObject({
      account: owner, accountKind: 'standard', pairingRestricted: true,
    })
    const phoneToken = mobileStatus.data.credentials.tokens.accessToken as string
    // Scoped to the paired host only: not the owner's other host, and the
    // guest account's devices stay invisible (404, never 403).
    expect((await request('/devices', 'GET', undefined, phoneToken)).data.items.map((d: { deviceId: string }) => d.deviceId))
      .toEqual([ownerHost.deviceId])
    expect((await request(`/devices/${ownerHost2.deviceId}`, 'GET', undefined, phoneToken)).status).toBe(403)
    expect((await request(`/devices/${guestHost.deviceId}`, 'GET', undefined, phoneToken)).status).toBe(404)
    expect((await request(`/devices/${ownerHost.deviceId}`, 'GET', undefined, guestClient.accessToken)).status).toBe(404)
    // The phone is a device of the owner account, not of the guest account.
    expect((await request('/account/devices', 'GET', undefined, ownerToken)).data.items.map((d: { deviceId: string }) => d.deviceId))
      .toContain(phone.deviceId)
    expect((await request('/account/devices', 'GET', undefined, guestToken)).data.items.map((d: { deviceId: string }) => d.deviceId))
      .not.toContain(phone.deviceId)

    // Gateway: no membership for the owner's other host, HOST_OFFLINE for
    // the guest client, and the paired link itself connects.
    const hostWire = await socket(ownerHost)
    const phoneWire = await socket({ role: 'client', deviceId: phone.deviceId, accessToken: phoneToken, clientVersion: '0.6.12' } as never)
    const guestWire = await socket(guestClient)
    guestWire.send('connect.request', { hostDeviceId: ownerHost.deviceId, preferredTransports: ['relay'] })
    expect(await guestWire.next('error')).toMatchObject({ code: 'HOST_OFFLINE' })
    phoneWire.send('connect.request', { hostDeviceId: ownerHost.deviceId, preferredTransports: ['relay'] })
    expect((await hostWire.next('connect.incoming')).clientDeviceId).toBe(phone.deviceId)
    // A membership failure is an error frame; the socket stays usable.
    phoneWire.send('connect.request', { hostDeviceId: ownerHost2.deviceId, preferredTransports: ['relay'] })
    expect(await phoneWire.next('error')).toMatchObject({ code: 'MEMBERSHIP_REQUIRED' })

    // The same phone cannot then pair into the guest account: terminal
    // account conflict, no merging and no device transfer.
    const conflict = await pair({ deviceId: guestHost.deviceId, keys: guestHost.keys, name: guestHost.name }, phone)
    expect(conflict.claimed.status).toBe(409)
    expect(conflict.claimed.data.error.code).toBe('PAIRING_ACCOUNT_CONFLICT')
    expect((await request('/devices', 'GET', undefined, phoneToken)).data.items.map((d: { deviceId: string }) => d.deviceId))
      .toEqual([ownerHost.deviceId])
  })

  it('refuses pairing two brand-new devices (#1097): at least one side must be registered', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    const host = { deviceId: randomUUID(), keys: generateKeyPair() }
    const phone = { deviceId: randomUUID(), keys: generateKeyPair() }
    const { claimed } = await pair(host, phone)
    expect(claimed.status).toBe(403)
    expect(claimed.data.error.code).toBe('PAIRING_REQUIRED')
    // Nothing was enrolled and no device-only owner was minted.
    expect((await request('/account/devices', 'GET', undefined, ownerToken)).data.items).toEqual([])
    const accounts = await request('/admin/accounts', 'GET', undefined, ownerToken)
    expect(accounts.data.items.map((a: { email: string }) => a.email)).toEqual([owner])
    expect(app.store.getRaw(host.deviceId)).toBeUndefined()
    expect(app.store.getRaw(phone.deviceId)).toBeUndefined()
    // The device-only prefix stays reserved against password-account squatting.
    await expect(app.store.createAccount(`dsh-device:${randomUUID()}`, 'device-only-password')).rejects.toThrow('INVALID_MESSAGE')
  })

  it('reauthorize only rotates tokens for the owning account', async () => {
    await start()
    const ownerToken = await login(owner, ownerPassword)
    await request('/admin/accounts', 'POST', { email: guest, password: guestPassword }, ownerToken)
    const guestToken = await login(guest, guestPassword)
    const ownerHost = await registerDevice(ownerToken, 'host')
    const descriptor = {
      deviceId: ownerHost.deviceId, identityKey: ownerHost.identityKey, name: ownerHost.name,
      role: 'host' as const, platform: ownerHost.platform, clientVersion: ownerHost.clientVersion,
    }
    // Another account cannot rotate (or learn of) the owner's device.
    const cross = await request('/devices/reauthorize', 'POST', { v: 1, device: descriptor }, guestToken)
    expect(cross.status).toBe(404)
    expect((await request('/me', 'GET', undefined, ownerHost.accessToken)).status).toBe(200)
    // The owning account can; old tokens stop working.
    const renewed = await request('/devices/reauthorize', 'POST', { v: 1, device: descriptor }, ownerToken)
    expect(renewed.status).toBe(200)
    expect(renewed.data.accessToken).not.toBe(ownerHost.accessToken)
    expect((await request('/me', 'GET', undefined, renewed.data.accessToken)).status).toBe(200)
    expect((await request('/me', 'GET', undefined, ownerHost.accessToken)).status).toBe(401)
  })

  it('migrates an upstream v1 state with device-only pairing rows and memberships', async () => {
    const salt = secret()
    const verifier = scryptSync(ownerPassword, salt, 32).toString('hex')
    const deviceOnly = `dsh-device:${randomUUID()}`
    const hostId = randomUUID(), phoneId = randomUUID(), stdHostId = randomUUID()
    const phoneAccess = secret()
    const now = Date.now()
    const descriptor = (deviceId: string, role: string) => ({
      deviceId, identityKey: generateKeyPair().publicKey, name: `v1-${role}`, role, platform: 'linux', clientVersion: '0.6.12',
    })
    writeFileSync(join(dir, 'state.json'), JSON.stringify({
      version: 1, account: owner, salt, verifier,
      devices: {
        [stdHostId]: { descriptor: descriptor(stdHostId, 'host'), revoked: false, lastSeenAt: 0 },
        [hostId]: {
          descriptor: descriptor(hostId, 'host'), revoked: false, lastSeenAt: 0,
          ownerAccount: deviceOnly, accountKind: 'device_only', pairingRestricted: true, inboundOnly: true,
        },
        [phoneId]: {
          descriptor: descriptor(phoneId, 'client'), revoked: false, lastSeenAt: 0,
          ownerAccount: deviceOnly, accountKind: 'device_only', pairingRestricted: true, inboundOnly: false,
        },
      },
      memberships: {
        [`${hostId}:${phoneId}`]: {
          membershipId: randomUUID(), hostDeviceId: hostId, clientDeviceId: phoneId,
          ownerAccount: deviceOnly, authorizedAt: now, revoked: false,
        },
      },
      tokens: {
        [hash(phoneAccess)]: { kind: 'access', deviceId: phoneId, expires: now + 3600_000, used: false },
      },
    }))
    const store = new Store(join(dir, 'state.json'), owner, ownerPassword)
    expect(store.getRaw(hostId)!.account).toBe(deviceOnly)
    expect(store.getRaw(phoneId)!.account).toBe(deviceOnly)
    expect(store.get(stdHostId).account).toBe(owner)
    expect(store.accountKindOf(store.getRaw(hostId)!)).toBe('device_only')
    // #1097 freeze: legacy device-only identities keep their rows (identity
    // keys cannot be reused) but no longer authenticate or hold membership.
    expect(() => store.get(hostId)).toThrow('DEVICE_SCOPE_REQUIRED')
    expect(store.membershipFor(phoneId, hostId)).toBeUndefined()
    expect(store.membershipFor(phoneId, stdHostId)).toBeUndefined()
    expect(() => store.authenticate(phoneAccess)).toThrow('DEVICE_SCOPE_REQUIRED')
    expect(store.listAccounts().map(a => a.email)).toEqual([owner])
    const migrated = JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8'))
    expect(migrated.version).toBe(2)
    expect(migrated.devices[hostId].account).toBe(deviceOnly)
    expect(migrated.devices[hostId].ownerAccount).toBeUndefined()
    expect(migrated.memberships[`${hostId}:${phoneId}`].ownerAccount).toBe(deviceOnly)
    expect(migrated.tokens[hash(phoneAccess)].account).toBe(deviceOnly)
  })
})
