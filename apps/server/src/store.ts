import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { mkdir, rename, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { accountDeviceDescriptorSchema, type AccountDeviceDescriptor } from '@ds-harness-remote/protocol'
import { z } from 'zod'
import type { RefreshPolicy } from './config.js'
import type { PairingSession } from './pairing.js'

const TOKEN_SERIALIZE_CHUNK_SIZE = 512
const TOUCH_DEBOUNCE_MS = 250
const SAFE_ERROR_NAME = /^[A-Za-z][A-Za-z0-9]{0,31}$/
const SAFE_ERROR_CODE = /^[A-Z0-9_]{1,32}$/

export function redactPersistError(error: unknown): { errorName: string; errorCode?: string } {
  let errorName = 'Error'
  try {
    const name = error instanceof Error ? error.name : undefined
    if (typeof name === 'string' && SAFE_ERROR_NAME.test(name)) errorName = name
  } catch {
    errorName = 'Error'
  }
  let errorCode: string | undefined
  try {
    const code = (error as { code?: unknown } | null | undefined)?.code
    if (typeof code === 'string' && SAFE_ERROR_CODE.test(code)) errorCode = code
  } catch {
    errorCode = undefined
  }
  return errorCode !== undefined ? { errorName, errorCode } : { errorName }
}

export class ApiError extends Error {
  constructor(readonly code: string, readonly status = 400) { super(code) }
}
export const hash = (value: string): string => createHash('sha256').update(value).digest('hex')
export const secret = (): string => randomBytes(32).toString('base64url')
export const equal = (left: string, right: string): boolean => timingSafeEqual(Buffer.from(hash(left)), Buffer.from(hash(right)))
const tokenSchema = z.object({
  kind: z.enum(['access', 'refresh']), deviceId: z.string(), expires: z.number(), used: z.boolean(),
  // Account that owns this token. Optional in the schema so state written by
  // older builds (or hand-edited filler rows in tests) still parses; missing
  // values are normalized to the owning device's account on load.
  account: z.string().optional(),
  // Grant start for the opt-in sliding refresh window (upstream #1250).
  startedAt: z.number().int().optional(),
  recovery: z.object({ refreshExpires: z.number().int().positive().optional(), nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/), accessExpires: z.number().int().positive() }).optional(),
})
const savedDeviceSchema = z.object({
  descriptor: accountDeviceDescriptorSchema, revoked: z.boolean(), lastSeenAt: z.number(),
  // Account that owns this device: a standard account email, or a
  // device-only `dsh-device:<uuid>` owner created by pairing (upstream
  // #1091) which has no password login and no row in `accounts`.
  // Optional in the schema so state written by older builds still parses;
  // missing values are normalized on load / migration. Upstream v1 files
  // call this field `ownerAccount`; it is read here and normalized to
  // `account`, never written back.
  account: z.string().optional(),
  ownerAccount: z.string().min(1).max(320).optional(),
  accountKind: z.enum(['standard', 'device_only']).optional(),
  pairingRestricted: z.boolean().optional(),
  inboundOnly: z.boolean().optional(),
})
const savedMembershipSchema = z.object({
  membershipId: z.string().min(1).max(128),
  hostDeviceId: z.string().min(1).max(128),
  clientDeviceId: z.string().min(1).max(128),
  ownerAccount: z.string().min(1).max(320),
  authorizedAt: z.number().int().nonnegative().safe(),
  revoked: z.boolean(),
})
const accountSchema = z.object({ salt: z.string(), verifier: z.string(), isAdmin: z.boolean(), createdAt: z.number() })
// Cross-account Agent Share (fork server side; upstream open-source server
// has none). Invites are keyed by the SHA-256 of the one-time code so a
// leaked state file cannot redeem them. Grants bind one Host of the sharing
// account to one Client of another account; they never create membership.
const agentShareInviteSchema = z.object({
  hostDeviceId: z.string().min(1).max(128),
  hostAccount: z.string().min(1).max(320),
  createdAt: z.number().int().positive().safe(),
  expiresAt: z.number().int().positive().safe(),
})
const agentShareGrantSchema = z.object({
  grantId: z.string().min(1).max(128),
  hostDeviceId: z.string().min(1).max(128),
  hostAccount: z.string().min(1).max(320),
  clientDeviceId: z.string().min(1).max(128),
  clientAccount: z.string().min(1).max(320),
  createdAt: z.number().int().positive().safe(),
  expiresAt: z.number().int().positive().safe(),
})
export const AGENT_SHARE_INVITE_TTL_MS = 10 * 60_000
export const AGENT_SHARE_GRANT_TTL_MS = 30 * 24 * 3600_000
export const AGENT_SHARE_MAX_GRANTS_PER_ACCOUNT = 5
export const AGENT_SHARE_LEASE_MS = 180_000
// Upstream pairing-recovery records (#1094): sessionId -> sealed session.
// In the fork they live alongside the accounts table in the same v2 file.
const pairingsSchema = z.record(z.string().uuid(), z.string())
const stateSchemaV2 = z.object({ version: z.literal(2), accounts: z.record(z.string(), accountSchema), pairings: pairingsSchema.optional(), devices: z.record(z.string(), savedDeviceSchema), memberships: z.record(z.string(), savedMembershipSchema).optional(), agentShareInvites: z.record(z.string(), agentShareInviteSchema).optional(), agentShareGrants: z.record(z.string(), agentShareGrantSchema).optional(), tokens: z.record(z.string(), tokenSchema) })
// Upstream single-account files: v1, or v2 once pairing persistence landed
// (#1094). Both migrate into the fork v2 shape on load.
const stateSchemaV1 = z.object({ version: z.union([z.literal(1), z.literal(2)]), account: z.string(), salt: z.string(), verifier: z.string(), pairings: pairingsSchema.optional(), devices: z.record(z.string(), savedDeviceSchema), memberships: z.record(z.string(), savedMembershipSchema).optional(), tokens: z.record(z.string(), tokenSchema) })
export type SavedDevice = z.infer<typeof savedDeviceSchema> & { account: string }
export type SavedMembership = z.infer<typeof savedMembershipSchema>
type SavedToken = z.infer<typeof tokenSchema> & { account: string }
const DAY = 86_400_000
const REFRESH_WINDOW = 30 * DAY
// Legacy rotations kept the exact deadline from the initial grant.
const grantStart = (record: SavedToken) => record.startedAt ?? record.expires - REFRESH_WINDOW
type AccountRecord = z.infer<typeof accountSchema>
export interface AccountInfo { email: string; isAdmin: boolean; createdAt: number; deviceCount: number }
// In-memory state is always normalized (constructor fills any missing
// account fields), so devices/tokens here carry a definite account even
// though the on-disk schema keeps it optional for older files.
export type SavedAgentShareGrant = z.infer<typeof agentShareGrantSchema>
type SavedAgentShareInvite = z.infer<typeof agentShareInviteSchema>
export interface AgentShareGrantView {
  grantId: string; hostDeviceId: string; hostName: string; hostIdentityKey: string
  clientDeviceId: string; clientName: string; createdAt: number; expiresAt: number
}
type StateV2 = { version: 2; accounts: Record<string, AccountRecord>; pairings?: Record<string, string>; devices: Record<string, SavedDevice>; memberships?: Record<string, SavedMembership>; agentShareInvites?: Record<string, SavedAgentShareInvite>; agentShareGrants?: Record<string, SavedAgentShareGrant>; tokens: Record<string, SavedToken> }
type SaveSnapshot = { pairings?: Record<string, string>; devices?: Record<string, SavedDevice>; memberships?: Record<string, SavedMembership>; agentShareInvites?: Record<string, SavedAgentShareInvite>; agentShareGrants?: Record<string, SavedAgentShareGrant>; tokens?: Record<string, SavedToken> }
type SaveOptions = { fromTouchTimer?: boolean }
export type IssuedTokens = { accessToken: string; refreshToken: string; accessTokenExpiresAt: number; refreshTokenExpiresAt: number }

export interface PairingDeviceInput {
  deviceId: string
  name: string
  role: 'host' | 'client'
  platform: string
  identityKey: string
  clientVersion: string | null
  harnessVersion: string | null
}

export interface PairingSideCredentials {
  account: string
  accountKind: 'standard' | 'device_only'
  device: PairingDeviceInput
  inboundOnly: boolean
  pairingRestricted: boolean
  tokens: IssuedTokens
}

export type CompletePairingResult =
  | { ok: true; membershipId: string; hostCredentials: PairingSideCredentials; mobileCredentials: PairingSideCredentials }
  | { ok: false; failureReason: string }

function membershipKey(hostDeviceId: string, clientDeviceId: string): string {
  return `${hostDeviceId}:${clientDeviceId}`
}

// Domain-separated HMACs keyed by the presented bearer, NOT its stored digest.
// The nonce alone cannot recover credentials from a copy of state.json.
function successor(token: string, nonce: string, deviceId: string) {
  const derive = (kind: string) => createHmac('sha256', token)
    .update(JSON.stringify(['ds-harness-remote/refresh/v1', deviceId, nonce, kind])).digest('base64url')
  return { accessToken: derive('access'), refreshToken: derive('refresh') }
}

function verifierFor(password: string, salt: string): string {
  return scryptSync(password, salt, 32).toString('hex')
}

function verifierMatches(password: string, record: AccountRecord): boolean {
  const candidate = verifierFor(password, record.salt)
  if (candidate.length !== record.verifier.length) return false
  return timingSafeEqual(Buffer.from(candidate), Buffer.from(record.verifier))
}

/**
 * Multi-account store (fork divergence from upstream single-account design).
 *
 * State is version 2: an `accounts` table (email -> salt + scrypt verifier +
 * admin flag; passwords are never stored) owns devices and tokens. Every
 * device and token carries the email of its owning account, and every lookup
 * that takes an account refuses cross-account rows as DEVICE_NOT_FOUND so
 * one account can never learn that another account's device exists.
 *
 * Migration: a version 1 file is converted in place on first load. The v1
 * account becomes the first admin account, reusing its salt and verifier
 * verbatim (the password itself is never needed), and every existing device
 * and token is assigned to it. Nothing is revoked and no password changes.
 *
 * The constructor's (account, password) pair is only a bootstrap: it creates
 * the first admin account when the store has no accounts at all. Once
 * accounts exist, the environment values are ignored for login — changing
 * them must never wipe devices or tokens. The bootstrap password does key
 * the sealed pairing-recovery records (upstream #1094): it is the one
 * secret that never reaches state.json, so a leaked state file cannot open
 * them. Rotating it makes old records undecryptable; those are dropped on
 * load (the devices simply re-pair) instead of bricking startup.
 *
 * Persistence (upstream #845, adapted to the v2 multi-account state):
 * durable mutations run serialized through a write queue and persist via a
 * chunked async save; the snapshot a save writes is built before the write
 * and committed to memory only after it succeeds, so a failed write leaves
 * the previous tokens usable both in memory and after restart. Auth is
 * re-validated inside the queue via the `authorize` callbacks callers pass.
 */
export class Store {
  private state: StateV2
  private readonly pairingKey: Buffer
  private writeQueue: Promise<void> = Promise.resolve()
  private touchTimer: ReturnType<typeof setTimeout> | undefined
  private touchDirty = false
  onInvalidate: (id: string) => void = () => {}
  onRevokePair: (hostId: string, clientId: string) => void = () => {}
  onAgentShareRevoke: (grantId: string) => void = () => {}
  onPersistError: (error: unknown) => void = error => {
    const { errorName, errorCode } = redactPersistError(error)
    console.error('Store background save failed:', errorCode ? `${errorName} (${errorCode})` : errorName)
  }
  constructor(private readonly file: string, private readonly bootstrapAccount: string, bootstrapPassword: string, pairingEnabled = true,
    private readonly refreshPolicy: RefreshPolicy = { sliding: false }) {
    // The stored login verifiers must not be sufficient to open recovery records.
    this.pairingKey = scryptSync(bootstrapPassword, JSON.stringify(['dsh-pairing-storage/v1', bootstrapAccount]), 32)
    const raw = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : undefined
    if (raw === undefined) {
      const salt = secret()
      this.state = {
        version: 2,
        accounts: { [bootstrapAccount]: { salt, verifier: verifierFor(bootstrapPassword, salt), isAdmin: true, createdAt: Date.now() } },
        devices: {}, tokens: {},
      }
    } else {
      const v2 = stateSchemaV2.safeParse(raw)
      if (v2.success) {
        this.state = v2.data as unknown as StateV2
      } else {
        const v1 = stateSchemaV1.parse(raw)
        const createdAt = Date.now()
        const devices = Object.fromEntries(Object.entries(v1.devices).map(([id, d]) => {
          const { ownerAccount, ...rest } = d
          return [id, { ...rest, account: d.account ?? ownerAccount ?? v1.account }]
        }))
        this.state = {
          version: 2,
          accounts: { [v1.account]: { salt: v1.salt, verifier: v1.verifier, isAdmin: true, createdAt } },
          devices,
          ...(v1.pairings ? { pairings: v1.pairings } : {}),
          ...(v1.memberships ? { memberships: v1.memberships } : {}),
          // A token belongs to its device's owner, which for upstream
          // pairing rows is a device-only owner, not the v1 account.
          tokens: Object.fromEntries(Object.entries(v1.tokens).map(([key, t]) => [key, { ...t, account: t.account ?? devices[t.deviceId]?.account ?? v1.account }])),
        }
      }
      // Normalize rows that predate the account field (e.g. filler rows in
      // tests): a token belongs to its device's account. Device-only
      // owners (dsh-device:<uuid>) intentionally have no `accounts` row.
      if (Object.keys(this.state.accounts).length === 0) {
        const salt = secret()
        this.state.accounts[bootstrapAccount] = { salt, verifier: verifierFor(bootstrapPassword, salt), isAdmin: true, createdAt: Date.now() }
      }
      for (const d of Object.values(this.state.devices)) {
        if (!d.account) d.account = d.ownerAccount ?? Object.keys(this.state.accounts)[0]!
        delete d.ownerAccount
      }
      for (const t of Object.values(this.state.tokens)) {
        if (!t.account) t.account = this.state.devices[t.deviceId]?.account ?? Object.keys(this.state.accounts)[0]!
      }
    }
    if (!pairingEnabled) delete this.state.pairings
    if (this.state.pairings) {
      // Prune records sealed under another bootstrap secret (see
      // loadPairings) so they do not linger in the file forever.
      const recoverable = new Set(this.loadPairings().map(session => session.sessionId))
      for (const id of Object.keys(this.state.pairings)) {
        if (!recoverable.has(id)) delete this.state.pairings[id]
      }
      if (Object.keys(this.state.pairings).length === 0) delete this.state.pairings
    }
    this.saveSync()
  }
  private saveSync(): void {
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.tmp`
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 })
    renameSync(tmp, this.file)
  }
  private save(snapshot?: SaveSnapshot, options?: SaveOptions): Promise<void> {
    return this.saveAsync(snapshot, options)
  }
  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.writeQueue.then(fn, fn)
    this.writeQueue = run.then(() => undefined, () => undefined)
    return run
  }
  private scheduleTouchFlush(): void {
    if (this.touchTimer) return
    this.touchTimer = setTimeout(() => {
      this.touchTimer = undefined
      if (!this.touchDirty) return
      this.enqueue(async () => {
        if (!this.touchDirty) return
        await this.save(undefined, { fromTouchTimer: true })
      }).catch(error => {
        this.onPersistError(error)
      })
    }, TOUCH_DEBOUNCE_MS)
    this.touchTimer.unref()
  }
  private async saveAsync(snapshot?: SaveSnapshot, options?: SaveOptions): Promise<void> {
    const hadPendingTouch = this.touchDirty
    const hadPendingTimer = this.touchTimer !== undefined
    if (this.touchTimer) {
      clearTimeout(this.touchTimer)
      this.touchTimer = undefined
    }
    this.touchDirty = false
    try {
      const devices = snapshot?.devices ?? this.state.devices
      const memberships = snapshot?.memberships ?? this.state.memberships
      const tokens = snapshot?.tokens ?? this.state.tokens
      const pairings = snapshot?.pairings ?? this.state.pairings
      const agentShareInvites = snapshot?.agentShareInvites ?? this.state.agentShareInvites
      const agentShareGrants = snapshot?.agentShareGrants ?? this.state.agentShareGrants
      const header = JSON.stringify({
        ...(pairings && Object.keys(pairings).length > 0 ? { pairings } : {}),
        version: this.state.version,
        accounts: this.state.accounts,
        devices,
        ...(memberships && Object.keys(memberships).length > 0 ? { memberships } : {}),
        ...(agentShareInvites && Object.keys(agentShareInvites).length > 0 ? { agentShareInvites } : {}),
        ...(agentShareGrants && Object.keys(agentShareGrants).length > 0 ? { agentShareGrants } : {}),
      })
      const tokenKeys = Object.keys(tokens)
      const parts: string[] = [header.slice(0, -1), ',"tokens":{']
      for (let i = 0; i < tokenKeys.length; i += TOKEN_SERIALIZE_CHUNK_SIZE) {
        if (i > 0) await new Promise<void>(resolve => setImmediate(resolve))
        const end = Math.min(i + TOKEN_SERIALIZE_CHUNK_SIZE, tokenKeys.length)
        const chunk: string[] = []
        for (let j = i; j < end; j++) {
          const key = tokenKeys[j]!
          const value = tokens[key]
          if (value === undefined) continue
          chunk.push(`${JSON.stringify(key)}:${JSON.stringify(value)}`)
        }
        if (chunk.length > 0) {
          if (parts.length > 2) parts.push(',')
          parts.push(chunk.join(','))
        }
      }
      parts.push('}}')
      const payload = parts.join('')
      await mkdir(dirname(this.file), { recursive: true, mode: 0o700 })
      const tmp = `${this.file}.tmp`
      await writeFile(tmp, payload, { mode: 0o600 })
      await rename(tmp, this.file)
    } catch (error) {
      if (hadPendingTouch) {
        this.touchDirty = true
        if (hadPendingTimer && !options?.fromTouchTimer) this.scheduleTouchFlush()
      }
      throw error
    }
  }

  // -- accounts -----------------------------------------------------------
  verifyAccount(email: string, password: string): { email: string; isAdmin: boolean } | null {
    const record = this.state.accounts[email.trim()]
    if (!record || !verifierMatches(password, record)) return null
    return { email: email.trim(), isAdmin: record.isAdmin }
  }
  accountExists(email: string): boolean {
    return Object.hasOwn(this.state.accounts, email.trim())
  }
  isAdmin(email: string): boolean {
    return this.state.accounts[email.trim()]?.isAdmin ?? false
  }
  listAccounts(): AccountInfo[] {
    return Object.entries(this.state.accounts).map(([email, record]) => ({
      email, isAdmin: record.isAdmin, createdAt: record.createdAt,
      deviceCount: Object.values(this.state.devices).filter(d => !d.revoked && d.account === email && this.accountKindOf(d) !== 'device_only').length,
    }))
  }
  async createAccount(email: string, password: string, isAdmin = false): Promise<{ email: string; isAdmin: boolean }> {
    return this.enqueue(async () => {
      const key = email.trim()
      if (password.length < 12) throw new ApiError('INVALID_MESSAGE', 400)
      if (key.startsWith('dsh-device:')) throw new ApiError('INVALID_MESSAGE', 400)
      if (Object.hasOwn(this.state.accounts, key)) throw new ApiError('ACCOUNT_EXISTS', 409)
      const salt = secret()
      this.state.accounts[key] = { salt, verifier: verifierFor(password, salt), isAdmin, createdAt: Date.now() }
      await this.save()
      return { email: key, isAdmin }
    })
  }
  async changePassword(email: string, newPassword: string): Promise<void> {
    return this.enqueue(async () => {
      const key = email.trim()
      const record = this.state.accounts[key]
      if (!record) throw new ApiError('ACCOUNT_NOT_FOUND', 404)
      if (newPassword.length < 12) throw new ApiError('INVALID_MESSAGE', 400)
      const salt = secret()
      record.salt = salt
      record.verifier = verifierFor(newPassword, salt)
      await this.save()
    })
  }
  async deleteAccount(email: string, callerEmail: string): Promise<void> {
    return this.enqueue(async () => {
      const key = email.trim()
      if (!Object.hasOwn(this.state.accounts, key)) throw new ApiError('ACCOUNT_NOT_FOUND', 404)
      if (key === callerEmail.trim()) throw new ApiError('ACCOUNT_DELETE_FORBIDDEN', 403)
      const admins = Object.values(this.state.accounts).filter(a => a.isAdmin)
      if (this.state.accounts[key]!.isAdmin && admins.length <= 1) throw new ApiError('LAST_ADMIN', 409)
      // Revoke the account's devices without calling the public invalidate()
      // (it enqueues, which would deadlock inside this queue task): build
      // the candidate state here, persist it, then commit in memory.
      const deviceIds = Object.values(this.state.devices)
        .filter(d => d.account === key).map(d => d.descriptor.deviceId)
      const deviceIdSet = new Set(deviceIds)
      const candidateDevices: Record<string, SavedDevice> = { ...this.state.devices }
      for (const id of deviceIds) {
        const d = candidateDevices[id]
        if (d) candidateDevices[id] = { ...d, revoked: true }
      }
      const candidateTokens: Record<string, SavedToken> = {}
      for (const [k, v] of Object.entries(this.state.tokens)) {
        if (!deviceIdSet.has(v.deviceId) && v.account !== key) candidateTokens[k] = v
      }
      const candidateMemberships: Record<string, SavedMembership> = {}
      for (const [k, edge] of Object.entries(this.state.memberships ?? {})) {
        if (edge.ownerAccount !== key && !deviceIdSet.has(edge.hostDeviceId) && !deviceIdSet.has(edge.clientDeviceId)) {
          candidateMemberships[k] = edge
        }
      }
      const candidatePairings: Record<string, string> = {}
      for (const session of this.loadPairings()) {
        const touchesAccount = deviceIdSet.has(session.host.deviceId)
          || (session.mobile !== null && deviceIdSet.has(session.mobile.deviceId))
          || session.hostCredentials?.account === key
          || session.mobileCredentials?.account === key
        if (!touchesAccount) candidatePairings[session.sessionId] = this.state.pairings![session.sessionId]!
      }
      const candidateInvites: Record<string, SavedAgentShareInvite> = {}
      for (const [k, invite] of Object.entries(this.state.agentShareInvites ?? {})) {
        if (invite.hostAccount !== key && !deviceIdSet.has(invite.hostDeviceId)) candidateInvites[k] = invite
      }
      const candidateGrants: Record<string, SavedAgentShareGrant> = {}
      const droppedGrantIds: string[] = []
      for (const [k, grant] of Object.entries(this.state.agentShareGrants ?? {})) {
        if (grant.hostAccount !== key && grant.clientAccount !== key
          && !deviceIdSet.has(grant.hostDeviceId) && !deviceIdSet.has(grant.clientDeviceId)) {
          candidateGrants[k] = grant
        } else droppedGrantIds.push(grant.grantId)
      }
      await this.save({ pairings: candidatePairings, devices: candidateDevices, memberships: candidateMemberships, agentShareInvites: candidateInvites, agentShareGrants: candidateGrants, tokens: candidateTokens })
      for (const id of deviceIds) {
        const d = this.state.devices[id]
        if (d) d.revoked = true
      }
      this.state.pairings = candidatePairings
      this.state.memberships = candidateMemberships
      this.state.agentShareInvites = candidateInvites
      this.state.agentShareGrants = candidateGrants
      this.state.tokens = candidateTokens
      for (const grantId of droppedGrantIds) this.onAgentShareRevoke(grantId)
      delete this.state.accounts[key]
      // The account row itself was removed after the save above, so persist
      // once more to make the deletion durable.
      await this.save()
      for (const id of deviceIds) this.onInvalidate(id)
    })
  }

  private sealPairing(session: PairingSession): string {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.pairingKey, iv)
    cipher.setAAD(Buffer.from(session.sessionId))
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(session)), cipher.final()])
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
  }

  loadPairings(): PairingSession[] {
    const sessions: PairingSession[] = []
    for (const [id, value] of Object.entries(this.state.pairings ?? {})) {
      let plaintext: Buffer | undefined
      try {
        const data = Buffer.from(value, 'base64url')
        const decipher = createDecipheriv('aes-256-gcm', this.pairingKey, data.subarray(0, 12))
        decipher.setAAD(Buffer.from(id))
        decipher.setAuthTag(data.subarray(12, 28))
        plaintext = Buffer.concat([decipher.update(data.subarray(28)), decipher.final()])
        const session = JSON.parse(plaintext.toString()) as PairingSession
        if (session.sessionId !== id) throw new Error('Invalid pairing record')
        sessions.push(session)
      } catch {
        // Sealed under a different bootstrap secret (env rotation, or an
        // upstream single-account file migrated in): the record can never
        // be recovered, so drop it and let the devices re-pair rather
        // than fail startup. It grants nothing on its own — completion
        // revalidates both devices in the write queue.
      } finally {
        plaintext?.fill(0)
      }
    }
    return sessions
  }

  async savePairings(updates: PairingSession[], removed: string[] = []): Promise<void> {
    await this.enqueue(async () => {
      const pairings = { ...this.state.pairings }
      for (const id of removed) delete pairings[id]
      for (const session of updates) pairings[session.sessionId] = this.sealPairing(session)
      await this.save({ pairings })
      this.state.pairings = pairings
    })
  }

  canRecoverPairing(credentials: PairingSideCredentials): boolean {
    // Fork: any standard account in the table may recover its own pairing;
    // device-only owners and deleted accounts may not.
    if (credentials.accountKind !== 'standard' || !Object.hasOwn(this.state.accounts, credentials.account)) return false
    const token = this.state.tokens[hash(credentials.tokens.refreshToken)]
    return token?.kind === 'refresh' && token.deviceId === credentials.device.deviceId
      && token.account === credentials.account && !token.used && token.expires > Date.now()
  }

  // -- devices ------------------------------------------------------------
  get(id: string, account?: string): SavedDevice {
    const d = Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
    if (!d) throw new ApiError('DEVICE_NOT_FOUND', 404)
    // Cross-account rows are reported as not found: existence must not leak.
    if (account !== undefined && d.account !== account) throw new ApiError('DEVICE_NOT_FOUND', 404)
    if (d.revoked) throw new ApiError('DEVICE_REVOKED', 403)
    // Upstream #1097: device-only identities minted by unauthenticated
    // pairing before the fix are frozen — retained so their identity keys
    // cannot be reused, but they no longer authenticate to this instance.
    if (this.accountKindOf(d) === 'device_only') throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
    return d as SavedDevice
  }
  list(account?: string): SavedDevice[] {
    return (Object.values(this.state.devices) as SavedDevice[])
      .filter(d => !d.revoked && this.accountKindOf(d) !== 'device_only' && (account === undefined || d.account === account))
  }
  getRaw(id: string): SavedDevice | undefined {
    return Object.hasOwn(this.state.devices, id) ? this.state.devices[id] : undefined
  }
  private hasOtherDeviceWithKey(deviceId: string, identityKey: string): boolean {
    return Object.values(this.state.devices).some(d => d.descriptor.deviceId !== deviceId && d.descriptor.identityKey === identityKey)
  }
  ownerOf(d: SavedDevice): string { return d.account }
  accountKindOf(d: SavedDevice): 'standard' | 'device_only' {
    return d.accountKind ?? (d.account.startsWith('dsh-device:') ? 'device_only' : 'standard')
  }
  isPairingRestricted(d: SavedDevice): boolean { return d.pairingRestricted === true }
  isInboundOnly(d: SavedDevice): boolean { return d.inboundOnly === true }
  listForAccount(account: string): SavedDevice[] {
    return this.list(account)
  }
  membershipFor(sourceId: string, targetId: string): { membershipId: string; authorizedAt: number } | undefined {
    const source = this.getRaw(sourceId)
    const target = this.getRaw(targetId)
    if (!source || !target || source.revoked || target.revoked) return undefined
    if (source.descriptor.role === target.descriptor.role) return undefined
    if (this.accountKindOf(source) === 'device_only' || this.accountKindOf(target) === 'device_only') return undefined
    const owner = this.ownerOf(source)
    if (owner !== this.ownerOf(target)) return undefined
    const hostId = source.descriptor.role === 'host' ? sourceId : targetId
    const clientId = source.descriptor.role === 'client' ? sourceId : targetId
    const key = membershipKey(hostId, clientId)
    const edge = this.state.memberships && Object.hasOwn(this.state.memberships, key)
      ? this.state.memberships[key]
      : undefined
    if (edge?.revoked) return undefined
    if (edge && !edge.revoked && edge.ownerAccount === owner) {
      return { membershipId: edge.membershipId, authorizedAt: edge.authorizedAt }
    }
    if (!this.isPairingRestricted(source) && !this.isPairingRestricted(target) && this.accountKindOf(source) === 'standard' && this.accountKindOf(target) === 'standard') {
      return { membershipId: `account:${hash(JSON.stringify([owner, hostId, clientId]))}`, authorizedAt: 0 }
    }
    return undefined
  }
  listVisibleHosts(clientId: string): Array<{ device: SavedDevice; membershipId: string }> {
    const client = this.get(clientId)
    if (client.descriptor.role !== 'client') throw new ApiError('MEMBERSHIP_REQUIRED', 403)
    const out: Array<{ device: SavedDevice; membershipId: string }> = []
    for (const d of this.list(client.account)) {
      if (d.descriptor.role !== 'host') continue
      const membership = this.membershipFor(clientId, d.descriptor.deviceId)
      if (membership) out.push({ device: d, membershipId: membership.membershipId })
    }
    return out
  }
  listMemberships(deviceId: string, limit = 50, cursor?: string): {
    items: Array<{ membershipId: string; authorizedAt: number; peer: PairingDeviceInput }>
    nextCursor: string | null
  } {
    const source = this.get(deviceId)
    const all: Array<{ membershipId: string; authorizedAt: number; peer: PairingDeviceInput }> = []
    for (const d of this.list(source.account)) {
      if (d.descriptor.deviceId === deviceId || d.descriptor.role === source.descriptor.role) continue
      const membership = this.membershipFor(deviceId, d.descriptor.deviceId)
      if (!membership) continue
      all.push({
        membershipId: membership.membershipId,
        authorizedAt: membership.authorizedAt,
        peer: {
          deviceId: d.descriptor.deviceId,
          name: d.descriptor.name,
          role: d.descriptor.role,
          platform: d.descriptor.platform,
          identityKey: d.descriptor.identityKey,
          clientVersion: d.descriptor.clientVersion ?? null,
          harnessVersion: d.descriptor.role === 'host' ? (d.descriptor.harnessVersion ?? null) : null,
        },
      })
    }
    all.sort((a, b) => a.membershipId < b.membershipId ? -1 : a.membershipId > b.membershipId ? 1 : 0)
    const filtered = cursor ? all.filter(item => item.membershipId > cursor) : all
    const items = filtered.slice(0, limit)
    const nextCursor = filtered.length > limit ? items.at(-1)!.membershipId : null
    return { items, nextCursor }
  }
  async revokeMembership(deviceId: string, peerDeviceId: string, options?: { authorize?: () => void }): Promise<void> {
    await this.enqueue(async () => {
      options?.authorize?.()
      const source = this.get(deviceId)
      const target = this.getRaw(peerDeviceId)
      if (!target || target.revoked) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const existing = this.membershipFor(deviceId, peerDeviceId)
      if (!existing) throw new ApiError('MEMBERSHIP_REQUIRED', 403)
      const hostId = source.descriptor.role === 'host' ? deviceId : peerDeviceId
      const clientId = source.descriptor.role === 'client' ? deviceId : peerDeviceId
      const key = membershipKey(hostId, clientId)
      const candidateMemberships: Record<string, SavedMembership> = {
        ...(this.state.memberships ?? {}),
        [key]: {
          membershipId: existing.membershipId,
          hostDeviceId: hostId,
          clientDeviceId: clientId,
          ownerAccount: this.ownerOf(source),
          authorizedAt: existing.authorizedAt,
          revoked: true,
        },
      }
      await this.save({ memberships: candidateMemberships })
      this.state.memberships = candidateMemberships
      this.onRevokePair(hostId, clientId)
    })
  }

  // -- cross-account Agent Share (fork) -----------------------------------
  private agentShareDeviceOk(d: SavedDevice | undefined, role: 'host' | 'client'): d is SavedDevice {
    return d !== undefined && !d.revoked && d.descriptor.role === role
      && this.accountKindOf(d) === 'standard' && !this.isPairingRestricted(d)
      && Object.hasOwn(this.state.accounts, d.account)
  }
  private pruneAgentShares(now: number, invites: Record<string, SavedAgentShareInvite>, grants: Record<string, SavedAgentShareGrant>): void {
    for (const [k, invite] of Object.entries(invites)) if (invite.expiresAt <= now) delete invites[k]
    for (const [k, grant] of Object.entries(grants)) if (grant.expiresAt <= now) delete grants[k]
  }
  private agentShareView(grant: SavedAgentShareGrant): AgentShareGrantView | undefined {
    const host = this.getRaw(grant.hostDeviceId)
    const client = this.getRaw(grant.clientDeviceId)
    if (!this.agentShareDeviceOk(host, 'host') || !this.agentShareDeviceOk(client, 'client')) return undefined
    if (host.account !== grant.hostAccount || client.account !== grant.clientAccount) return undefined
    return {
      grantId: grant.grantId,
      hostDeviceId: grant.hostDeviceId, hostName: host.descriptor.name, hostIdentityKey: host.descriptor.identityKey,
      clientDeviceId: grant.clientDeviceId, clientName: client.descriptor.name,
      createdAt: grant.createdAt, expiresAt: grant.expiresAt,
    }
  }
  /** Active grant for exactly this client+host pair, or undefined. */
  agentShareGrantFor(grantId: string, clientDeviceId: string, hostDeviceId: string): SavedAgentShareGrant | undefined {
    const grant = Object.hasOwn(this.state.agentShareGrants ?? {}, grantId) ? this.state.agentShareGrants![grantId] : undefined
    if (!grant || grant.expiresAt <= Date.now()) return undefined
    if (grant.clientDeviceId !== clientDeviceId || grant.hostDeviceId !== hostDeviceId) return undefined
    return this.agentShareView(grant) ? grant : undefined
  }
  async createAgentShareInvite(hostDeviceId: string, authorize: () => SavedDevice): Promise<{ code: string; expiresAt: number }> {
    return this.enqueue(async () => {
      const host = authorize()
      if (host.descriptor.deviceId !== hostDeviceId || !this.agentShareDeviceOk(host, 'host')) {
        throw new ApiError('AGENT_SHARE_FORBIDDEN', 403)
      }
      const now = Date.now()
      const invites = { ...(this.state.agentShareInvites ?? {}) }
      const grants = { ...(this.state.agentShareGrants ?? {}) }
      this.pruneAgentShares(now, invites, grants)
      const code = secret()
      const expiresAt = now + AGENT_SHARE_INVITE_TTL_MS
      invites[hash(code)] = { hostDeviceId, hostAccount: host.account, createdAt: now, expiresAt }
      await this.save({ agentShareInvites: invites, agentShareGrants: grants })
      this.state.agentShareInvites = invites
      this.state.agentShareGrants = grants
      return { code, expiresAt }
    })
  }
  async acceptAgentShareInvite(code: string, clientDeviceId: string, authorize: () => SavedDevice): Promise<AgentShareGrantView> {
    return this.enqueue(async () => {
      const client = authorize()
      if (client.descriptor.deviceId !== clientDeviceId || !this.agentShareDeviceOk(client, 'client')) {
        throw new ApiError('AGENT_SHARE_FORBIDDEN', 403)
      }
      const now = Date.now()
      const invites = { ...(this.state.agentShareInvites ?? {}) }
      const grants = { ...(this.state.agentShareGrants ?? {}) }
      this.pruneAgentShares(now, invites, grants)
      const invite = invites[hash(code)]
      // Uniform denial: unknown, expired and consumed codes look identical.
      if (!invite) throw new ApiError('AGENT_SHARE_FORBIDDEN', 403)
      const host = this.getRaw(invite.hostDeviceId)
      if (!this.agentShareDeviceOk(host, 'host') || host.account !== invite.hostAccount
        || host.account === client.account) {
        throw new ApiError('AGENT_SHARE_FORBIDDEN', 403)
      }
      const activeForAccount = Object.values(grants).filter(g => g.hostAccount === host.account).length
      if (activeForAccount >= AGENT_SHARE_MAX_GRANTS_PER_ACCOUNT) throw new ApiError('AGENT_SHARE_LIMIT', 409)
      const grant: SavedAgentShareGrant = {
        grantId: randomUUID(),
        hostDeviceId: host.descriptor.deviceId, hostAccount: host.account,
        clientDeviceId: client.descriptor.deviceId, clientAccount: client.account,
        createdAt: now, expiresAt: now + AGENT_SHARE_GRANT_TTL_MS,
      }
      delete invites[hash(code)]
      grants[grant.grantId] = grant
      await this.save({ agentShareInvites: invites, agentShareGrants: grants })
      this.state.agentShareInvites = invites
      this.state.agentShareGrants = grants
      return this.agentShareView(grant)!
    })
  }
  listAgentShares(device: SavedDevice, kind: 'received' | 'created'): AgentShareGrantView[] {
    const now = Date.now()
    return Object.values(this.state.agentShareGrants ?? {})
      .filter(g => g.expiresAt > now && (kind === 'received'
        ? g.clientDeviceId === device.descriptor.deviceId
        : g.hostDeviceId === device.descriptor.deviceId))
      .map(g => this.agentShareView(g))
      .filter((v): v is AgentShareGrantView => v !== undefined)
      .sort((a, b) => a.createdAt - b.createdAt)
  }
  async revokeAgentShare(grantId: string, account: string): Promise<void> {
    await this.enqueue(async () => {
      const grants = { ...(this.state.agentShareGrants ?? {}) }
      const grant = grants[grantId]
      // Only the sharing account may revoke; others see not-found.
      if (!grant || grant.hostAccount !== account) throw new ApiError('AGENT_SHARE_FORBIDDEN', 403)
      delete grants[grantId]
      await this.save({ agentShareGrants: grants })
      this.state.agentShareGrants = grants
      this.onAgentShareRevoke(grantId)
    })
  }

  pairingDeviceFailure(input: PairingDeviceInput) {
    const existing = this.getRaw(input.deviceId)
    if (this.hasOtherDeviceWithKey(input.deviceId, input.identityKey)) return 'PAIRING_DEVICE_CONFLICT'
    if (!existing) return undefined
    if (existing.revoked || existing.descriptor.role !== input.role || existing.descriptor.identityKey !== input.identityKey) {
      return 'PAIRING_DEVICE_CONFLICT'
    }
    // Device-only rows from before #1097 stay frozen: they cannot pair
    // into a standard account or be transferred by pairing.
    if (this.accountKindOf(existing) === 'device_only') return 'PAIRING_ACCOUNT_CONFLICT'
    // A standard row whose account no longer exists (deleted account,
    // hand-edited state) cannot anchor a pairing into that account.
    if (!Object.hasOwn(this.state.accounts, existing.account)) return 'PAIRING_ACCOUNT_CONFLICT'
    return undefined
  }

  pairingFailure(host: PairingDeviceInput, mobile: PairingDeviceInput) {
    if (host.role !== 'host' || mobile.role !== 'client'
      || host.deviceId === mobile.deviceId || host.identityKey === mobile.identityKey) {
      return 'PAIRING_DEVICE_CONFLICT'
    }
    const conflict = this.pairingDeviceFailure(host) ?? this.pairingDeviceFailure(mobile)
    if (conflict) return conflict
    const existingHost = this.getRaw(host.deviceId)
    const existingMobile = this.getRaw(mobile.deviceId)
    // Upstream #1097, adapted: at least one side must already be registered
    // to a standard account. Two brand-new devices no longer mint a
    // device-only owner on a self-hosted instance.
    if (!existingHost && !existingMobile) return 'PAIRING_REQUIRED'
    // Fork isolation: two sides owned by different standard accounts can
    // never merge or transfer by pairing.
    if (existingHost && existingMobile && this.ownerOf(existingHost) !== this.ownerOf(existingMobile)) {
      return 'PAIRING_ACCOUNT_CONFLICT'
    }
    return undefined
  }

  async completePairing(session: PairingSession): Promise<CompletePairingResult> {
    return this.enqueue(async () => {
      if (session.state !== 'approved' || !session.mobile || Date.now() >= session.expiresAt) {
        throw new ApiError('PAIRING_CLOSED', 409)
      }
      const { host: hostInput, mobile: mobileInput } = session
      // Revalidate in the write queue, including approvals resumed after upgrade.
      const failureReason = this.pairingFailure(hostInput, mobileInput)
      if (failureReason) return { ok: false, failureReason }
      const existingHost = this.getRaw(hostInput.deviceId)
      const existingMobile = this.getRaw(mobileInput.deviceId)
      // The already-registered side's account owns the pair; the new side
      // joins it pairing-restricted. pairingFailure guarantees at least
      // one existing standard-account side.
      const ownerAccount = this.ownerOf((existingHost ?? existingMobile)!)
      const accountKind = 'standard' as const

      const newCount = (existingHost ? 0 : 1) + (existingMobile ? 0 : 1)
      // Fork: the 256-device cap is per owning account, as in register().
      if (this.list(ownerAccount).length + newCount > 256) {
        return { ok: false, failureReason: 'HOST_DEVICE_LIMIT_REACHED' }
      }

      const now = Date.now()
      const hostDevice: SavedDevice = existingHost
        ? { ...existingHost }
        : {
            descriptor: {
              deviceId: hostInput.deviceId,
              name: hostInput.name,
              role: 'host',
              platform: hostInput.platform,
              identityKey: hostInput.identityKey,
              clientVersion: hostInput.clientVersion ?? 'unknown',
              ...(hostInput.harnessVersion ? { harnessVersion: hostInput.harnessVersion } : {}),
            },
            revoked: false,
            lastSeenAt: 0,
            account: ownerAccount,
            accountKind,
            pairingRestricted: true,
            inboundOnly: true,
          }
      const mobileDevice: SavedDevice = existingMobile
        ? { ...existingMobile }
        : {
            descriptor: {
              deviceId: mobileInput.deviceId,
              name: mobileInput.name,
              role: 'client',
              platform: mobileInput.platform,
              identityKey: mobileInput.identityKey,
              clientVersion: mobileInput.clientVersion ?? 'unknown',
            },
            revoked: false,
            lastSeenAt: 0,
            account: ownerAccount,
            accountKind,
            pairingRestricted: true,
            inboundOnly: false,
          }

      const candidateDevices: Record<string, SavedDevice> = {
        ...this.state.devices,
        [hostInput.deviceId]: hostDevice,
        [mobileInput.deviceId]: mobileDevice,
      }
      const key = membershipKey(hostInput.deviceId, mobileInput.deviceId)
      const prevEdge = this.state.memberships && Object.hasOwn(this.state.memberships, key)
        ? this.state.memberships[key]
        : undefined
      const candidateMemberships: Record<string, SavedMembership> = {
        ...(this.state.memberships ?? {}),
        [key]: {
          membershipId: prevEdge && !prevEdge.revoked && prevEdge.ownerAccount === ownerAccount ? prevEdge.membershipId : randomUUID(),
          hostDeviceId: hostInput.deviceId,
          clientDeviceId: mobileInput.deviceId,
          ownerAccount,
          authorizedAt: now,
          revoked: false,
        },
      }
      const hostPrep = this.prepareIssue(hostInput.deviceId, ownerAccount, undefined, undefined, this.state.tokens)
      const mobilePrep = this.prepareIssue(mobileInput.deviceId, ownerAccount, undefined, undefined, hostPrep.tokens)
      const credentials = {
        membershipId: candidateMemberships[key]!.membershipId,
        hostCredentials: {
          account: ownerAccount,
          accountKind,
          device: hostInput,
          inboundOnly: this.isInboundOnly(hostDevice),
          pairingRestricted: this.isPairingRestricted(hostDevice),
          tokens: hostPrep.issued,
        },
        mobileCredentials: {
          account: ownerAccount,
          accountKind,
          device: mobileInput,
          inboundOnly: this.isInboundOnly(mobileDevice),
          pairingRestricted: this.isPairingRestricted(mobileDevice),
          tokens: mobilePrep.issued,
        },
      }
      const pairings = {
        ...this.state.pairings,
        [session.sessionId]: this.sealPairing({ ...session, state: 'completed', ...credentials }),
      }
      // Publish both sides' recovery results in the same rename as the grant.
      await this.save({ pairings, devices: candidateDevices, memberships: candidateMemberships, tokens: mobilePrep.tokens })
      this.state.devices[hostInput.deviceId] = hostDevice
      this.state.devices[mobileInput.deviceId] = mobileDevice
      this.state.memberships = candidateMemberships
      this.state.tokens = mobilePrep.tokens

      this.state.pairings = pairings
      return { ok: true, ...credentials }
    })
  }
  /** Only replace credentials. The CLI's descriptor may predate a rename or Host upgrade. */
  async reauthorize(descriptor: AccountDeviceDescriptor, account: string, authorize: () => void): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      authorize()
      const { deviceId, identityKey, role } = descriptor
      // Fork: cross-account devices report DEVICE_NOT_FOUND, and the
      // replacement tokens are issued to the owning account only.
      const current = this.get(deviceId, account)
      if (this.isPairingRestricted(current) || this.isInboundOnly(current) || this.accountKindOf(current) === 'device_only') throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      if (current.descriptor.identityKey !== identityKey || current.descriptor.role !== role
        || this.hasOtherDeviceWithKey(deviceId, identityKey)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
      const { tokens, issued } = this.prepareIssue(deviceId, account, undefined, deviceId)
      await this.save({ tokens })
      this.state.tokens = tokens
      this.onInvalidate(deviceId)
      return issued
    })
  }
  // Fork signature keeps the owning account as 2nd arg; upstream #835's
  // allowExisting option is the 3rd arg. Cross-device identityKey reuse is
  // scoped to the same account (upstream checks globally, which would leak
  // another account's key existence across accounts). #845 made this async
  // and serialized: auth is re-validated inside the queue via `authorize`.
  // Upstream #1091: pairing-restricted / device-only devices cannot
  // re-register through the generic path (checked in the body below).
  async register(descriptor: AccountDeviceDescriptor, account?: string, options?: { allowExisting?: boolean; authorize?: () => void }): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      options?.authorize?.()
      const owner = account ?? this.bootstrapAccount
      const allowExisting = options?.allowExisting ?? true
      const old = Object.hasOwn(this.state.devices, descriptor.deviceId) ? this.state.devices[descriptor.deviceId] : undefined
      if (old?.revoked) throw new ApiError('DEVICE_REVOKED', 403)
      if (old && (this.isPairingRestricted(old) || this.accountKindOf(old) === 'device_only')) {
        throw new ApiError('DEVICE_SCOPE_REQUIRED', 403)
      }
      if (old && !allowExisting) throw new ApiError('INVALID_MESSAGE', 409)
      if (old && (old.account !== owner || old.descriptor.identityKey !== descriptor.identityKey || old.descriptor.role !== descriptor.role)) throw new ApiError('PEER_IDENTITY_MISMATCH', 409)
      if (Object.values(this.state.devices).some(d => d.account === owner && d.descriptor.deviceId !== descriptor.deviceId && d.descriptor.identityKey === descriptor.identityKey)) {
        throw new ApiError(allowExisting ? 'PEER_IDENTITY_MISMATCH' : 'INVALID_MESSAGE', 409)
      }
      if (!old && this.list(owner).length >= 256) throw new ApiError('RATE_LIMITED', 429)
      const oldLastSeenAt = old?.lastSeenAt ?? 0
      const oldClientVersion = old?.descriptor.clientVersion
      const oldHarnessVersion = old?.descriptor.role === 'host' ? old.descriptor.harnessVersion : undefined
      const candidateDevice: SavedDevice = { descriptor: { ...descriptor }, revoked: false, lastSeenAt: oldLastSeenAt, account: owner }
      const candidateDevices: Record<string, SavedDevice> = { ...this.state.devices, [descriptor.deviceId]: candidateDevice }
      // A login refreshes credentials only. Keep revoked edges until explicit re-pairing.
      const { tokens: candidateTokens, issued } = this.prepareIssue(
        descriptor.deviceId,
        owner,
        undefined,
        old ? descriptor.deviceId : undefined,
      )
      await this.save({
        devices: candidateDevices,
        tokens: candidateTokens,
      })
      const committedDescriptor: AccountDeviceDescriptor = { ...descriptor }
      let committedLastSeenAt = oldLastSeenAt
      if (old) {
        committedLastSeenAt = Math.max(oldLastSeenAt, old.lastSeenAt)
        if (old.descriptor.clientVersion !== oldClientVersion) {
          committedDescriptor.clientVersion = old.descriptor.clientVersion
        }
        if (old.descriptor.role === 'host' && committedDescriptor.role === 'host' && old.descriptor.harnessVersion !== oldHarnessVersion) {
          committedDescriptor.harnessVersion = old.descriptor.harnessVersion
        }
      }
      this.state.devices[descriptor.deviceId] = {
        descriptor: committedDescriptor,
        revoked: false,
        lastSeenAt: committedLastSeenAt,
        account: owner,
      }
      this.state.tokens = candidateTokens
      if (old) this.onInvalidate(descriptor.deviceId)
      return issued
    })
  }
  private prepareIssue(
    deviceId: string,
    account: string,
    previous?: { token: string; record: SavedToken },
    excludeDeviceId?: string,
    sourceTokens: Record<string, SavedToken> = this.state.tokens,
  ): { tokens: Record<string, SavedToken>; issued: IssuedTokens } {
    const now = Date.now()
    const startedAt = previous ? grantStart(previous.record) : now
    const { sliding, maxLifetimeDays } = this.refreshPolicy
    const deadline = previous && !sliding ? previous.record.expires : now + REFRESH_WINDOW
    const refreshTokenExpiresAt = maxLifetimeDays === undefined
      ? deadline : Math.min(deadline, startedAt + maxLifetimeDays * DAY)
    if (refreshTokenExpiresAt <= now) throw new ApiError('TOKEN_EXPIRED', 401)
    const tokens: Record<string, SavedToken> = {}
    let tokenCount = 0
    const spent: string[] = []
    let otherLiveChain = false
    for (const key in sourceTokens) {
      if (!Object.hasOwn(sourceTokens, key)) continue
      const value = sourceTokens[key]!
      if (value.expires <= now) continue
      if (excludeDeviceId && value.deviceId === excludeDeviceId) continue
      if (previous && value.kind === 'refresh' && value.deviceId === deviceId && value.account === account && grantStart(value) === startedAt) {
        if (value.used) spent.push(key)
        else if (value !== previous.record) otherLiveChain = true
      }
      tokens[key] = value
      tokenCount++
    }
    // Once the sole live refresh rotates, none of its ancestors can recover
    // again. Legacy stores may have multiple chains with the same start time.
    // Compact only this candidate snapshot, before checking the global cap.
    if (!otherLiveChain && spent.length > 0) {
      // Keep one rejection-only digest for the prior generation's expiry error.
      const rejected = spent.pop()!
      tokens[rejected] = { kind: 'refresh', deviceId, account, startedAt, expires: tokens[rejected]!.expires, used: true }
      for (const key of spent) delete tokens[key]
      tokenCount -= spent.length
    }
    if (tokenCount + 2 > 16384) throw new ApiError('RATE_LIMITED', 429)
    const accessTokenExpiresAt = now + 60 * 60_000
    const nonce = secret()
    const { accessToken, refreshToken } = previous
      ? successor(previous.token, nonce, deviceId)
      : { accessToken: secret(), refreshToken: secret() }
    if (previous) tokens[hash(previous.token)] = {
      ...previous.record, account, used: true, recovery: { nonce, refreshExpires: refreshTokenExpiresAt, accessExpires: accessTokenExpiresAt },
    }
    tokens[hash(accessToken)] = { kind: 'access', deviceId, account, expires: accessTokenExpiresAt, used: false }
    tokens[hash(refreshToken)] = { kind: 'refresh', deviceId, account, startedAt, expires: refreshTokenExpiresAt, used: false }
    return { tokens, issued: { accessToken, refreshToken, accessTokenExpiresAt, refreshTokenExpiresAt } }
  }
  authenticate(token: string): SavedDevice {
    const record = this.state.tokens[hash(token)]
    if (!record || record.kind !== 'access') throw new ApiError('AUTH_INVALID', 401)
    if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
    const device = this.get(record.deviceId)
    if (record.account !== device.account) throw new ApiError('AUTH_INVALID', 401)
    return device
  }
  async refresh(deviceId: string, token: string): Promise<IssuedTokens> {
    return this.enqueue(async () => {
      const device = this.get(deviceId)
      const record = this.state.tokens[hash(token)]
      if (!record || record.kind !== 'refresh' || record.deviceId !== deviceId || record.account !== device.account) throw new ApiError('AUTH_INVALID', 401)
      if (record.expires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
      if (!record.used) {
        const { tokens: candidateTokens, issued } = this.prepareIssue(deviceId, device.account, { token, record })
        // Commit consumption, recovery metadata and the successor together. A failed
        // write must leave the previous token usable both in memory and after restart.
        await this.save({ tokens: candidateTokens })
        this.state.tokens = candidateTokens
        return issued
      }
      // Legacy consumed tokens have no recovery record. Reject them without
      // invalidating credentials that may already be in use by this device.
      if (!record.recovery) throw new ApiError('AUTH_INVALID', 401)
      // A tighter lifetime cap can expire the successor first. Its stored
      // deadline remains authoritative even after the successor is pruned.
      const refreshExpires = record.recovery.refreshExpires ?? record.expires
      if (refreshExpires <= Date.now()) throw new ApiError('TOKEN_EXPIRED', 401)
      const pair = successor(token, record.recovery.nonce, deviceId)
      const next = this.state.tokens[hash(pair.refreshToken)]
      if (!next || next.kind !== 'refresh' || next.deviceId !== deviceId || next.account !== device.account || next.expires !== refreshExpires || grantStart(next) !== grantStart(record)) {
        throw new ApiError('INTERNAL_ERROR', 503)
      }
      if (next.used) throw new ApiError('AUTH_INVALID', 401)
      const access = this.state.tokens[hash(pair.accessToken)]
      if (access ? access.kind !== 'access' || access.deviceId !== deviceId || access.account !== device.account || access.expires !== record.recovery.accessExpires
        : record.recovery.accessExpires > Date.now()) throw new ApiError('INTERNAL_ERROR', 503)
      // Return the original expiry, including an expired access bearer. The
      // recovered, still-valid refresh token can then rotate normally.
      return { ...pair, accessTokenExpiresAt: record.recovery.accessExpires, refreshTokenExpiresAt: next.expires }
    })
  }
  async invalidate(deviceId: string, account?: string): Promise<void> {
    await this.enqueue(async () => {
      const candidateTokens: Record<string, SavedToken> = {}
      for (const key in this.state.tokens) {
        if (!Object.hasOwn(this.state.tokens, key)) continue
        const value = this.state.tokens[key]!
        if (value.deviceId !== deviceId) candidateTokens[key] = value
        else if (account !== undefined && value.account !== account) candidateTokens[key] = value
      }
      await this.save({ tokens: candidateTokens })
      this.state.tokens = candidateTokens
      this.onInvalidate(deviceId)
    })
  }
  async revoke(id: string, account?: string, options?: { authorize?: () => void }): Promise<void> {
    await this.enqueue(async () => {
      options?.authorize?.()
      const device = this.get(id, account)
      const candidateDevices: Record<string, SavedDevice> = { ...this.state.devices, [id]: { ...device, revoked: true } }
      const candidateTokens: Record<string, SavedToken> = {}
      for (const key in this.state.tokens) {
        if (!Object.hasOwn(this.state.tokens, key)) continue
        const value = this.state.tokens[key]!
        if (value.deviceId !== id) candidateTokens[key] = value
      }
      await this.save({ devices: candidateDevices, tokens: candidateTokens })
      device.revoked = true
      this.state.tokens = candidateTokens
      this.onInvalidate(id)
    })
  }
  async rename(id: string, name: string, account?: string, options?: { authorize?: () => void }): Promise<SavedDevice> {
    return this.enqueue(async () => {
      options?.authorize?.()
      const device = this.get(id, account)
      const descriptor = { ...device.descriptor, name }
      if (!accountDeviceDescriptorSchema.safeParse(descriptor).success) {
        throw new ApiError('INVALID_MESSAGE')
      }
      const candidateDevices: Record<string, SavedDevice> = {
        ...this.state.devices,
        [id]: { ...device, descriptor },
      }
      await this.save({ devices: candidateDevices })
      device.descriptor.name = name
      return { ...device, descriptor: { ...device.descriptor } }
    })
  }
  touch(id: string, account?: string, clientVersion?: string, harnessVersion?: string): void {
    const d = this.get(id, account)
    d.lastSeenAt = Date.now()
    if (clientVersion) d.descriptor.clientVersion = clientVersion.slice(0, 64)
    if (d.descriptor.role === 'host' && harnessVersion) d.descriptor.harnessVersion = harnessVersion.slice(0, 64)
    this.touchDirty = true
    this.scheduleTouchFlush()
  }
  async flush(): Promise<void> {
    while (true) {
      await this.writeQueue
      if (this.touchTimer) {
        clearTimeout(this.touchTimer)
        this.touchTimer = undefined
      }
      if (!this.touchDirty) return
      await this.enqueue(async () => {
        if (!this.touchDirty) return
        await this.save()
      })
    }
  }
}
