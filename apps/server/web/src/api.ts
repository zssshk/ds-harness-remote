export interface Account { account: string; isAdmin: boolean; profile?: { displayName: string } }
export interface ManagedAccount { email: string; isAdmin: boolean; createdAt: number; deviceCount: number }
export interface ManagedAccountList { items: ManagedAccount[] }
export interface Device {
  deviceId: string; name: string; role: 'host' | 'client'; platform: string;
  clientVersion: string; harnessVersion?: string; online: boolean; lastSeenAt?: number;
}
export interface DeviceList { items: Device[]; serverUrl: string; transport: string }
export class RequestError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}
export async function api<T>(path: string, body?: unknown, method?: 'GET' | 'POST' | 'DELETE'): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method: method ?? (body === undefined ? 'GET' : 'POST'),
      credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(10000),
    })
  } catch { throw new RequestError('连接失败，请重试。', 0) }
  const data = await response.json()
  if (!response.ok) {
    const messages: Record<string, string> = { AUTH_INVALID: '账号或密码错误，请重试。', ACCOUNT_AUTH_REQUIRED: '登录已过期，请重新登录。', RATE_LIMITED: '请求频繁，请稍后重试。', DEVICE_NOT_FOUND: '设备不存在，请刷新后重试。', DEVICE_REVOKED: '该设备已被撤销，请重新登录。', MEMBERSHIP_REQUIRED: '需要管理员权限。', ACCOUNT_EXISTS: '该账号已存在。', ACCOUNT_NOT_FOUND: '账号不存在，请刷新后重试。', ACCOUNT_DELETE_FORBIDDEN: '不能删除自己的账号。', LAST_ADMIN: '不能删除最后一个管理员账号。', INVALID_MESSAGE: '输入有误，请检查邮箱与密码（密码至少 12 位）。' }
    throw new RequestError(messages[data.error?.code] ?? '请求失败，请稍后重试。', response.status)
  }
  return data as T
}
