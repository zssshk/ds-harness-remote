// Admin-only account management (multi-account fork; upstream has none).
// Uses the existing admin API: list / create / delete accounts and reset
// passwords. There is no self-service registration: only an admin can
// create accounts, and this page is only reachable by an admin session.
import { Alert, Button, Card, Checkbox, Form, Input, Layout, Popconfirm, Space, Table, Tag, Typography } from 'antd'
import { DeleteOutlined, EditOutlined, GithubOutlined } from '@ant-design/icons'
import type { TableColumnsType } from 'antd'
import { useCallback, useEffect, useState } from 'react'
import { api, RequestError, type ManagedAccount, type ManagedAccountList } from './api'
import { navigate } from './main'
import { ThemeToggle } from './ThemeToggle'
import { SiteFooter } from './SiteFooter'
const { Paragraph, Text, Title } = Typography

function internal(event: React.MouseEvent<HTMLAnchorElement>, path: string) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
  event.preventDefault(); navigate(path)
}

export function AdminAccountsPage({ account, onSignedOut }: { account: string; onSignedOut: () => void }) {
  const [items, setItems] = useState<ManagedAccount[]>([])
  const [loading, setLoading] = useState(true)
  const [loggingOut, setLoggingOut] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [creating, setCreating] = useState(false)
  const [changing, setChanging] = useState<ManagedAccount>()
  const [newPassword, setNewPassword] = useState('')
  const [savingPassword, setSavingPassword] = useState(false)
  const [deleting, setDeleting] = useState('')
  const [form] = Form.useForm<{ email: string; password: string; isAdmin: boolean }>()
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try { const data = await api<ManagedAccountList>('/admin/accounts'); setItems(data.items) }
    catch (err) { if (err instanceof RequestError && err.status === 401) onSignedOut(); else setError(err instanceof Error ? err.message : '加载失败，请重试。') }
    finally { setLoading(false) }
  }, [onSignedOut])
  useEffect(() => { void load() }, [load])
  async function submitCreate(values: { email: string; password: string; isAdmin?: boolean }) {
    setCreating(true); setError(''); setNotice('')
    try {
      const created = await api<{ email: string; isAdmin: boolean }>('/admin/accounts', { email: values.email.trim(), password: values.password, isAdmin: values.isAdmin ?? false })
      form.resetFields(); setNotice(`已创建账号 ${created.email}${created.isAdmin ? '（管理员）' : ''}`); await load()
    } catch (err) { setError(err instanceof Error ? err.message : '创建失败，请重试。') }
    finally { setCreating(false) }
  }
  async function submitPassword() {
    if (!changing) return
    if (newPassword.length < 12) { setError('新密码至少 12 位'); return }
    setSavingPassword(true); setError(''); setNotice('')
    try {
      await api(`/admin/accounts/${encodeURIComponent(changing.email)}/password`, { password: newPassword })
      const target = changing
      setChanging(undefined); setNewPassword('')
      if (target.email === account) {
        // Resetting your own password ends your web session (server-side).
        setNotice('已修改自己的密码，请重新登录。'); onSignedOut(); return
      }
      setNotice(`已修改账号 ${target.email} 的密码，该账号的网页登录已失效。`); await load()
    } catch (err) { setError(err instanceof Error ? err.message : '修改失败，请重试。') }
    finally { setSavingPassword(false) }
  }
  async function removeAccount(target: ManagedAccount) {
    setDeleting(target.email); setError(''); setNotice('')
    try { await api(`/admin/accounts/${encodeURIComponent(target.email)}`, undefined, 'DELETE'); setNotice(`已删除账号 ${target.email}`); await load() }
    catch (err) {
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(err instanceof Error ? err.message : '删除失败，请重试。')
    } finally { setDeleting('') }
  }
  async function logout() {
    setLoggingOut(true)
    try { await api('/auth/logout', {}); onSignedOut() }
    catch (err) { setError(err instanceof Error ? err.message : '退出失败，请重试。') }
    finally { setLoggingOut(false) }
  }
  const columns: TableColumnsType<ManagedAccount> = [
    {
      title: '账号', dataIndex: 'email', key: 'email', render: (email: string) => <Space size={10}><Text strong className="selfhost-device-name">{email}</Text>{email === account && <Tag>当前登录</Tag>}</Space>,
    },
    { title: '角色', dataIndex: 'isAdmin', key: 'isAdmin', render: (isAdmin: boolean) => isAdmin ? <Tag color="blue">管理员</Tag> : <Tag>普通账号</Tag> },
    { title: '设备数', dataIndex: 'deviceCount', key: 'deviceCount' },
    { title: '创建时间', dataIndex: 'createdAt', key: 'createdAt', render: (createdAt: number) => new Date(createdAt).toLocaleString('zh-CN', { hour12: false }) },
    {
      title: '操作', key: 'actions', render: (_: unknown, item) => changing?.email === item.email
        ? <Space size={6}>
            <Input.Password size="small" value={newPassword} autoFocus placeholder="新密码，至少 12 位" autoComplete="new-password" style={{ width: 200 }} onChange={event => setNewPassword(event.target.value)} onPressEnter={() => void submitPassword()} onKeyDown={event => { if (event.key === 'Escape') { setChanging(undefined); setNewPassword('') } }} />
            <Button size="small" type="primary" loading={savingPassword} aria-label="保存" onClick={() => void submitPassword()}>保存</Button>
            <Button size="small" onClick={() => { setChanging(undefined); setNewPassword('') }}>取消</Button>
          </Space>
        : <Space size={6}>
            <Button type="text" size="small" icon={<EditOutlined />} aria-label={`修改账号 ${item.email} 的密码`} onClick={() => { setChanging(item); setNewPassword('') }}>改密码</Button>
            <Popconfirm title="删除账号" description={`删除后“${item.email}”将无法登录，其设备与令牌都会被撤销，确定删除？`} okText="删除" cancelText="取消" okButtonProps={{ danger: true }} onConfirm={() => removeAccount(item)}>
              <Button type="text" size="small" danger icon={<DeleteOutlined />} loading={deleting === item.email} disabled={item.email === account || (Boolean(deleting) && deleting !== item.email)} title={item.email === account ? '不能删除自己的账号' : undefined} aria-label={`删除账号 ${item.email}`}>删除</Button>
            </Popconfirm>
          </Space>,
    },
  ]
  return <>
    <Layout.Header className="topbar product-topbar"><div className="topbar-inner"><div className="topbar-brand-group is-product"><a className="topbar-brand" href="/" aria-label="返回首页"><img className="topbar-brand-mark" src="/brand-whale.webp" alt="" width="40" height="40" /><span className="topbar-brand-copy"><Title level={3}>DeepSeek Harness Remote</Title><small>安全远程访问</small></span></a></div><div className="topbar-actions"><a className="topbar-link" href="/app/remote" onClick={event => internal(event, '/app/remote')}>我的设备</a><a className="topbar-link active" href="/app/admin" aria-current="page">账号管理</a><a className="topbar-github-link product-github-link" href="https://github.com/liguobao/ds-harness-remote" target="_blank" rel="noreferrer" aria-label="GitHub"><GithubOutlined /> GitHub</a><ThemeToggle /><Button type="text" loading={loggingOut} aria-label="退出登录" onClick={() => void logout()}>退出登录</Button></div></div></Layout.Header>
    <Layout.Content className="product-content selfhost-content" id="main-content">
      <div className="app-area"><div className="workspace-view"><div className="hosts-page admin-accounts-page">
        <header className="workspace-page-header"><div><Title level={2}>账号管理</Title><Paragraph className="selfhost-account">仅管理员可见 · {account}</Paragraph></div><Space className="workspace-page-actions" wrap><Button onClick={() => void load()} loading={loading} aria-label="刷新">刷新</Button></Space></header>
        {error && <Alert className="selfhost-error" type="error" showIcon message={error} />}
        {notice && <Alert className="selfhost-notice" type="success" showIcon message={notice} />}
        <Card className="page-card admin-create-card" title="创建账号">
          <Paragraph type="secondary">新账号只能由管理员在这里创建，没有自助注册。密码至少 12 位；设为管理员的账号可以管理其他账号。</Paragraph>
          <Form form={form} layout="vertical" onFinish={submitCreate} requiredMark={false} className="admin-create-form">
            <Form.Item name="email" label="邮箱" rules={[{ required: true, whitespace: true, message: '请输入邮箱' }, { type: 'email', message: '邮箱格式不正确' }, { max: 254, message: '邮箱不能超过 254 个字符' }]}><Input size="large" placeholder="例如 user@example.com" autoComplete="username" /></Form.Item>
            <Form.Item name="password" label="密码" extra="至少 12 位" rules={[{ required: true, message: '请输入密码' }, { min: 12, message: '密码至少 12 位' }, { max: 1024, message: '密码不能超过 1024 个字符' }]}><Input.Password size="large" placeholder="至少 12 位" autoComplete="new-password" /></Form.Item>
            <Form.Item name="isAdmin" valuePropName="checked"><Checkbox>设为管理员</Checkbox></Form.Item>
            <Form.Item><Button loading={creating} type="primary" size="large" htmlType="submit" aria-label="创建账号">创建账号</Button></Form.Item>
          </Form>
        </Card>
        <Card className="page-card hosts-list-card" title="全部账号" extra={items.length ? <Text type="secondary">{items.filter(a => a.isAdmin).length} 位管理员 / 共 {items.length} 个账号</Text> : undefined}>
          {!error && !loading && !items.length ? <Paragraph type="secondary">暂无账号</Paragraph> : <Table<ManagedAccount> rowKey="email" columns={columns} dataSource={items} loading={loading} pagination={false} scroll={{ x: 'max-content' }} />}
        </Card>
      </div></div></div>
    </Layout.Content><SiteFooter />
  </>
}
