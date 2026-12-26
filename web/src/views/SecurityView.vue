<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Activity, Ban, Check, Copy, Eye, EyeOff, Gauge, KeyRound, LockKeyhole, Monitor, Network, RefreshCw, ShieldAlert, UsersRound } from 'lucide-vue-next'
import PageHead from '../components/PageHead.vue'
import LoadState from '../components/LoadState.vue'
import { api, ApiError, copyText, errorText, items, notify, useAction } from '../lib/api'
import { date, tiers } from '../lib/display'
import { useSecretLifetime } from '../lib/secrets'
import type { ActiveDevicesResponse, ActiveDeviceUser, IPBan, SecurityEvent, SecurityOverviewResponse, SecuritySeverity, User } from '../types'

const tabs = [
  { id: 'active', label: '实时并发设备', icon: Monitor },
  { id: 'events', label: '攻击与风控事件', icon: ShieldAlert },
  { id: 'bans', label: '自动封禁与黑名单', icon: Ban },
] as const
const categories: Record<string, string> = {
  token_bruteforce: 'Token 穷举探测', auth_failure: '认证失败', agent_token_probe: '节点令牌探测',
  rate_limit: '请求频控', oversized_body: '请求体过大', origin_violation: '来源校验失败',
  concurrent_ip_sharing: '疑似多端共享', traffic_spike: '流量突增', auto_ban: '自动封禁',
}
const severities: Record<SecuritySeverity, { label: string; tone: string }> = {
  critical: { label: '严重', tone: 'red' }, high: { label: '高危', tone: 'red' },
  warn: { label: '警告', tone: 'amber' }, info: { label: '信息', tone: 'blue' },
}
const tab = ref<(typeof tabs)[number]['id']>('active')
const hours = ref(24), category = ref(''), severity = ref<SecuritySeverity | ''>('')
const active = ref<ActiveDevicesResponse>(), overview = ref<SecurityOverviewResponse>()
const loading = ref(true), error = ref('')
const revealAll = ref(false)
const revealedEvents = ref<Record<number, boolean>>({})
const revealedBans = ref<Record<number, boolean>>({})
const revealing = ref(false)
const copiedKey = ref('')
const now = ref(Math.floor(Date.now() / 1000))
const activeBans = computed(() => (overview.value?.bans ?? []).filter(b => !b.expires_at || b.expires_at > now.value))
const banForm = ref({ ip: '', reason: '', duration_minutes: 30 })
const { busy, run } = useAction()
let generation = 0, clock = 0, poll = 0, copyTimer = 0, fetching = false

function stripRawIPs(data: SecurityOverviewResponse): SecurityOverviewResponse {
  return {
    ...data,
    ...(data.events ? { events: data.events.map(({ ip_raw: _raw, ...rest }) => rest) } : {}),
    ...(data.bans ? { bans: data.bans.map(({ ip_raw: _raw, ...rest }) => rest) } : {}),
  }
}
function scrubOverviewIPs() {
  if (overview.value) overview.value = stripRawIPs(overview.value)
}
function hideAllIPs() {
  revealAll.value = false
  revealedEvents.value = {}
  revealedBans.value = {}
  revealing.value = false
  copiedKey.value = ''
  clearTimeout(copyTimer)
  scrubOverviewIPs()
}
const secretLifetime = useSecretLifetime(hideAllIPs)

function hasAnyRowRevealed() {
  return Object.keys(revealedEvents.value).length > 0 || Object.keys(revealedBans.value).length > 0
}
function isEventRevealed(e: SecurityEvent) {
  return Boolean((revealAll.value || revealedEvents.value[e.id]) && e.ip_raw)
}
function isBanRevealed(b: IPBan) {
  return Boolean((revealAll.value || revealedBans.value[b.id]) && b.ip_raw)
}
function banDisplayIP(ban: IPBan) {
  return isBanRevealed(ban) && ban.ip_raw ? ban.ip_raw : (ban.ip_masked || ban.ip_prefix || '—')
}
function buildOverviewPath(withRevealIp: boolean) {
  const query = new URLSearchParams()
  if (tab.value === 'events') {
    query.set('hours', String(hours.value))
    if (category.value) query.set('category', category.value)
    if (severity.value) query.set('severity', severity.value)
  }
  if (withRevealIp) query.set('reveal_ip', '1')
  return 'admin/security/overview' + (query.size ? '?' + query : '')
}
function pruneRevealed(data: SecurityOverviewResponse) {
  const eventIds = new Set((data.events ?? []).filter(e => e.ip_raw).map(e => e.id))
  const banIds = new Set((data.bans ?? []).filter(b => b.ip_raw).map(b => b.id))
  const nextEvents: Record<number, boolean> = {}
  for (const key of Object.keys(revealedEvents.value)) {
    const id = Number(key)
    if (eventIds.has(id)) nextEvents[id] = true
  }
  const nextBans: Record<number, boolean> = {}
  for (const key of Object.keys(revealedBans.value)) {
    const id = Number(key)
    if (banIds.has(id)) nextBans[id] = true
  }
  revealedEvents.value = nextEvents
  revealedBans.value = nextBans
}

async function load(quiet = false) {
  const request = ++generation
  fetching = true
  revealing.value = false
  loading.value = !quiet
  error.value = ''
  try {
    if (tab.value === 'active') {
      const result = await api<ActiveDevicesResponse>('admin/security/active-devices')
      if (request === generation) active.value = result
    } else {
      const wantReveal = revealAll.value ||
        (tab.value === 'events' ? Object.keys(revealedEvents.value).length > 0 : Object.keys(revealedBans.value).length > 0)
      const allowReveal = wantReveal ? secretLifetime.guard() : null
      const result = await api<SecurityOverviewResponse>(buildOverviewPath(wantReveal))
      if (request === generation) {
        const revealedOk = !wantReveal || Boolean(allowReveal?.())
        overview.value = revealedOk ? result : stripRawIPs(result)
        now.value = Math.floor(Date.now() / 1000)
        if (!revealedOk) {
          revealAll.value = false
          revealedEvents.value = {}
          revealedBans.value = {}
        } else if (!revealAll.value && hasAnyRowRevealed()) {
          pruneRevealed(result)
          if (!hasAnyRowRevealed()) scrubOverviewIPs()
        }
      }
    }
  } catch (e) {
    if (request === generation) error.value = errorText(e)
  } finally {
    if (request === generation) {
      fetching = false
      loading.value = false
    }
  }
}

async function toggleRevealAll() {
  if (tab.value === 'active' || loading.value || busy.value || revealing.value) return
  if (revealAll.value) {
    secretLifetime.invalidate()
    return
  }
  const request = ++generation
  const allowReveal = secretLifetime.guard()
  fetching = true
  revealing.value = true
  try {
    const result = await api<SecurityOverviewResponse>(buildOverviewPath(true))
    if (request !== generation) return
    if (!allowReveal()) {
      overview.value = stripRawIPs(result)
      hideAllIPs()
      return
    }
    overview.value = result
    now.value = Math.floor(Date.now() / 1000)
    revealedEvents.value = {}
    revealedBans.value = {}
    revealAll.value = true
  } catch (e) {
    if (request === generation) notify(errorText(e), true)
  } finally {
    if (request === generation) {
      fetching = false
      revealing.value = false
    }
  }
}

async function toggleRowReveal(kind: 'event' | 'ban', row: SecurityEvent | IPBan) {
  if (!row.has_full_ip || revealing.value || busy.value) return
  const currentlyRevealed = kind === 'event' ? isEventRevealed(row as SecurityEvent) : isBanRevealed(row as IPBan)
  const key = kind + '-' + row.id
  if (currentlyRevealed) {
    if (copiedKey.value === key) {
      copiedKey.value = ''
      clearTimeout(copyTimer)
    }
    if (revealAll.value) {
      revealAll.value = false
      if (kind === 'event') {
        const nextEvents: Record<number, boolean> = {}
        for (const item of overview.value?.events ?? []) {
          if (item.has_full_ip && item.ip_raw && item.id !== row.id) nextEvents[item.id] = true
        }
        revealedEvents.value = nextEvents
        revealedBans.value = {}
      } else {
        const nextBans: Record<number, boolean> = {}
        for (const item of activeBans.value) {
          if (item.has_full_ip && item.ip_raw && item.id !== row.id) nextBans[item.id] = true
        }
        revealedEvents.value = {}
        revealedBans.value = nextBans
      }
    } else if (kind === 'event') {
      const { [row.id]: _removed, ...rest } = revealedEvents.value
      revealedEvents.value = rest
    } else {
      const { [row.id]: _removed, ...rest } = revealedBans.value
      revealedBans.value = rest
    }
    if (!revealAll.value && !hasAnyRowRevealed()) scrubOverviewIPs()
    return
  }

  if (row.ip_raw) {
    if (kind === 'event') revealedEvents.value = { ...revealedEvents.value, [row.id]: true }
    else revealedBans.value = { ...revealedBans.value, [row.id]: true }
    return
  }

  const request = ++generation
  const allowReveal = secretLifetime.guard()
  fetching = true
  revealing.value = true
  try {
    const result = await api<SecurityOverviewResponse>(buildOverviewPath(true))
    if (request !== generation) return
    if (!allowReveal()) {
      overview.value = stripRawIPs(result)
      hideAllIPs()
      return
    }
    overview.value = result
    now.value = Math.floor(Date.now() / 1000)
    const found = kind === 'event'
      ? result.events?.find(item => item.id === row.id)?.ip_raw
      : result.bans?.find(item => item.id === row.id)?.ip_raw
    if (found) {
      if (kind === 'event') revealedEvents.value = { ...revealedEvents.value, [row.id]: true }
      else revealedBans.value = { ...revealedBans.value, [row.id]: true }
    } else if (!revealAll.value && !hasAnyRowRevealed()) {
      scrubOverviewIPs()
    }
  } catch (e) {
    if (request === generation) notify(errorText(e), true)
  } finally {
    if (request === generation) {
      fetching = false
      revealing.value = false
    }
  }
}

async function copyFullIP(key: string, ip: string) {
  try {
    await copyText(ip)
    copiedKey.value = key
    clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1600)
    notify('已复制完整 IP')
  } catch (e) {
    notify(errorText(e), true)
  }
}

watch(tab, next => {
  if (next === 'active') {
    secretLifetime.invalidate()
  } else if (!revealAll.value) {
    revealedEvents.value = {}
    revealedBans.value = {}
    copiedKey.value = ''
    clearTimeout(copyTimer)
    scrubOverviewIPs()
  }
  load()
})
watch([hours, category, severity], () => {
  if (tab.value === 'events') load()
})
onMounted(() => {
  load()
  clock = window.setInterval(() => {
    if (!document.hidden && (overview.value?.bans?.some(b => b.expires_at > 0) ?? false)) {
      now.value = Math.floor(Date.now() / 1000)
    }
  }, 15000)
  poll = window.setInterval(() => {
    if (tab.value === 'active' && !document.hidden && !fetching && !busy.value) load(!!active.value)
  }, 30000)
})
onBeforeUnmount(() => {
  generation++
  window.clearInterval(clock)
  window.clearInterval(poll)
  clearTimeout(copyTimer)
})

const cards = computed(() => {
  if (tab.value === 'active') {
    const s = active.value?.summary
    return [
      { label: '在线活跃成员', value: s?.active_users, icon: UsersRound, tone: 'mint' },
      { label: '全网活跃网段', value: s?.total_prefixes, icon: Network, tone: 'blue' },
      { label: '疑似多端共享成员', value: s?.flagged_users, icon: ShieldAlert, tone: 'red' },
    ]
  }
  const s = overview.value?.summary
  return [
    { label: '安全事件总数', value: s?.total_events, icon: Activity, tone: 'violet' },
    { label: '高危告警', value: s?.high_events, icon: ShieldAlert, tone: 'red' },
    { label: 'Token 穷举探测', value: s?.token_bruteforce_events, icon: KeyRound, tone: 'amber' },
    { label: '认证爆破', value: s?.auth_failure_events, icon: LockKeyhole, tone: 'amber' },
    { label: '频控触发', value: s?.rate_limit_events, icon: Gauge, tone: 'blue' },
    { label: '生效中封禁', value: s?.active_bans, icon: Ban, tone: 'violet' },
  ]
})
function changeTab(event: KeyboardEvent, index: number) {
  const next = { ArrowRight: (index + 1) % tabs.length, ArrowLeft: (index + tabs.length - 1) % tabs.length,
    Home: 0, End: tabs.length - 1 }[event.key]
  if (next === undefined) return
  event.preventDefault()
  tab.value = tabs[next].id
  document.getElementById('security-tab-' + tab.value)?.focus()
}
async function memberAction(u: ActiveDeviceUser, operation: 'rotate' | 'rotate_all' | 'disable') {
  const prompt = {
    rotate: '轮换订阅链接？旧的标准订阅和 MRS 链接将立即失效，但已建立的代理连接不受影响。',
    rotate_all:
      '紧急全量重置凭证？\n\n将同时重置该成员的订阅链接 + VLESS UUID + Hysteria2 / AnyTLS 密码 + 专属 Reality ShortID；约 30 秒内全网节点生效，旧 YAML 文件将彻底失效（仅该成员需更新订阅，不影响其他用户）。',
    disable: '停用账户？该成员将失去节点访问权限。',
  }[operation]
  if (!window.confirm('为「' + u.username + '」' + prompt)) return
  const success = {
    rotate: '订阅链接已轮换',
    rotate_all: '已全量重置订阅链接与代理密钥（约 30 秒内全网节点生效）',
    disable: '成员账户已停用',
  }[operation]
  await run(async () => {
    if (!u.uid) throw new Error('成员身份不可用，请刷新后重试')
    const path = 'admin/users/' + u.user_id
    try {
      if (operation === 'rotate' || operation === 'rotate_all') {
        await api(path + '/rotate-token', 'POST', {
          scope: operation === 'rotate_all' ? 'all' : 'both',
          expected_uid: u.uid,
        })
      } else {
        const users = await items<User>('users')
        if (!users.some(user => user.id === u.user_id && user.uid === u.uid))
          throw new ApiError(409, '成员身份已变化')
        await api(path + '?expected_uid=' + encodeURIComponent(u.uid), 'PUT', { status: 'disabled' })
      }
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      throw new Error('成员身份已变化，请核对最新记录')
    }
    await load()
  }, success)
}
function addBan() {
  const payload = { ...banForm.value }
  if (!payload.ip || !payload.reason) return
  return run(async () => {
    await api('admin/security/bans', 'POST', payload)
    banForm.value = { ip: '', reason: '', duration_minutes: 30 }
    await load()
  }, '已加入黑名单')
}
function removeBan(ban: IPBan) {
  if (!window.confirm('解除「' + banDisplayIP(ban) + '」的封禁？')) return
  return run(async () => {
    const query = ban.version ? '?expected_version=' + encodeURIComponent(ban.version) : ''
    try {
      await api('admin/security/bans/' + ban.id + query, 'DELETE')
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      if (error.value) throw new Error('封禁记录已变化，刷新失败，请重试')
      throw new Error('封禁记录已变化，已自动刷新，请核对最新记录')
    }
    await load()
  }, '已解除封禁')
}
function remaining(expiry: number) {
  if (!expiry) return '永久'
  const minutes = Math.ceil(Math.max(0, expiry - now.value) / 60)
  return minutes >= 60 ? Math.floor(minutes / 60) + ' 小时 ' + minutes % 60 + ' 分钟' : minutes + ' 分钟'
}
function eventPath(path: string) {
  return path?.split(/[?#]/, 1)[0].replace(/^(\/(?:sub|mrs))\/.*/i, '$1/…') || '—'
}
</script>

<template>
  <PageHead title="安全中心" description="查看活跃网段与风险事件，管理成员凭证和 IP 封禁。">
    <button
      v-if="tab === 'events' || tab === 'bans'"
      type="button"
      class="btn"
      :class="{ 'ip-reveal-active': revealAll }"
      :disabled="loading || busy || revealing || !overview"
      :aria-pressed="revealAll"
      :title="revealAll ? '点击立即隐藏并清除内存中的完整 IP' : '查看当前列表中的完整 IP（离开页面或切换标签页后自动隐藏）'"
      @click="toggleRevealAll"
    >
      <EyeOff v-if="revealAll" :size="15" />
      <Eye v-else :size="15" />
      {{ revealAll ? '隐藏完整 IP' : '显示完整 IP' }}
    </button>
    <button class="btn" :disabled="loading || busy" @click="load()"><RefreshCw :size="15" />刷新</button>
  </PageHead>
  <div role="tablist" aria-label="安全中心视图" class="glass security-tabs">
    <button v-for="(item, index) in tabs" :id="'security-tab-' + item.id" :key="item.id" role="tab"
      aria-controls="security-panel" :aria-selected="tab === item.id" :tabindex="tab === item.id ? 0 : -1"
      @click="tab = item.id" @keydown="changeTab($event, index)">
      <component :is="item.icon" :size="16" />{{ item.label }}
    </button>
  </div>
  <div id="security-panel" role="tabpanel" :aria-labelledby="'security-tab-' + tab" class="security-panel">
    <div v-if="tab === 'events'" class="glass panel security-fields">
      <label>时间范围<select v-model="hours"><option :value="24">24 小时</option><option :value="168">7 天</option><option :value="720">30 天</option></select></label>
      <label>事件类别<select v-model="category"><option value="">全部类别</option><option v-for="(name, key) in categories" :key="key" :value="key">{{ name }}</option></select></label>
      <label>严重程度<select v-model="severity"><option value="">全部级别</option><option v-for="(s, key) in severities" :key="key" :value="key">{{ s.label }}</option></select></label>
    </div>
    <section v-if="tab === 'bans'" class="glass panel">
      <header class="card-head"><div class="card-title"><Ban :size="18" /><h2>手动封禁</h2></div></header>
      <form class="security-fields ban-form" @submit.prevent="addBan">
        <label>IP 或 CIDR<input v-model.trim="banForm.ip" placeholder="192.0.2.0/24" required spellcheck="false" autocomplete="off" :disabled="busy" /></label>
        <label>封禁原因<input v-model.trim="banForm.reason" placeholder="记录判定依据" required :disabled="busy" /></label>
        <label>封禁时长<select v-model="banForm.duration_minutes" :disabled="busy"><option :value="30">30 分钟</option><option :value="120">2 小时</option><option :value="1440">24 小时</option><option :value="0">永久</option></select></label>
        <button class="btn primary" :disabled="busy || !banForm.ip || !banForm.reason"><Ban :size="15" />加入黑名单</button>
      </form>
    </section>
    <LoadState :loading="loading" :error="error" @retry="load()">
      <div v-if="tab !== 'bans'" class="security-kpis">
        <section v-for="c in cards" :key="c.label" class="glass kpi">
          <div><span class="tile" :class="c.tone"><component :is="c.icon" :size="17" /></span>{{ c.label }}</div>
          <strong>{{ c.value?.toLocaleString() ?? '—' }}</strong>
        </section>
      </div>
      <section v-if="tab === 'active' && active" class="glass panel">
        <header class="card-head"><h2>活跃成员</h2><span class="muted">最近 {{ active.window_minutes }} 分钟 · 每人告警阈值 {{ active.ip_limit }} 个网段</span></header>
        <LoadState :empty="!active.users?.length" empty-text="当前检测窗口内没有活跃成员">
          <div class="table-scroll"><table aria-label="实时并发设备">
            <thead><tr><th>成员 / 等级</th><th>网段（/24 或 /48）</th><th>节点</th><th>连接数</th><th>最近活跃</th><th>会话明细</th><th>操作</th></tr></thead>
            <tbody><tr v-for="u in active.users" :key="u.uid">
              <td><b>{{ u.username }}</b><small><span class="pill" :class="u.tier">{{ tiers[u.tier] }}</span></small></td>
              <td><span class="pill" :class="u.exceeded ? 'red' : 'mint'">{{ u.active_prefixes }}{{ u.exceeded ? ' · 达到告警阈值' : '' }}</span></td>
              <td>{{ u.active_nodes }}</td><td>{{ u.total_conns }}</td><td class="nowrap">{{ date(u.last_seen_at, true) }}</td>
              <td><details v-if="u.sessions?.length"><summary>{{ u.sessions.length }} 个会话</summary>
                <div class="sessions"><span v-for="(s, i) in u.sessions" :key="i" class="pill neutral mono">{{ s.node_code }} · {{ s.ip_masked }} · {{ s.tag_suffix || '—' }}</span></div>
              </details><span v-else>—</span></td>
              <td><div class="member-actions"><button class="btn mini" :disabled="busy || !u.uid" title="仅轮换标准与 MRS 订阅链接，不影响当前代理连接" @click="memberAction(u, 'rotate')"><KeyRound :size="13" />轮换凭证</button>
                <button class="btn mini warn-btn" :disabled="busy || !u.uid" title="同时重置订阅链接与节点代理密钥（UUID / 密码 / Reality ShortID），约 30 秒内踢下泄露配置" @click="memberAction(u, 'rotate_all')"><ShieldAlert :size="13" />全量重置</button>
                <button class="btn mini danger-text" :disabled="busy || !u.uid" @click="memberAction(u, 'disable')">停用账户</button></div></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
      <section v-if="tab === 'events' && overview" class="glass panel">
        <header class="card-head"><h2>风险事件记录</h2><span class="count">{{ overview.events?.length ?? 0 }}</span></header>
        <LoadState :empty="!overview.events?.length" empty-text="所选条件下没有风险事件">
          <div class="table-scroll"><table aria-label="风险事件记录">
            <thead><tr><th>时间</th><th>事件类别 / 级别</th><th>来源 IP</th><th>成员 / 节点</th><th>请求路径 / 详情</th><th>处置</th></tr></thead>
            <tbody><tr v-for="e in overview.events" :key="e.id">
              <td class="nowrap">{{ date(e.created_at, true) }}</td>
              <td>{{ categories[e.category] || e.category }}<small><span class="pill" :class="severities[e.severity]?.tone">{{ severities[e.severity]?.label || e.severity }}</span></small></td>
              <td class="ip-cell">
                <div class="ip-line">
                  <span
                    class="mono"
                    :class="{ 'ip-revealed': isEventRevealed(e) }"
                    :title="!e.has_full_ip && e.ip_masked ? '历史记录仅保存脱敏 IP，新事件支持查看完整 IP' : undefined"
                  >{{ isEventRevealed(e) ? e.ip_raw : (e.ip_masked || '—') }}</span>
                  <button
                    v-if="e.has_full_ip"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ active: isEventRevealed(e) }"
                    :disabled="revealing || busy"
                    :aria-label="isEventRevealed(e) ? '隐藏完整 IP' : '显示完整 IP'"
                    :title="isEventRevealed(e) ? '隐藏完整 IP' : '显示完整 IP'"
                    @click="toggleRowReveal('event', e)"
                  >
                    <EyeOff v-if="isEventRevealed(e)" :size="13" />
                    <Eye v-else :size="13" />
                  </button>
                  <button
                    v-if="isEventRevealed(e) && e.ip_raw"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ copied: copiedKey === 'event-' + e.id }"
                    :aria-label="copiedKey === 'event-' + e.id ? '已复制完整 IP' : '复制完整 IP'"
                    :title="copiedKey === 'event-' + e.id ? '已复制' : '复制完整 IP'"
                    @click="copyFullIP('event-' + e.id, e.ip_raw)"
                  >
                    <Check v-if="copiedKey === 'event-' + e.id" :size="13" />
                    <Copy v-else :size="13" />
                  </button>
                </div>
                <small v-if="isEventRevealed(e) && e.ip_prefix && e.ip_prefix !== e.ip_raw" class="mono">{{ e.ip_prefix }}</small>
              </td>
              <td><div class="badges"><span v-if="e.username || e.user_id" class="pill violet">{{ e.username || '成员 #' + e.user_id }}</span>
                <span v-if="e.node_code || e.node_id" class="pill blue">{{ e.node_code || '节点 #' + e.node_id }}</span>
                <span v-if="!e.username && !e.user_id && !e.node_code && !e.node_id">—</span></div></td>
              <td class="event-detail"><code>{{ eventPath(e.path) }}</code><small v-if="e.detail">{{ e.detail }}</small></td>
              <td><span v-if="e.action_taken === 'auto_banned'" class="pill red">自动封禁</span><span v-else>{{ e.action_taken || '—' }}</span></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
      <section v-if="tab === 'bans' && overview" class="glass panel">
        <header class="card-head"><h2>生效中的封禁</h2><span class="count">{{ activeBans.length }}</span></header>
        <LoadState :empty="!activeBans.length" empty-text="当前没有生效中的 IP 封禁">
          <div class="table-scroll"><table aria-label="生效中的封禁">
            <thead><tr><th>IP / 网段</th><th>来源</th><th>封禁原因</th><th>命中次数</th><th>剩余时长</th><th>操作</th></tr></thead>
            <tbody><tr v-for="b in activeBans" :key="b.id">
              <td class="ip-cell">
                <div class="ip-line">
                  <span
                    class="mono"
                    :class="{ 'ip-revealed': isBanRevealed(b) }"
                    :title="!b.has_full_ip ? '历史记录仅保存脱敏 IP，新事件支持查看完整 IP' : undefined"
                  >{{ banDisplayIP(b) }}</span>
                  <button
                    v-if="b.has_full_ip"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ active: isBanRevealed(b) }"
                    :disabled="revealing || busy"
                    :aria-label="isBanRevealed(b) ? '隐藏完整 IP' : '显示完整 IP'"
                    :title="isBanRevealed(b) ? '隐藏完整 IP' : '显示完整 IP'"
                    @click="toggleRowReveal('ban', b)"
                  >
                    <EyeOff v-if="isBanRevealed(b)" :size="13" />
                    <Eye v-else :size="13" />
                  </button>
                  <button
                    v-if="isBanRevealed(b) && b.ip_raw"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ copied: copiedKey === 'ban-' + b.id }"
                    :aria-label="copiedKey === 'ban-' + b.id ? '已复制完整 IP' : '复制完整 IP'"
                    :title="copiedKey === 'ban-' + b.id ? '已复制' : '复制完整 IP'"
                    @click="copyFullIP('ban-' + b.id, b.ip_raw)"
                  >
                    <Check v-if="copiedKey === 'ban-' + b.id" :size="13" />
                    <Copy v-else :size="13" />
                  </button>
                </div>
                <small v-if="b.ip_prefix && b.ip_prefix !== banDisplayIP(b)" class="mono">{{ b.ip_prefix }}</small>
              </td>
              <td><span class="pill" :class="b.source === 'auto' ? 'amber' : 'violet'">{{ b.source === 'auto' ? '自动封禁' : '手动拉黑' }}</span></td>
              <td class="event-detail">{{ b.reason || '—' }}</td><td>{{ b.hit_count }}</td><td class="nowrap" :title="b.expires_at ? date(b.expires_at, true) : ''">{{ remaining(b.expires_at) }}</td>
              <td><button class="btn mini" :disabled="busy" @click="removeBan(b)">解除封禁</button></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
    </LoadState>
  </div>
</template>

<style scoped>
.security-tabs { display: flex; gap: 4px; padding: 5px; width: fit-content; max-width: 100%; margin-bottom: 18px; border-radius: 14px; }
.security-tabs button { display: flex; align-items: center; justify-content: center; gap: 7px; padding: 9px 14px; border-radius: 10px; color: var(--muted); font-size: 13px; }
.security-tabs button[aria-selected='true'] { background: var(--accent-bg); color: var(--accent); font-weight: 650; }
.security-tabs button:hover { background: var(--hover); }
.security-panel { display: grid; gap: 16px; min-width: 0; }
.security-panel > .panel { min-width: 0; }
.security-kpis { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.security-fields { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; }
.security-fields label { flex: 1 1 9rem; min-width: 0; }
.ban-form label:first-child, .ban-form label:nth-child(2) { flex-grow: 2; }
.security-panel .card-head { flex-wrap: wrap; gap: 8px; }
.card-head .muted { font-size: 12px; }
td small { display: block; color: var(--muted); margin-top: 4px; }
.btn.ip-reveal-active {
  background: var(--accent-bg);
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 32%, var(--line));
}
.btn.ip-reveal-active:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent-bg) 82%, var(--accent) 18%);
}
.ip-cell { white-space: nowrap; }
.ip-line { display: inline-flex; align-items: center; gap: 5px; }
.ip-revealed { color: var(--ink); font-weight: 560; }
.ip-eye-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 7px;
  background: transparent;
  color: var(--muted);
  transition: background 0.15s, color 0.15s, border-color 0.15s;
}
.ip-eye-btn:hover:not(:disabled) {
  background: var(--hover);
  color: var(--ink);
  border-color: var(--line);
}
.ip-eye-btn.active {
  background: var(--accent-bg);
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 26%, var(--line));
}
.ip-eye-btn.copied {
  background: var(--green-bg);
  color: var(--green);
}
.sessions, .member-actions { display: flex; align-items: flex-start; gap: 6px; }
.member-actions { align-items: center; }
.btn.warn-btn {
  color: var(--amber);
  background: var(--amber-bg);
  border-color: color-mix(in srgb, var(--amber) 32%, var(--line));
}
.btn.warn-btn:hover:not(:disabled) {
  background: color-mix(in srgb, var(--amber-bg) 80%, var(--amber) 20%);
}
.sessions { flex-direction: column; margin-top: 8px; }
summary { cursor: pointer; color: var(--accent); white-space: nowrap; }
.event-detail { min-width: 10rem; max-width: 28rem; overflow-wrap: anywhere; }
.nowrap, .member-actions, .sessions .pill { white-space: nowrap; }
@media (max-width: 680px) {
  .security-tabs { width: 100%; }
  .security-tabs button { flex: 1; flex-direction: column; padding: 7px 3px; font-size: 12px; }
  .security-kpis { grid-template-columns: repeat(auto-fit, minmax(min(135px, 100%), 1fr)); gap: 8px; }
  .security-kpis .kpi { padding: 12px; }
  .security-kpis .kpi > div { gap: 5px; font-size: 12px; }
}
</style>
