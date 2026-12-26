<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ArrowDownToLine, Check, Copy, Eye, EyeOff, KeyRound, Network, RefreshCw, ShieldAlert, UsersRound } from 'lucide-vue-next'
import { api, ApiError, copyText, errorText, items, notify, useAction } from '../lib/api'
import { date, tiers } from '../lib/display'
import { useSecretLifetime } from '../lib/secrets'
import type { SubAuditLogEntry, SubAuditResponse, SubAuditUserRisk, User } from '../types'
import LoadState from '../components/LoadState.vue'
import PageHead from '../components/PageHead.vue'

const hours = ref(24), userID = ref(''), kind = ref(''), anomalyOnly = ref(false)
const members = ref<Pick<User, 'id' | 'username'>[]>([])
const report = ref<SubAuditResponse>(), loading = ref(true), error = ref('')
const revealAll = ref(false)
const revealedUsers = ref<Record<number, boolean>>({})
const revealedLogs = ref<Record<number, boolean>>({})
const revealing = ref(false)
const copiedKey = ref('')
const { run, busy } = useAction()
let generation = 0, copyTimer = 0

function stripRawIPs(data: SubAuditResponse): SubAuditResponse {
  return {
    ...data,
    ...(data.users ? { users: data.users.map(({ last_ip_raw: _raw, ...rest }) => rest) } : {}),
    ...(data.logs ? { logs: data.logs.map(({ ip_raw: _raw, ...rest }) => rest) } : {}),
  }
}
function scrubReportIPs() {
  if (report.value) report.value = stripRawIPs(report.value)
}
function hideAllIPs() {
  revealAll.value = false
  revealedUsers.value = {}
  revealedLogs.value = {}
  revealing.value = false
  copiedKey.value = ''
  clearTimeout(copyTimer)
  scrubReportIPs()
}
const secretLifetime = useSecretLifetime(hideAllIPs)

function hasAnyRowRevealed() {
  return Object.keys(revealedUsers.value).length > 0 || Object.keys(revealedLogs.value).length > 0
}
function isUserRevealed(u: SubAuditUserRisk) {
  return Boolean((revealAll.value || revealedUsers.value[u.user_id]) && u.last_ip_raw)
}
function isLogRevealed(log: SubAuditLogEntry) {
  return Boolean((revealAll.value || revealedLogs.value[log.id]) && log.ip_raw)
}
const anyLogRevealed = computed(() => Boolean(report.value?.logs?.some(isLogRevealed)))

function buildAuditPath(withRevealIp: boolean) {
  const query = new URLSearchParams({ hours: String(hours.value) })
  if (userID.value) query.set('user_id', userID.value)
  if (kind.value) query.set('kind', kind.value)
  if (anomalyOnly.value) query.set('anomaly_only', 'true')
  if (withRevealIp) query.set('reveal_ip', '1')
  return 'admin/sub-audit?' + query
}

function pruneRevealed(data: SubAuditResponse) {
  const userIds = new Set((data.users ?? []).filter(u => u.last_ip_raw).map(u => u.user_id))
  const logIds = new Set((data.logs ?? []).filter(l => l.ip_raw).map(l => l.id))
  const nextUsers: Record<number, boolean> = {}
  for (const key of Object.keys(revealedUsers.value)) {
    const id = Number(key)
    if (userIds.has(id)) nextUsers[id] = true
  }
  const nextLogs: Record<number, boolean> = {}
  for (const key of Object.keys(revealedLogs.value)) {
    const id = Number(key)
    if (logIds.has(id)) nextLogs[id] = true
  }
  revealedUsers.value = nextUsers
  revealedLogs.value = nextLogs
}

async function load() {
  const request = ++generation
  revealing.value = false
  loading.value = true
  error.value = ''
  const wantReveal = revealAll.value || hasAnyRowRevealed()
  const allowReveal = wantReveal ? secretLifetime.guard() : null
  try {
    const [data, users] = await Promise.all([
      api<SubAuditResponse>(buildAuditPath(wantReveal)),
      items<User>('users'),
    ])
    if (request !== generation) return
    const revealedOk = !wantReveal || Boolean(allowReveal?.())
    report.value = revealedOk ? data : stripRawIPs(data)
    members.value = users.map(({ id, username }) => ({ id, username }))
    if (!revealedOk) {
      hideAllIPs()
    } else if (!revealAll.value && hasAnyRowRevealed()) {
      pruneRevealed(data)
      if (!hasAnyRowRevealed()) scrubReportIPs()
    }
  } catch (e) {
    if (request === generation) error.value = errorText(e)
  } finally {
    if (request === generation) loading.value = false
  }
}

async function toggleRevealAll() {
  if (loading.value || busy.value || revealing.value || !report.value) return
  if (revealAll.value) {
    secretLifetime.invalidate()
    return
  }
  const request = ++generation
  const allowReveal = secretLifetime.guard()
  revealing.value = true
  try {
    const data = await api<SubAuditResponse>(buildAuditPath(true))
    if (request !== generation) return
    if (!allowReveal()) {
      report.value = stripRawIPs(data)
      hideAllIPs()
      return
    }
    report.value = data
    revealedUsers.value = {}
    revealedLogs.value = {}
    revealAll.value = true
  } catch (e) {
    if (request === generation) notify(errorText(e), true)
  } finally {
    if (request === generation) revealing.value = false
  }
}

async function toggleRowReveal(rowKind: 'user' | 'log', row: SubAuditUserRisk | SubAuditLogEntry) {
  if (!row.has_full_ip || revealing.value || busy.value) return
  const id = rowKind === 'user' ? (row as SubAuditUserRisk).user_id : (row as SubAuditLogEntry).id
  const currentlyRevealed = rowKind === 'user'
    ? isUserRevealed(row as SubAuditUserRisk)
    : isLogRevealed(row as SubAuditLogEntry)
  const key = rowKind + '-' + id
  if (currentlyRevealed) {
    if (copiedKey.value === key) {
      copiedKey.value = ''
      clearTimeout(copyTimer)
    }
    if (revealAll.value) {
      revealAll.value = false
      const nextUsers: Record<number, boolean> = {}
      for (const item of report.value?.users ?? []) {
        if (item.has_full_ip && item.last_ip_raw && !(rowKind === 'user' && item.user_id === id)) {
          nextUsers[item.user_id] = true
        }
      }
      const nextLogs: Record<number, boolean> = {}
      for (const item of report.value?.logs ?? []) {
        if (item.has_full_ip && item.ip_raw && !(rowKind === 'log' && item.id === id)) {
          nextLogs[item.id] = true
        }
      }
      revealedUsers.value = nextUsers
      revealedLogs.value = nextLogs
    } else if (rowKind === 'user') {
      const { [id]: _removed, ...rest } = revealedUsers.value
      revealedUsers.value = rest
    } else {
      const { [id]: _removed, ...rest } = revealedLogs.value
      revealedLogs.value = rest
    }
    if (!revealAll.value && !hasAnyRowRevealed()) scrubReportIPs()
    return
  }

  const existingRaw = rowKind === 'user' ? (row as SubAuditUserRisk).last_ip_raw : (row as SubAuditLogEntry).ip_raw
  if (existingRaw) {
    if (rowKind === 'user') revealedUsers.value = { ...revealedUsers.value, [id]: true }
    else revealedLogs.value = { ...revealedLogs.value, [id]: true }
    return
  }

  const request = ++generation
  const allowReveal = secretLifetime.guard()
  revealing.value = true
  try {
    const data = await api<SubAuditResponse>(buildAuditPath(true))
    if (request !== generation) return
    if (!allowReveal()) {
      report.value = stripRawIPs(data)
      hideAllIPs()
      return
    }
    report.value = data
    const found = rowKind === 'user'
      ? data.users?.find(item => item.user_id === id)?.last_ip_raw
      : data.logs?.find(item => item.id === id)?.ip_raw
    if (found) {
      if (rowKind === 'user') revealedUsers.value = { ...revealedUsers.value, [id]: true }
      else revealedLogs.value = { ...revealedLogs.value, [id]: true }
    } else if (!revealAll.value && !hasAnyRowRevealed()) {
      scrubReportIPs()
    }
  } catch (e) {
    if (request === generation) notify(errorText(e), true)
  } finally {
    if (request === generation) revealing.value = false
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

onMounted(load)
watch([hours, userID, kind, anomalyOnly], load)
onBeforeUnmount(() => {
  generation++
  clearTimeout(copyTimer)
})

const cards = computed(() => [
  { label: '拉取总次数', value: report.value?.summary.total_pulls, icon: ArrowDownToLine, tone: 'violet' },
  { label: '活跃成员', value: report.value?.summary.unique_users, icon: UsersRound, tone: 'blue' },
  { label: '独立网段', value: report.value?.summary.unique_ip_prefixes, icon: Network, tone: 'mint' },
  { label: '疑似泄露风险', value: report.value?.summary.suspected_users, icon: ShieldAlert, tone: 'amber' },
])
const risks = {
  normal: { label: '正常', tone: 'mint' },
  watch: { label: '关注', tone: 'amber' },
  high: { label: '高风险', tone: 'red' },
}
function reasonLabel(reason: string) {
  const match = /^(distinct_ips|high_freq):(\d+)\/(\d+)m$/.exec(reason)
  if (!match) return reason
  return match[1] === 'distinct_ips' ? `${match[3]} 分钟内访问了 ${match[2]} 个网段` : `${match[3]} 分钟内拉取 ${match[2]} 次`
}
function rotate(u: SubAuditUserRisk, scope: 'both' | 'all' = 'both') {
  const prompt =
    scope === 'all'
      ? `紧急全量重置「${u.username}」的凭证？\n\n将同时重置该成员的订阅链接 + VLESS UUID + Hysteria2 / AnyTLS 密码 + 专属 Reality ShortID；约 30 秒内全网节点生效，旧 YAML 文件将彻底失效（仅该成员需更新订阅，不影响其他用户）。`
      : `轮换「${u.username}」的订阅链接？原标准订阅和 MRS 链接将立即失效，但已建立的代理连接不受影响。`
  if (!window.confirm(prompt)) return
  run(async () => {
    if (!u.uid) throw new Error('成员身份不可用，请刷新后重试')
    try {
      await api(`admin/users/${u.user_id}/rotate-token`, 'POST', { scope, expected_uid: u.uid })
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      throw new Error('成员身份已变化，已自动刷新，请核对最新记录')
    }
    await load()
  }, scope === 'all' ? '已全量重置订阅链接与代理密钥（约 30 秒内全网节点生效）' : '订阅链接已轮换')
}
</script>

<template>
  <PageHead title="订阅访问审计" description="查看成员的订阅拉取记录，按访问网段与频率排查异常。">
    <button
      type="button"
      class="btn"
      :class="{ 'ip-reveal-active': revealAll }"
      :disabled="loading || busy || revealing || !report"
      :aria-pressed="revealAll"
      :title="revealAll ? '点击立即隐藏并清除内存中的完整 IP' : '查看当前列表中的完整 IP（离开页面或切换标签页后自动隐藏）'"
      @click="toggleRevealAll"
    >
      <EyeOff v-if="revealAll" :size="15" />
      <Eye v-else :size="15" />
      {{ revealAll ? '隐藏完整 IP' : '显示完整 IP' }}
    </button>
    <button type="button" class="btn" :disabled="loading || busy" @click="load()"><RefreshCw :size="15" />刷新</button>
  </PageHead>
  <section class="glass panel audit-filters" aria-label="筛选访问记录">
    <label>时间范围<select v-model="hours"><option :value="24">24 小时</option><option :value="168">7 天</option><option :value="720">30 天</option></select></label>
    <label>成员<select v-model="userID"><option value="">全部成员</option><option v-for="m in members" :key="m.id" :value="String(m.id)">{{ m.username }}</option></select></label>
    <label>订阅类型<select v-model="kind"><option value="">全部</option><option>sub</option><option>mrs</option><option>legacy</option></select></label>
    <label class="check-row"><input v-model="anomalyOnly" type="checkbox" />仅看异常</label>
  </section>
  <LoadState :loading="loading" :error="error" @retry="load">
    <div class="kpi-grid">
      <section v-for="c in cards" :key="c.label" class="glass kpi">
        <div><span class="tile" :class="c.tone"><component :is="c.icon" :size="17" /></span>{{ c.label }}</div>
        <strong>{{ c.value?.toLocaleString() }}</strong>
      </section>
    </div>
    <section v-if="report" class="glass panel audit-table">
      <header class="card-head"><h2>成员风险概览</h2><span class="count">{{ report.users.length }}</span></header>
      <LoadState :empty="!report.users.length" empty-text="所选范围内没有成员访问记录">
        <div class="table-scroll"><table>
          <thead><tr><th>成员</th><th>拉取次数</th><th>独立网段</th><th>异常次数</th><th>最近拉取</th><th>风险</th><th>操作</th></tr></thead>
          <tbody><tr v-for="u in report.users" :key="u.user_id">
            <td><b>{{ u.username }}</b><small>{{ tiers[u.tier] }}</small></td>
            <td>{{ u.pulls_window }}</td><td>{{ u.distinct_ips_window }}</td><td>{{ u.anomaly_count }}</td>
            <td class="ip-cell">
              {{ date(u.last_pull_at, true) }}
              <div class="user-ip-meta">
                <small>{{ u.last_client_family }} ·</small>
                <span class="ip-line">
                  <span
                    class="mono user-ip-text"
                    :class="{ 'ip-revealed': isUserRevealed(u) }"
                    :title="!u.has_full_ip && u.last_ip_masked ? '历史记录仅保存脱敏 IP，新拉取记录支持查看完整 IP' : undefined"
                  >{{ isUserRevealed(u) ? u.last_ip_raw : (u.last_ip_masked || '—') }}</span>
                  <button
                    v-if="u.has_full_ip"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ active: isUserRevealed(u) }"
                    :disabled="revealing || busy"
                    :aria-label="isUserRevealed(u) ? '隐藏完整 IP' : '显示完整 IP'"
                    :title="isUserRevealed(u) ? '隐藏完整 IP' : '显示完整 IP'"
                    @click="toggleRowReveal('user', u)"
                  >
                    <EyeOff v-if="isUserRevealed(u)" :size="13" />
                    <Eye v-else :size="13" />
                  </button>
                  <button
                    v-if="isUserRevealed(u) && u.last_ip_raw"
                    type="button"
                    class="ip-eye-btn"
                    :class="{ copied: copiedKey === 'user-' + u.user_id }"
                    :aria-label="copiedKey === 'user-' + u.user_id ? '已复制完整 IP' : '复制完整 IP'"
                    :title="copiedKey === 'user-' + u.user_id ? '已复制' : '复制完整 IP'"
                    @click="copyFullIP('user-' + u.user_id, u.last_ip_raw)"
                  >
                    <Check v-if="copiedKey === 'user-' + u.user_id" :size="13" />
                    <Copy v-else :size="13" />
                  </button>
                </span>
              </div>
            </td>
            <td><span class="pill" :class="risks[u.risk_level].tone">{{ risks[u.risk_level].label }}</span></td>
            <td>
              <div class="audit-actions">
                <button class="btn mini" :disabled="busy || !u.uid" title="仅轮换标准与 MRS 订阅链接，不影响当前代理连接" @click="rotate(u, 'both')"><KeyRound :size="14" />轮换订阅链接</button>
                <button class="btn mini warn-btn" :disabled="busy || !u.uid" title="同时重置订阅链接与节点代理密钥（UUID / 密码 / Reality ShortID），约 30 秒内踢下泄露配置" @click="rotate(u, 'all')"><ShieldAlert :size="14" />全量重置</button>
              </div>
            </td>
          </tr></tbody>
        </table></div>
      </LoadState>
    </section>
    <section v-if="report" class="glass panel audit-table">
      <header class="card-head"><h2>最近访问记录</h2><small>最近 {{ report.logs.length }} 条</small></header>
      <LoadState :empty="!report.logs.length" empty-text="没有符合筛选条件的访问记录">
        <div class="table-scroll"><table>
          <thead><tr><th>时间</th><th>成员</th><th>类型 / 格式</th><th>{{ revealAll ? '完整 IP' : (anyLogRevealed ? '来源 IP' : '脱敏 IP') }}</th><th>客户端</th><th>HTTP</th><th>异常原因</th></tr></thead>
          <tbody><tr v-for="log in report.logs" :key="log.id">
            <td>{{ date(log.created_at, true) }}</td><td>{{ log.username }}</td><td>{{ log.kind }} / {{ log.format }}</td>
            <td class="ip-cell">
              <div class="ip-line">
                <span
                  class="mono"
                  :class="{ 'ip-revealed': isLogRevealed(log) }"
                  :title="!log.has_full_ip && log.ip_masked ? '历史记录仅保存脱敏 IP，新拉取记录支持查看完整 IP' : undefined"
                >{{ isLogRevealed(log) ? log.ip_raw : (log.ip_masked || '—') }}</span>
                <button
                  v-if="log.has_full_ip"
                  type="button"
                  class="ip-eye-btn"
                  :class="{ active: isLogRevealed(log) }"
                  :disabled="revealing || busy"
                  :aria-label="isLogRevealed(log) ? '隐藏完整 IP' : '显示完整 IP'"
                  :title="isLogRevealed(log) ? '隐藏完整 IP' : '显示完整 IP'"
                  @click="toggleRowReveal('log', log)"
                >
                  <EyeOff v-if="isLogRevealed(log)" :size="13" />
                  <Eye v-else :size="13" />
                </button>
                <button
                  v-if="isLogRevealed(log) && log.ip_raw"
                  type="button"
                  class="ip-eye-btn"
                  :class="{ copied: copiedKey === 'log-' + log.id }"
                  :aria-label="copiedKey === 'log-' + log.id ? '已复制完整 IP' : '复制完整 IP'"
                  :title="copiedKey === 'log-' + log.id ? '已复制' : '复制完整 IP'"
                  @click="copyFullIP('log-' + log.id, log.ip_raw)"
                >
                  <Check v-if="copiedKey === 'log-' + log.id" :size="13" />
                  <Copy v-else :size="13" />
                </button>
              </div>
            </td>
            <td><span class="pill blue" :title="log.user_agent">{{ log.client_family }}</span></td>
            <td>{{ log.status_code }}</td><td><span v-if="log.anomaly_reason" class="pill amber">{{ reasonLabel(log.anomaly_reason) }}</span><span v-else>—</span></td>
          </tr></tbody>
        </table></div>
      </LoadState>
    </section>
  </LoadState>
</template>

<style scoped>
.audit-filters { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-bottom: 18px; }
.audit-filters label:not(.check-row) { min-width: 7rem; max-width: 100%; }
.audit-filters .check-row { align-self: center; white-space: nowrap; }
.audit-table { margin-bottom: 18px; min-width: 0; }
.audit-table td { white-space: nowrap; }
.audit-table td small { display: block; color: var(--muted); }
.audit-actions { display: inline-flex; align-items: center; gap: 6px; }
.btn.warn-btn {
  color: var(--amber);
  background: var(--amber-bg);
  border-color: color-mix(in srgb, var(--amber) 32%, var(--line));
}
.btn.warn-btn:hover:not(:disabled) {
  background: color-mix(in srgb, var(--amber-bg) 80%, var(--amber) 20%);
}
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
.user-ip-meta { display: flex; align-items: center; gap: 4px; margin-top: 2px; color: var(--muted); font-size: 12px; }
.user-ip-meta small { display: inline; font-size: inherit; }
.user-ip-text { font-size: inherit; }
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
@media (max-width: 600px) {
  .audit-filters label:not(.check-row) { flex: 1 1 8rem; }
}
</style>
