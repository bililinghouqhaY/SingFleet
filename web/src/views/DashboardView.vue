<script setup lang="ts">
import { computed, nextTick, onMounted, ref } from 'vue'
import type { Component } from 'vue'
import {
  Server,
  UsersRound,
  ArrowDownUp,
  CalendarDays,
  RotateCw,
  ChartNoAxesColumnIncreasing,
  ShieldCheck,
  CircleAlert,
  Activity,
  Workflow,
  Layers3,
  Database,
  LayoutGrid,
  GripVertical,
  EyeOff,
  Plus,
  RotateCcw,
  Check,
  X,
  ChevronLeft,
  ChevronRight,
} from 'lucide-vue-next'
import PageHead from '../components/PageHead.vue'
import UsageBar from '../components/UsageBar.vue'
import TrafficChart from '../components/TrafficChart.vue'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import RangeSwitch from '../components/analytics/RangeSwitch.vue'
import AnalyticsRank from '../components/analytics/AnalyticsRank.vue'
import BreakdownCard from '../components/analytics/BreakdownCard.vue'
import PeakHoursCard from '../components/analytics/PeakHoursCard.vue'
import UserAnalyticsDrawer from '../components/analytics/UserAnalyticsDrawer.vue'
import EndpointAnalyticsDrawer from '../components/analytics/EndpointAnalyticsDrawer.vue'
import { api, useAction } from '../lib/api'
import { flag, percent, size } from '../lib/display'
import { bucketLabel, endpointName, protocolName, share, useAnalytics } from '../lib/analytics'
import type { AnalyticsRange, Dashboard, NodeTrafficPool, NodeTrafficPoolItem, Settings } from '../types'
import '../analytics.css'

type KpiTileId =
  | 'kpi_online_nodes'
  | 'kpi_active_users'
  | 'kpi_live_conns'
  | 'kpi_period_traffic'
  | 'kpi_peak_traffic'
  | 'kpi_month_traffic'

type TileId =
  | KpiTileId
  | 'node_traffic_pool'
  | 'traffic_chart'
  | 'top_users'
  | 'hot_endpoints'
  | 'hot_nodes'
  | 'breakdown'
  | 'peak_hours'
  | 'node_alerts'

type TileSpan = 2 | 3 | 4 | 5 | 6 | 7 | 8 | 12

interface TileSpec {
  id: TileId
  label: string
  defaultSpan: TileSpan
  allowedSpans: TileSpan[]
  isKpi?: boolean
}

interface TileLayoutItem {
  id: TileId
  span: TileSpan
  hidden?: boolean
}

const LAYOUT_STORAGE_KEY = 'singplane-dashboard-layout-v1'

const TILE_SPECS: TileSpec[] = [
  { id: 'kpi_online_nodes', label: '在线节点', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'kpi_active_users', label: '活跃用户', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'kpi_live_conns', label: '实时连接', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'kpi_period_traffic', label: '区间流量', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'kpi_peak_traffic', label: '峰值流量', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'kpi_month_traffic', label: '本月总流量', defaultSpan: 2, allowedSpans: [2, 3, 4, 6], isKpi: true },
  { id: 'node_traffic_pool', label: '物理节点总流量池', defaultSpan: 12, allowedSpans: [6, 8, 12] },
  { id: 'traffic_chart', label: '流量趋势', defaultSpan: 7, allowedSpans: [6, 7, 8, 12] },
  { id: 'top_users', label: '用户用量排行', defaultSpan: 5, allowedSpans: [4, 5, 6, 12] },
  { id: 'hot_endpoints', label: '线路用量排行', defaultSpan: 6, allowedSpans: [4, 6, 8, 12] },
  { id: 'hot_nodes', label: '物理节点热度', defaultSpan: 6, allowedSpans: [4, 6, 8, 12] },
  { id: 'breakdown', label: '地区与协议分布', defaultSpan: 6, allowedSpans: [6, 8, 12] },
  { id: 'peak_hours', label: '高峰时段分布', defaultSpan: 6, allowedSpans: [4, 6, 8, 12] },
  { id: 'node_alerts', label: '节点配额告警', defaultSpan: 12, allowedSpans: [4, 6, 8, 12] },
]

const TILE_SPEC_MAP = new Map<TileId, TileSpec>(TILE_SPECS.map((spec) => [spec.id, spec]))

const SPAN_LABELS: Record<TileSpan, string> = {
  2: '2列',
  3: '3列',
  4: '4列',
  5: '5列',
  6: '6列',
  7: '7列',
  8: '8列',
  12: '通栏',
}

function defaultLayout(): TileLayoutItem[] {
  return TILE_SPECS.map((spec) => ({ id: spec.id, span: spec.defaultSpan }))
}

function parseStoredLayout(raw: unknown): TileLayoutItem[] | null {
  let parsed: unknown = raw
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed) return null
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return null
    }
  }
  const list = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray((parsed as { tiles?: unknown }).tiles)
      ? (parsed as { tiles: unknown[] }).tiles
      : null
  if (!list) return null

  const seen = new Set<TileId>()
  const normalized: TileLayoutItem[] = []
  for (const item of list) {
    if (!item || typeof item !== 'object') continue
    const rec = item as { id?: unknown; span?: unknown; hidden?: unknown }
    if (typeof rec.id !== 'string') continue
    const spec = TILE_SPEC_MAP.get(rec.id as TileId)
    if (!spec || seen.has(spec.id)) continue
    seen.add(spec.id)
    const spanNum = Number(rec.span) as TileSpan
    const span = spec.allowedSpans.includes(spanNum) ? spanNum : spec.defaultSpan
    normalized.push({
      id: spec.id,
      span,
      ...(rec.hidden ? { hidden: true } : {}),
    })
  }
  if (!normalized.length) return null
  for (const spec of TILE_SPECS) {
    if (!seen.has(spec.id)) {
      normalized.push({ id: spec.id, span: spec.defaultSpan })
    }
  }
  return normalized
}

function readLocalLayout(): TileLayoutItem[] {
  try {
    if (typeof localStorage === 'undefined') return defaultLayout()
    return parseStoredLayout(localStorage.getItem(LAYOUT_STORAGE_KEY)) ?? defaultLayout()
  } catch {
    return defaultLayout()
  }
}

function writeLocalLayout(tiles: TileLayoutItem[]) {
  try {
    if (typeof localStorage === 'undefined') return
    localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify({ version: 1, tiles }))
  } catch {
    // Ignore storage quota / private mode errors.
  }
}

const range = ref<AnalyticsRange>('24h')
const { data, loading, error, load } = useAnalytics<Dashboard>(() => 'admin/dashboard?range=' + range.value)
const cold = ref(false)

const layout = ref<TileLayoutItem[]>(readLocalLayout())
const editingLayout = ref(false)
const draftLayout = ref<TileLayoutItem[]>([])
const { busy: savingLayout, run: runSaveLayout } = useAction()

const activeTiles = computed(() => (editingLayout.value ? draftLayout.value : layout.value))
const visibleTiles = computed(() => activeTiles.value.filter((tile) => !tile.hidden))
const hiddenTiles = computed(() => activeTiles.value.filter((tile) => tile.hidden))

onMounted(async () => {
  try {
    const res = await api<Settings>('admin/settings?fields=ui_dashboard_layout')
    const remote = parseStoredLayout(res?.ui_dashboard_layout)
    if (remote && !editingLayout.value) {
      layout.value = remote
      writeLocalLayout(remote)
    }
  } catch {
    // Fall back silently to localStorage / default layout.
  }
})

function tileSpec(id: TileId): TileSpec {
  return TILE_SPEC_MAP.get(id)!
}

function isKpiTile(id: TileId): id is KpiTileId {
  return !!TILE_SPEC_MAP.get(id)?.isKpi
}

function enterEditMode() {
  draftLayout.value = layout.value.map((tile) => ({ ...tile }))
  editingLayout.value = true
}

function cancelEditMode() {
  editingLayout.value = false
  draftLayout.value = []
  onDragEnd()
}

function resetDraftLayout() {
  draftLayout.value = defaultLayout()
}

function saveLayout() {
  const snapshot: TileLayoutItem[] = draftLayout.value.map((tile) => ({
    id: tile.id,
    span: tile.span,
    ...(tile.hidden ? { hidden: true } : {}),
  }))
  const serialized = JSON.stringify({ version: 1, tiles: snapshot })
  runSaveLayout(async () => {
    await api('admin/settings', 'PUT', { ui_dashboard_layout: serialized })
    layout.value = snapshot
    writeLocalLayout(snapshot)
    editingLayout.value = false
    draftLayout.value = []
    onDragEnd()
  }, '仪表盘布局已保存')
}

function setTileSpan(id: TileId, span: TileSpan) {
  const target = draftLayout.value.find((tile) => tile.id === id)
  if (target) target.span = span
}

function hideTile(id: TileId) {
  const target = draftLayout.value.find((tile) => tile.id === id)
  if (target) target.hidden = true
}

function showTile(id: TileId) {
  const target = draftLayout.value.find((tile) => tile.id === id)
  if (target) delete target.hidden
}

function visibleIndexOf(id: TileId) {
  return visibleTiles.value.findIndex((tile) => tile.id === id)
}

function moveTile(id: TileId, delta: -1 | 1) {
  const visible = visibleTiles.value
  const currentVisibleIndex = visible.findIndex((tile) => tile.id === id)
  const swapVisibleIndex = currentVisibleIndex + delta
  if (currentVisibleIndex < 0 || swapVisibleIndex < 0 || swapVisibleIndex >= visible.length) return
  const fromIdx = draftLayout.value.findIndex((tile) => tile.id === id)
  const toIdx = draftLayout.value.findIndex((tile) => tile.id === visible[swapVisibleIndex].id)
  if (fromIdx < 0 || toIdx < 0) return
  const next = [...draftLayout.value]
  const [moved] = next.splice(fromIdx, 1)
  next.splice(toIdx, 0, moved)
  draftLayout.value = next
}

const draggingId = ref<TileId | null>(null)
const dragOverId = ref<TileId | null>(null)
let lastSwapAt = 0
let lastSwapTarget: TileId | null = null

function reorderDraft(fromId: TileId, toId: TileId) {
  if (fromId === toId) return
  const fromIdx = draftLayout.value.findIndex((tile) => tile.id === fromId)
  const toIdx = draftLayout.value.findIndex((tile) => tile.id === toId)
  if (fromIdx < 0 || toIdx < 0) return
  const next = [...draftLayout.value]
  const [moved] = next.splice(fromIdx, 1)
  next.splice(toIdx, 0, moved)
  draftLayout.value = next
}

function onDragStart(id: TileId, event: DragEvent) {
  if (!editingLayout.value) return
  const target = event.target as HTMLElement | null
  if (target?.closest('button')) {
    event.preventDefault()
    return
  }
  draggingId.value = id
  dragOverId.value = id
  lastSwapTarget = null
  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move'
    event.dataTransfer.setData('text/plain', id)
  }
}

function onDragEnter(targetId: TileId) {
  if (!editingLayout.value || !draggingId.value || draggingId.value === targetId) return
  dragOverId.value = targetId
  const now = Date.now()
  if (lastSwapTarget === targetId && now - lastSwapAt < 140) return
  reorderDraft(draggingId.value, targetId)
  lastSwapAt = now
  lastSwapTarget = targetId
}

function onDragOver(targetId: TileId, event: DragEvent) {
  if (!editingLayout.value || !draggingId.value) return
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dragOverId.value = targetId
}

function onDrop(targetId: TileId) {
  if (editingLayout.value && draggingId.value && draggingId.value !== targetId) {
    reorderDraft(draggingId.value, targetId)
  }
  onDragEnd()
}

function onDragEnd() {
  draggingId.value = null
  dragOverId.value = null
  lastSwapTarget = null
}

const endpoints = computed(() =>
  [...(data.value?.hot_endpoints ?? [])].sort((a, b) =>
    cold.value ? a.total_bytes - b.total_bytes : b.total_bytes - a.total_bytes,
  ),
)
const nodes = computed(() =>
  [...(data.value?.hot_nodes ?? [])].sort((a, b) =>
    cold.value ? a.period_bytes - b.period_bytes : b.period_bytes - a.period_bytes,
  ),
)

interface KpiCardData {
  label: string
  value: string | number
  note: string
  title?: string
  icon: Component
  tone: 'violet' | 'blue' | 'mint' | 'amber'
}

const kpiMap = computed<Partial<Record<KpiTileId, KpiCardData>>>(() => {
  const s = data.value?.summary
  if (!s) return {}
  const tcp = s.online_nodes > 0 ? s.total_tcp_conns : null
  const udp = s.online_nodes > 0 ? s.total_udp_conns : null
  return {
    kpi_online_nodes: {
      label: '在线节点',
      value: s.online_nodes,
      note: '共 ' + s.total_nodes + ' 个节点',
      icon: Server,
      tone: 'violet',
    },
    kpi_active_users: {
      label: '活跃用户',
      value: s.active_users,
      note: '区间用量用户 ' + s.period_active_users + ' 人',
      icon: UsersRound,
      tone: 'blue',
    },
    kpi_live_conns: {
      label: '实时连接',
      value: tcp != null && udp != null ? tcp + udp : '-',
      note: 'TCP ' + (tcp ?? '-') + ' · UDP ' + (udp ?? '-'),
      title: '在线节点宿主机 TCP ESTABLISHED / UDP 活跃套接字数合计',
      icon: Workflow,
      tone: 'blue',
    },
    kpi_period_traffic: {
      label: '区间流量',
      value: size(s.period_total_bytes),
      note: '↑ ' + size(s.period_up_bytes) + ' · ↓ ' + size(s.period_down_bytes),
      icon: ArrowDownUp,
      tone: 'mint',
    },
    kpi_peak_traffic: {
      label: range.value === '24h' ? '峰值小时流量' : range.value === '7d' ? '峰值 6 小时流量' : '峰值日流量',
      value: size(s.peak_bucket_bytes),
      note: s.peak_bucket_bytes ? bucketLabel(s.peak_bucket_ts, range.value) : '暂无流量峰值',
      icon: Activity,
      tone: 'violet',
    },
    kpi_month_traffic: {
      label: '本月总流量',
      value: size(s.traffic_month_bytes),
      note: '今日 ' + size(s.traffic_today_bytes),
      icon: CalendarDays,
      tone: 'amber',
    },
  }
})

const EMPTY_POOL: NodeTrafficPool = {
  used_bytes: 0,
  total_quota_bytes: 0,
  remaining_bytes: 0,
  used_percent: 0,
  all_nodes_used_bytes: 0,
  quota_nodes: 0,
  unlimited_nodes: 0,
  warning_nodes: 0,
  critical_nodes: 0,
  top_nodes: [],
}

const pool = computed<NodeTrafficPool>(() => data.value?.node_traffic_pool ?? EMPTY_POOL)
const poolPctText = computed(() => share(pool.value.used_percent || 0))
const poolBarWidth = computed(() => Math.max(0, Math.min(100, pool.value.used_percent || 0)))
const poolBarTone = computed(() =>
  pool.value.used_percent >= 98 ? 'red' : pool.value.used_percent >= 80 ? 'amber' : undefined,
)
const poolHealth = computed(() => {
  if (pool.value.critical_nodes > 0) return { tone: 'red', text: pool.value.critical_nodes + ' 台临界' }
  if (pool.value.warning_nodes > 0) return { tone: 'amber', text: pool.value.warning_nodes + ' 台预警' }
  if (pool.value.used_percent >= 98) return { tone: 'red', text: '总池临界' }
  if (pool.value.used_percent >= 80) return { tone: 'amber', text: '总池偏高' }
  return { tone: 'mint', text: '运行充裕' }
})
const poolTopNodes = computed(() => (pool.value.top_nodes ?? []).slice(0, 6))

function poolNodeTone(node: NodeTrafficPoolItem) {
  if (node.used_percent >= 98 || node.status === 'paused_quota') return 'red'
  if (node.used_percent >= 80) return 'amber'
  return undefined
}

type DetailKind = 'user' | 'endpoint'
const selected = ref<{ kind: DetailKind; id: number; name: string }>()
const drawerRange = ref<AnalyticsRange>('24h')
const detailBody = ref<HTMLElement>()
async function openDetail(kind: DetailKind, id: number, name: string) {
  if (editingLayout.value) return
  const switching = !!selected.value
  if (!switching) drawerRange.value = range.value
  selected.value = { kind, id, name }
  if (switching) {
    await nextTick()
    const dialog = detailBody.value?.closest('dialog')
    dialog?.scrollTo(0, 0)
    dialog?.querySelector<HTMLButtonElement>('header button')?.focus({ preventScroll: true })
  }
}
</script>
<template>
  <div class="analytics-dashboard">
    <PageHead title="仪表盘" description="查看网络运行状态与流量使用情况。">
      <RangeSwitch v-model="range" />
      <button class="btn" :disabled="loading" @click="load"><RotateCw :size="15" :class="{ spin: loading }" />刷新</button>
      <button
        class="btn"
        :class="{ primary: editingLayout }"
        :aria-pressed="editingLayout"
        @click="editingLayout ? cancelEditMode() : enterEditMode()"
      >
        <LayoutGrid :size="15" />{{ editingLayout ? '退出自定义' : '自定义布局' }}
      </button>
    </PageHead>

    <section v-if="editingLayout" class="glass layout-toolbar" aria-label="自定义仪表盘布局工具栏">
      <div class="layout-toolbar-head">
        <div class="layout-toolbar-info">
          <span class="tile violet"><LayoutGrid :size="16" /></span>
          <div>
            <b>自定义磁贴布局</b>
            <small>拖拽磁贴可调整顺序，点击尺寸胶囊可调整宽窄（12 列 Bento 网格，类似 Windows 磁贴）</small>
          </div>
        </div>
        <div class="layout-toolbar-actions">
          <button class="btn mini" type="button" :disabled="savingLayout" @click="resetDraftLayout">
            <RotateCcw :size="14" />恢复默认
          </button>
          <button class="btn mini" type="button" :disabled="savingLayout" @click="cancelEditMode">
            <X :size="14" />取消
          </button>
          <button class="btn mini primary" type="button" :disabled="savingLayout" @click="saveLayout">
            <Check :size="14" />{{ savingLayout ? '保存中…' : '保存布局' }}
          </button>
        </div>
      </div>
      <div v-if="hiddenTiles.length" class="hidden-tiles-tray">
        <span class="tray-label">已隐藏模块（点击恢复）：</span>
        <button
          v-for="hidden in hiddenTiles"
          :key="hidden.id"
          type="button"
          class="hidden-tile-chip"
          @click="showTile(hidden.id)"
        >
          <Plus :size="13" />恢复 {{ tileSpec(hidden.id).label }}
        </button>
      </div>
    </section>

    <LoadState :loading="loading && !data" :error="error" @retry="load">
      <template v-if="data">
        <div v-if="visibleTiles.length" class="bento-grid" :class="{ 'is-editing-grid': editingLayout }">
          <div
            v-for="tile in visibleTiles"
            :key="tile.id"
            class="bento-tile"
            :class="[
              'span-' + tile.span,
              {
                'is-kpi-tile': isKpiTile(tile.id),
                'is-editing': editingLayout,
                'tile-dragging': draggingId === tile.id,
                'tile-dragover': dragOverId === tile.id && draggingId !== tile.id,
              },
            ]"
            :draggable="editingLayout"
            @dragstart="onDragStart(tile.id, $event)"
            @dragenter.prevent="onDragEnter(tile.id)"
            @dragover.prevent="onDragOver(tile.id, $event)"
            @drop.prevent="onDrop(tile.id)"
            @dragend="onDragEnd"
          >
            <div v-if="editingLayout" class="tile-edit-bar">
              <div class="tile-edit-top">
                <span class="tile-drag-handle" title="按住拖拽排序">
                  <GripVertical :size="14" />
                  <span>{{ tileSpec(tile.id).label }}</span>
                </span>
                <div class="tile-edit-ops">
                  <button
                    type="button"
                    class="tile-op-btn"
                    title="前移一位"
                    aria-label="前移一位"
                    :disabled="visibleIndexOf(tile.id) <= 0"
                    @click.stop="moveTile(tile.id, -1)"
                  >
                    <ChevronLeft :size="13" />
                  </button>
                  <button
                    type="button"
                    class="tile-op-btn"
                    title="后移一位"
                    aria-label="后移一位"
                    :disabled="visibleIndexOf(tile.id) >= visibleTiles.length - 1"
                    @click.stop="moveTile(tile.id, 1)"
                  >
                    <ChevronRight :size="13" />
                  </button>
                  <button
                    type="button"
                    class="tile-op-btn danger"
                    title="隐藏此磁贴"
                    aria-label="隐藏此磁贴"
                    @click.stop="hideTile(tile.id)"
                  >
                    <EyeOff :size="13" />
                  </button>
                </div>
              </div>
              <div class="tile-span-pills" role="group" :aria-label="tileSpec(tile.id).label + ' 宽度设置'">
                <button
                  v-for="s in tileSpec(tile.id).allowedSpans"
                  :key="s"
                  type="button"
                  class="tile-span-pill"
                  :class="{ active: tile.span === s }"
                  :title="'占 ' + s + ' / 12 列'"
                  @click.stop="setTileSpan(tile.id, s)"
                >
                  {{ SPAN_LABELS[s] }}
                </button>
              </div>
            </div>

            <!-- KPI Tiles -->
            <section
              v-if="isKpiTile(tile.id) && kpiMap[tile.id]"
              :title="kpiMap[tile.id]!.title"
              class="glass kpi"
            >
              <div>
                <span class="tile" :class="kpiMap[tile.id]!.tone">
                  <component :is="kpiMap[tile.id]!.icon" :size="16" />
                </span>
                <span class="kpi-label">{{ kpiMap[tile.id]!.label }}</span>
              </div>
              <strong>{{ kpiMap[tile.id]!.value }}</strong>
              <small>{{ kpiMap[tile.id]!.note }}</small>
            </section>

            <!-- Featured Node Traffic Pool Tile -->
            <section v-else-if="tile.id === 'node_traffic_pool'" class="glass panel pool-card">
              <header class="card-head wrap">
                <div class="card-title">
                  <Database :size="19" />
                  <h2>物理节点总流量池</h2>
                </div>
                <div class="pool-pills">
                  <span class="pill blue">已限额 {{ pool.quota_nodes }} 台</span>
                  <span v-if="pool.unlimited_nodes > 0" class="pill neutral">不限量 {{ pool.unlimited_nodes }} 台</span>
                  <span v-if="pool.total_quota_bytes > 0" class="pill" :class="poolHealth.tone">{{ poolHealth.text }}</span>
                </div>
              </header>

              <template v-if="pool.total_quota_bytes > 0">
                <div class="pool-stats">
                  <div class="pool-primary">
                    <strong class="pool-pct" :class="poolBarTone">{{ poolPctText }}</strong>
                    <div class="pool-usage-meta">
                      <span>总已用 <b>{{ size(pool.used_bytes) }}</b> / 总额度 <b>{{ size(pool.total_quota_bytes) }}</b></span>
                      <small v-if="pool.unlimited_nodes > 0 && pool.all_nodes_used_bytes > pool.used_bytes">
                        含不限量节点累计消耗 {{ size(pool.all_nodes_used_bytes) }}
                      </small>
                    </div>
                  </div>
                  <div class="pool-badges">
                    <div class="pool-stat-badge">
                      <small>剩余可用</small>
                      <strong :class="poolBarTone">{{ size(pool.remaining_bytes) }}</strong>
                    </div>
                    <div class="pool-stat-badge">
                      <small>本月全网消耗</small>
                      <strong>{{ size(data.summary.traffic_month_bytes) }}</strong>
                    </div>
                    <div v-if="pool.all_nodes_used_bytes > 0 && pool.all_nodes_used_bytes !== pool.used_bytes" class="pool-stat-badge">
                      <small>全节点累计</small>
                      <strong>{{ size(pool.all_nodes_used_bytes) }}</strong>
                    </div>
                  </div>
                </div>

                <div class="pool-meter-wrap">
                  <div
                    class="meter pool-meter"
                    :class="poolBarTone"
                    role="progressbar"
                    :aria-valuenow="Math.round(poolBarWidth)"
                    aria-valuemin="0"
                    aria-valuemax="100"
                    :aria-label="'物理节点总流量池已用 ' + poolPctText"
                  >
                    <i :style="{ width: poolBarWidth + '%' }" />
                    <span class="pool-tick" style="left: 25%" aria-hidden="true" />
                    <span class="pool-tick" style="left: 50%" aria-hidden="true" />
                    <span class="pool-tick" style="left: 75%" aria-hidden="true" />
                  </div>
                </div>

                <div v-if="poolTopNodes.length" class="pool-mini-grid">
                  <div v-for="n in poolTopNodes" :key="n.id" class="pool-mini-chip">
                    <div class="pool-chip-head">
                      <span class="pool-chip-name" :title="n.name">
                        <span class="region-flag">{{ flag(n.region, n.code) }}</span>
                        <b>{{ n.name }}</b>
                      </span>
                      <strong class="pool-chip-pct" :class="poolNodeTone(n)">{{ share(n.used_percent) }}</strong>
                    </div>
                    <UsageBar :value="n.used_percent" :tone="poolNodeTone(n)" />
                    <small class="pool-chip-bytes">{{ size(n.used_bytes) }} / {{ size(n.quota_bytes) }}</small>
                  </div>
                </div>
              </template>

              <div v-else class="pool-empty">
                <Database :size="18" />
                <div>
                  <p>尚未为物理节点设置流量配额，可在「物理节点」页面配置上限</p>
                  <small v-if="pool.all_nodes_used_bytes > 0">
                    当前全节点累计已用 {{ size(pool.all_nodes_used_bytes) }}
                  </small>
                </div>
              </div>
            </section>

            <!-- Traffic Chart Tile -->
            <TrafficChart v-else-if="tile.id === 'traffic_chart'" :rows="data.hourly_traffic" :range="range" />

            <!-- Top Users Tile -->
            <section v-else-if="tile.id === 'top_users'" class="glass panel">
              <header class="card-head">
                <div class="card-title"><ChartNoAxesColumnIncreasing :size="19" /><h2>用户用量排行</h2></div>
              </header>
              <div class="analytics-list user-list">
                <AnalyticsRank
                  v-for="(u, i) in data.top_users"
                  :key="u.id"
                  :rank="i + 1"
                  :clickable="!editingLayout"
                  :name="u.username"
                  :value="size(u.period_bytes)"
                  title="查看个人曲线与线路偏好"
                  @click="openDetail('user', u.id, u.username)"
                >
                  <span v-if="u.top_endpoint_name" class="favorite-endpoint">
                    <span class="region-flag">{{ flag(u.top_endpoint_region, '') }}</span>
                    {{ endpointName(u.top_endpoint_name) }}
                  </span>
                  <UsageBar :value="percent(u.used_bytes, u.limit_bytes)" />
                  <small>{{ u.limit_bytes ? '配额 ' + share(percent(u.used_bytes, u.limit_bytes)) : '配额不限量' }} · 已用 {{ size(u.used_bytes) }}</small>
                </AnalyticsRank>
                <p v-if="!data.top_users.length" class="analytics-empty">暂无用户流量记录</p>
              </div>
            </section>

            <!-- Hot Endpoints Tile -->
            <section v-else-if="tile.id === 'hot_endpoints'" class="glass panel">
              <header class="card-head wrap">
                <div class="card-title"><Workflow :size="19" /><h2>线路用量排行</h2></div>
                <div class="segments analytics-switch" role="group" aria-label="线路与节点排序">
                  <button :aria-pressed="!cold" @click="cold = false">热门排行</button>
                  <button :aria-pressed="cold" @click="cold = true">冷门低用量</button>
                </div>
              </header>
              <div class="analytics-list">
                <AnalyticsRank
                  v-for="(e, i) in endpoints"
                  :key="e.id"
                  :rank="i + 1"
                  :clickable="!editingLayout"
                  :flag="flag(e.region, e.physical_node_code)"
                  :name="endpointName(e.name)"
                  :value="size(e.total_bytes)"
                  @click="openDetail('endpoint', e.id, e.name)"
                >
                  <span class="rank-meta">
                    <span class="pill blue">{{ protocolName(e.protocol) }}</span>
                    <span class="pill neutral">{{ e.is_relay ? '中转' : '直连' }}</span>
                    <span class="pill neutral">{{ e.active_users }} 人使用</span>
                    <span class="rank-share">{{ share(e.share_percent) }}</span>
                    <span v-if="cold && !e.total_bytes" class="pill amber">闲置</span>
                  </span>
                  <UsageBar :value="e.share_percent" />
                </AnalyticsRank>
                <p v-if="!endpoints.length" class="analytics-empty">暂无线路记录</p>
              </div>
            </section>

            <!-- Hot Nodes Tile -->
            <section v-else-if="tile.id === 'hot_nodes'" class="glass panel">
              <header class="card-head">
                <div class="card-title"><Layers3 :size="19" /><h2>物理节点热度</h2></div>
                <span v-if="cold" class="count">低用量优先</span>
              </header>
              <div class="analytics-list">
                <AnalyticsRank
                  v-for="(n, i) in nodes"
                  :key="n.id"
                  :rank="i + 1"
                  :flag="flag(n.region, n.code)"
                  :name="n.name"
                  :value="size(n.period_bytes)"
                >
                  <span class="rank-meta">
                    <span>{{ n.active_users }} 人使用</span>
                    <span>{{ n.endpoint_count }} 条线路</span>
                    <span v-if="n.cost_label" class="pill neutral">{{ n.cost_label }}</span>
                    <span v-if="cold && !n.period_bytes" class="pill amber">闲置</span>
                  </span>
                  <UsageBar :value="n.used_percent" :tone="n.used_percent >= 98 ? 'red' : n.used_percent >= 85 ? 'amber' : undefined" />
                  <small>{{ n.traffic_quota_bytes ? '配额 ' + share(n.used_percent) + ' · ' + size(n.traffic_used_bytes) + ' / ' + size(n.traffic_quota_bytes) : '配额不限量' }}</small>
                </AnalyticsRank>
                <p v-if="!nodes.length" class="analytics-empty">暂无节点记录</p>
              </div>
            </section>

            <!-- Region & Protocol Breakdown Tile -->
            <BreakdownCard
              v-else-if="tile.id === 'breakdown'"
              :regions="data.region_breakdown"
              :protocols="data.protocol_breakdown"
              :routes="data.route_breakdown"
            />

            <!-- Peak Hours Tile -->
            <PeakHoursCard v-else-if="tile.id === 'peak_hours'" :hours="data.peak_hours" />

            <!-- Node Alerts Tile -->
            <section v-else-if="tile.id === 'node_alerts'" class="glass panel">
              <header class="card-head">
                <div class="card-title"><ShieldCheck :size="19" /><h2>节点配额告警</h2></div>
                <span class="count">{{ data.node_alerts.length }}</span>
              </header>
              <div v-if="data.node_alerts.length" class="alert-list">
                <div v-for="n in data.node_alerts" :key="n.code">
                  <span class="tile" :class="n.used_percent >= 98 || n.status === 'paused_quota' ? 'red' : 'amber'">
                    <CircleAlert :size="19" />
                  </span>
                  <div><b>{{ n.name }}</b><small>{{ n.code.toUpperCase() }}</small></div>
                  <strong>{{ share(n.used_percent) }}</strong>
                  <span class="pill" :class="n.used_percent >= 98 || n.status === 'paused_quota' ? 'red' : 'amber'">
                    {{ n.status === 'paused_quota' ? '配额暂停' : n.used_percent >= 98 ? '配额临界' : '配额预警' }}
                  </span>
                </div>
              </div>
              <div v-else class="healthy"><ShieldCheck :size="19" />当前没有节点配额告警</div>
            </section>
          </div>
        </div>

        <section v-else class="glass panel bento-all-hidden">
          <LayoutGrid :size="22" />
          <p>当前所有仪表盘磁贴均已隐藏</p>
          <button v-if="editingLayout" class="btn mini primary" type="button" @click="resetDraftLayout">
            <RotateCcw :size="14" />恢复默认布局
          </button>
          <button v-else class="btn mini primary" type="button" @click="enterEditMode">
            <LayoutGrid :size="14" />自定义布局
          </button>
        </section>
      </template>
    </LoadState>

    <Modal v-if="selected" :title="selected.kind === 'user' ? '用户用量详情' : '线路用量详情'" wide @close="selected = undefined">
      <div ref="detailBody">
        <UserAnalyticsDrawer
          v-if="selected.kind === 'user'"
          :id="selected.id"
          :name="selected.name"
          v-model:range="drawerRange"
          @endpoint="(id, name) => openDetail('endpoint', id, name)"
        />
        <EndpointAnalyticsDrawer
          v-else
          :id="selected.id"
          :name="selected.name"
          v-model:range="drawerRange"
          @user="(id, name) => openDetail('user', id, name)"
        />
      </div>
    </Modal>
  </div>
</template>
