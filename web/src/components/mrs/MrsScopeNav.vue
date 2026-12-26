<script setup lang="ts">
import { computed, ref } from 'vue'
import { Layers, Plus, Search, UsersRound } from 'lucide-vue-next'
import type { MRSLayerDetail, MRSLayerSummary, MRSUserDetailResponse, UserMRSSummary } from '../../types'

const props = defineProps<{
  users: UserMRSSummary[]
  drafts: Record<number, MRSUserDetailResponse>
  selectedUid?: string
  loading: boolean
  error: string
  globalActive: boolean
  layers?: MRSLayerSummary[]
  layerDrafts?: Record<number, MRSLayerDetail>
  selectedLayerId?: number | null
  layerActive?: boolean
}>()
const emit = defineEmits<{
  select: [id?: number]
  selectLayer: [id: number]
  createLayer: []
  retry: []
}>()
const search = ref('')
const query = computed(() => search.value.trim().toLowerCase())

const layerRows = computed(() => (props.layers ?? []).map(item => {
  const draft = props.layerDrafts?.[item.id]
  return {
    ...item,
    name: draft?.name ?? item.name,
    enabled: draft?.enabled ?? item.enabled,
    userCount: draft?.user_ids.length ?? item.user_ids.length,
    proxies: draft?.override.custom_proxies.length ?? item.counts.proxies,
    groups: draft?.override.extra_groups.length ?? item.counts.groups,
    rules: draft?.override.extra_rules.length ?? item.counts.rules,
  }
}))

const rows = computed(() => props.users.map(item => {
  const cached = props.drafts[item.user_id]
  const draft = cached?.uid === item.uid ? cached : undefined
  const mode = draft?.mode ?? item.mode
  const config = mode === 'custom' ? draft?.override.custom_config : undefined
  const layerIds = draft?.layer_ids ?? item.layer_ids ?? []
  return {
    ...item,
    mode,
    layerCount: layerIds.length,
    matches: item.username.toLowerCase().includes(query.value),
    enabled: item.status !== 'disabled' && (draft?.enabled ?? item.enabled),
    providers: config?.proxy_providers.length ?? draft?.override.proxy_providers.length ?? item.extra_providers_count,
    groups: config?.proxy_groups.length ?? draft?.override.extra_groups.length ?? item.extra_groups_count,
    rules: config?.rules.length ?? draft?.override.extra_rules.length ?? item.extra_rules_count,
  }
}))
</script>

<template>
  <nav class="scope-nav glass" aria-label="MRS 配置范围">
    <button class="global-choice" :aria-pressed="globalActive" @click="emit('select')">
      <span class="global-icon"><Layers :size="20" /></span>
      <span><strong>全局默认模板<span class="desktop"> (Global)</span></strong><small class="desktop">全局基线</small></span>
    </button>

    <div class="list-heading desktop">
      <Layers :size="15" />
      <strong>叠加层</strong>
      <small>{{ layerRows.length }}</small>
      <button type="button" class="add-layer-btn" title="新建可复用叠加层" @click="emit('createLayer')">
        <Plus :size="13" />新建
      </button>
    </div>
    <div class="layer-list">
      <button v-for="item in layerRows" :key="'layer-' + item.id" class="user-choice layer-choice"
        :aria-pressed="!!layerActive && selectedLayerId === item.id" @click="emit('selectLayer', item.id)">
        <span class="user-line">
          <strong>{{ item.name || '未命名叠加层' }}</strong>
          <span class="mode desktop layer-users">{{ item.userCount }} 人</span>
        </span>
        <span class="user-meta">
          <span class="status" :class="{ on: item.enabled }" :title="item.enabled ? '已启用' : '已停用'">
            <i /><span class="desktop">{{ item.enabled ? '已启用' : '已停用' }}</span>
          </span>
          <small class="desktop">节 {{ item.proxies }} · 组 {{ item.groups }} · 规 {{ item.rules }}</small>
        </span>
      </button>
      <button v-if="layerActive && selectedLayerId === 0" class="user-choice layer-choice" aria-pressed="true" @click="emit('selectLayer', 0)">
        <span class="user-line"><strong>{{ layerDrafts?.[0]?.name || '新建叠加层' }}</strong><span class="mode desktop">未保存</span></span>
      </button>
      <button type="button" class="user-choice mobile-add-layer" @click="emit('createLayer')">
        <Plus :size="14" />新建叠加层
      </button>
      <small v-if="!layerRows.length && !(layerActive && selectedLayerId === 0)" class="desktop empty-layer-hint">可打包节点/组/规则，勾人即生效</small>
    </div>

    <div class="list-heading desktop"><UsersRound :size="15" /><strong>用户配置</strong><small>{{ users.length }}</small></div>
    <label class="search desktop"><Search :size="15" /><input v-model="search" type="search" aria-label="搜索用户" placeholder="搜索用户" /></label>
    <div class="scope-list">
      <button v-for="item in rows" :key="item.uid" class="user-choice"
        :class="{ filtered: !item.matches }" :aria-pressed="!globalActive && !layerActive && selectedUid === item.uid" @click="emit('select', item.user_id)">
        <span class="user-line">
          <strong>{{ item.username }}</strong>
          <span class="badges desktop">
            <span v-if="item.layerCount > 0 && item.mode !== 'custom'" class="mode layer-tag">层 {{ item.layerCount }}</span>
            <span class="mode">{{ item.mode === 'custom' ? '独立' : '继承' }}</span>
          </span>
        </span>
        <span class="user-meta"><span class="status" :class="{ on: item.enabled }" :title="item.enabled ? '已启用' : '已停用'">
          <i /><span class="desktop">{{ item.enabled ? '已启用' : '已停用' }}</span></span>
          <small class="desktop" :title="item.groups == null ? '选择用户后显示分组数' : undefined">源 {{ item.providers ?? 0 }} · 组 {{ item.groups ?? '—' }} · 规 {{ item.rules ?? 0 }}</small>
        </span>
      </button>
      <small v-if="error" role="alert">{{ error }} <button class="btn mini" @click="emit('retry')">重试</button></small>
      <small v-else-if="loading && !users.length" role="status">正在加载用户…</small>
      <small v-else-if="!users.length">暂无用户</small>
      <small v-else-if="!rows.some(item => item.matches)" class="desktop">无匹配用户</small>
    </div>
  </nav>
</template>

<style scoped>
.scope-nav { position: sticky; top: 0; align-self: start; display: flex; flex-direction: column; gap: 10px; padding: 12px; min-width: 0; max-height: calc(100dvh - 120px); }
.scope-list, .layer-list { display: flex; flex-direction: column; overflow-y: auto; overscroll-behavior: contain; gap: 3px; min-height: 0; padding: 3px; }
.layer-list { flex: 0 1 auto; max-height: 34%; }
.global-choice, .user-choice { border: 1px solid transparent; border-radius: 13px; text-align: left; }
button[aria-pressed]:hover { background: var(--hover); }
button[aria-pressed='true'] { background: var(--accent-bg); color: var(--accent); border-color: color-mix(in srgb, var(--accent) 26%, transparent); }
.global-choice { display: flex; align-items: center; gap: 10px; padding: 10px; }
.global-icon { display: grid; place-items: center; width: 36px; height: 36px; border-radius: 11px; background: var(--accent-bg); color: var(--accent); }
.global-choice small { font-size: 11px; }
.list-heading, .user-line, .user-meta, .status, .badges { display: flex; align-items: center; }
.list-heading { gap: 7px; padding: 10px 4px 0; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
.list-heading small { margin-left: auto; }
.add-layer-btn { display: inline-flex; align-items: center; gap: 3px; padding: 2px 7px; border-radius: 7px; font-size: 11px; color: var(--accent); background: var(--accent-bg); }
.add-layer-btn:hover { filter: brightness(0.96); }
.mobile-add-layer { display: none; }
.empty-layer-hint { padding: 2px 6px; font-size: 11px; color: var(--muted); }
.scope-nav .search input { width: 100%; }
.user-choice { padding: 8px 10px; }
.user-line, .user-meta { gap: 8px; justify-content: space-between; }
.user-line strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.badges { gap: 4px; flex-shrink: 0; }
.mode { flex-shrink: 0; font-size: 10px; border-radius: 6px; padding: 1px 6px; color: var(--muted); background: var(--hover); }
.layer-users, .layer-tag { color: #0f766e; background: color-mix(in srgb, #14b8a6 15%, transparent); }
.user-meta { margin-top: 4px; }
.user-meta small, .status { font-size: 11px; color: var(--muted); }
.status { gap: 5px; white-space: nowrap; }
.status i { width: 6px; height: 6px; border-radius: 50%; background: var(--quiet); }
.status.on i { background: var(--green); }
.filtered { display: none; }
@media (max-width: 1023px) {
  .scope-nav { position: relative; flex-direction: row; align-items: center; gap: 5px; padding: 6px; overflow-x: auto; max-height: none; border-radius: 15px; }
  .desktop { display: none; }
  .scope-list, .layer-list { display: contents; }
  .mobile-add-layer { display: inline-flex; color: var(--accent); background: var(--accent-bg); }
  .global-choice, .user-choice { display: inline-flex; flex: none; gap: 6px; align-items: center; padding: 6px 10px; white-space: nowrap; min-height: 32px; }
  .global-icon { width: auto; height: auto; background: transparent; }
  .global-icon svg { width: 15px; height: 15px; }
  .user-meta { margin: 0; }
}
</style>
