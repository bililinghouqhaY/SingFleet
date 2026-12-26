<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { Archive, Check, Copy, Eye, FileUp, Layers, Plus, RotateCw, Save, Trash2 } from 'lucide-vue-next'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import SubscriptionLink from '../components/SubscriptionLink.vue'
import MrsProvidersTab from '../components/mrs/MrsProvidersTab.vue'
import MrsGroupsTab from '../components/mrs/MrsGroupsTab.vue'
import MrsRulesTab from '../components/mrs/MrsRulesTab.vue'
import MrsRuleProvidersTab from '../components/mrs/MrsRuleProvidersTab.vue'
import MrsNetworkDnsTab from '../components/mrs/MrsNetworkDnsTab.vue'
import MrsPreviewModal from '../components/mrs/MrsPreviewModal.vue'
import MrsCloneModal from '../components/mrs/MrsCloneModal.vue'
import MrsScopeNav from '../components/mrs/MrsScopeNav.vue'
import { api, ApiError, createBackupSnapshot, errorText, importMrsYaml, items, notify, previewMrs, useAction, useResource } from '../lib/api'
import { explicitRuleUrls, mergeByName, providerError, redactPreviewText, redactPreviewYaml, reorderByName, templateProviderError } from '../lib/mrs'
import { createEmptyLayerDraft, fetchLayerDraft, fetchMrsDraft, foldLayersOntoConfig } from '../lib/mrsDraft'
import { useSecretLifetime } from '../lib/secrets'
import type { MRSConfig, MRSGlobalResponse, MRSLayerDetail, MRSLayerSummary, MRSPreviewResponse, MRSUserDetailResponse, UserMRSOverride, UserMRSSummary } from '../types'

const props = withDefaults(defineProps<{ variant?: 'mrs' | 'sub' }>(), { variant: 'mrs' })
const isSub = computed(() => props.variant === 'sub')
const apiBase = computed(() => isSub.value ? 'admin/sub-config' : 'admin/mrs')
const usersResource = computed(() => isSub.value ? 'sub-config/users' : 'mrs/users')
const studioName = computed(() => isSub.value ? '标准订阅' : 'MRS')
const modes = [{ id: 'inherit', label: '继承全局' }, { id: 'custom', label: '完全独立' }] as const
const tabs = computed(() => [
  ['providers', isSub.value ? '节点与订阅源' : '订阅源与节点'], ['groups', '策略组'], ['rules', '分流规则'],
  ['ruleProviders', isSub.value ? '规则集' : 'MRS 规则集'], ['network', 'DNS / 网络覆写'],
] as const)
const tab = ref<'providers' | 'groups' | 'rules' | 'ruleProviders' | 'network'>('providers')
const scope = ref<'global' | 'layer' | 'user'>('global')
const { busy, run } = useAction()
function saveSnapshot() {
  return run(async () => { await createBackupSnapshot(studioName.value + ' 快照', isSub.value ? 'sub' : 'mrs') }, '已为服务端订阅配置保存快照')
}
const savedConfig = ref<MRSConfig>()
const savedGlobal = ref('')
const savedUsers = reactive<Record<string, string>>({})
const savedLayers = reactive<Record<number, string>>({})
const globalConflict = ref(false)
function cloneConfig(config: MRSConfig): MRSConfig {
  return JSON.parse(JSON.stringify(config))
}
const { data: global, loading, error, load } = useResource(async () => {
  const value = await api<MRSGlobalResponse>(apiBase.value + '/global')
  value.config = explicitRuleUrls(value.config)
  savedConfig.value = cloneConfig(value.config)
  savedGlobal.value = globalSnapshot(value)
  globalConflict.value = false
  return value
}, null)
const { data: users, loading: loadingUsers, error: usersError, load: loadUsers } =
  useResource(async () => (await items<UserMRSSummary>(usersResource.value)).map(({
    user_id, uid, username, enabled, mode, node_prefix, tier, status, layer_ids,
    extra_providers_count, extra_proxies_count, extra_rules_count, extra_groups_count,
  }) => ({
    user_id, uid, username, enabled, mode, node_prefix, tier, status,
    layer_ids: Array.isArray(layer_ids) ? [...layer_ids] : [],
    extra_providers_count, extra_proxies_count, extra_rules_count, extra_groups_count,
  })), [])
const { data: layers, load: loadLayers } = useResource(async () => {
  try {
    return await items<MRSLayerSummary>((isSub.value ? 'sub-config' : 'mrs') + '/layers')
  } catch {
    return []
  }
}, [])
const selectedUid = ref<string>()
const drafts = reactive<Record<number, MRSUserDetailResponse>>({})
const selectedSummary = computed(() => users.value.find(item => item.uid === selectedUid.value))
const user = computed(() => {
  const summary = selectedSummary.value
  if (summary && drafts[summary.user_id]?.uid === summary.uid) return drafts[summary.user_id]
})
const conflicts = reactive(new Set<number>())
const loadingUser = ref(false)
const userError = ref('')
const linkVersion = ref(0)

const selectedLayerId = ref<number | null>(null)
const layerDrafts = reactive<Record<number, MRSLayerDetail>>({})
const layerConflicts = reactive(new Set<number>())
const loadingLayer = ref(false)
const layerError = ref('')
const layer = computed(() => selectedLayerId.value != null ? layerDrafts[selectedLayerId.value] : undefined)

function layerPayload(draft: MRSLayerDetail) {
  return {
    name: draft.name.trim(),
    description: draft.description.trim(),
    enabled: draft.enabled,
    sort_order: Number(draft.sort_order) || 0,
    user_ids: [...new Set(draft.user_ids)].sort((a, b) => a - b),
    override: { ...draft.override, custom_config: null },
  }
}

async function ensureLayersCached(ids: number[]) {
  const missing = ids.filter(id => id > 0 && !layerDrafts[id])
  if (!missing.length) return
  await Promise.all(missing.map(async id => {
    try {
      const detail = await fetchLayerDraft(id, props.variant)
      if (!layerDrafts[id]) {
        layerDrafts[id] = detail
        savedLayers[id] = JSON.stringify(layerPayload(detail))
      }
    } catch {
      // ignore unavailable layer when rendering baseline preview
    }
  }))
}

let layerRequest = 0
async function selectLayer(id: number, reload = false) {
  const request = ++layerRequest
  selectedLayerId.value = id
  layerError.value = ''
  if (id === 0) {
    if (!layerDrafts[0]) {
      layerDrafts[0] = createEmptyLayerDraft(props.variant)
      savedLayers[0] = ''
    }
    loadingLayer.value = false
    return
  }
  loadingLayer.value = reload || !layerDrafts[id]
  if (!loadingLayer.value) return
  try {
    const value = await fetchLayerDraft(id, props.variant)
    if (request === layerRequest) {
      layerDrafts[id] = value
      savedLayers[id] = JSON.stringify(layerPayload(value))
      layerConflicts.delete(id)
    }
  } catch (e) {
    if (request !== layerRequest) return
    layerError.value = errorText(e)
  } finally {
    if (request === layerRequest) loadingLayer.value = false
  }
}

async function startCreateLayer(prefillName = '', prefillOverride?: Partial<UserMRSOverride>, prefillUserIds: number[] = []) {
  if (!canLeaveText() || (dirty.value && !window.confirm('当前配置有未保存的修改，切换后将保留此草稿。继续切换？'))) return
  layerDrafts[0] = createEmptyLayerDraft(props.variant, prefillName, prefillOverride, prefillUserIds)
  savedLayers[0] = ''
  layerConflicts.delete(0)
  selectedLayerId.value = 0
  layerError.value = ''
  loadingLayer.value = false
  scope.value = 'layer'
  await nextTick()
  if (editor.value) editor.value.scrollTop = 0
}

function toggleLayerUser(uid: number) {
  if (!layer.value) return
  const list = layer.value.user_ids
  layer.value.user_ids = list.includes(uid) ? list.filter(id => id !== uid) : [...list, uid]
}

function toggleUserLayer(layerId: number) {
  if (!user.value) return
  const current = user.value.layer_ids ?? []
  const next = current.includes(layerId) ? current.filter(id => id !== layerId) : [...current, layerId]
  user.value.layer_ids = next
  if (next.includes(layerId)) void ensureLayersCached([layerId])
}

const userHasExtractableOverrides = computed(() => {
  const ov = inherited.value
  if (!ov) return false
  return ov.proxy_providers.length > 0 || ov.custom_proxies.length > 0 || ov.extra_groups.length > 0 ||
    ov.extra_rules.length > 0 || ov.extra_rule_providers.length > 0 ||
    ov.extra_nameserver_policy.length > 0 || ov.extra_fake_ip_filter.length > 0 || ov.extra_hosts.length > 0
})

async function extractUserToLayer() {
  if (!user.value || !inherited.value) return
  const suggested = user.value.username + ' 叠加层'
  const rawName = window.prompt('请输入新叠加层名称（将复制当前用户的个人覆写并自动勾选该用户）：', suggested)
  if (rawName == null) return
  const name = rawName.trim()
  if (!name) return
  const cloned: UserMRSOverride = JSON.parse(JSON.stringify(inherited.value))
  cloned.custom_config = null
  await startCreateLayer(name, cloned, [user.value.user_id])
  notify('已载入新叠加层草稿，可继续勾选其他适用用户后点击保存')
}
function rotateMrsLink() {
  const profile = selectedSummary.value
  const confirmMsg = isSub.value
    ? '为「' + profile?.username + '」轮换标准订阅链接？旧标准订阅链接将失效，MRS 链接保持不变。'
    : '为「' + profile?.username + '」轮换 MRS 聚合订阅链接？旧 MRS 链接将失效，标准订阅链接保持不变。'
  if (!profile?.uid || !window.confirm(confirmMsg)) return
  return run(async () => {
    await api('admin/users/' + profile.user_id + '/rotate-token', 'POST', { scope: isSub.value ? 'sub' : 'mrs', expected_uid: profile.uid })
    linkVersion.value++
    await loadUsers()
  }, studioName.value + ' 订阅链接已轮换')
}
let detailRequest = 0
async function selectUser(id: number, reload = false) {
  const summary = users.value.find(item => item.user_id === id)
  if (!summary) return
  const request = ++detailRequest
  selectedUid.value = summary.uid
  userError.value = ''
  loadingUser.value = reload || drafts[id]?.uid !== summary.uid
  if (!loadingUser.value) {
    void ensureLayersCached(drafts[id]?.layer_ids ?? [])
    return
  }
  try {
    const value = await fetchMrsDraft(id, summary.uid, props.variant)
    if (request === detailRequest) {
      drafts[id] = value
      savedUsers[value.uid] = JSON.stringify(userPayload(drafts[id]))
      summary.enabled = value.enabled
      conflicts.delete(id)
      void ensureLayersCached(value.layer_ids ?? [])
    }
  } catch (e) {
    if (request !== detailRequest) return
    if (e instanceof ApiError && e.status === 409) {
      await loadUsers()
      if (request !== detailRequest) return
      if (!selectedSummary.value) {
        notify('用户列表已变化，请重新选择用户', true)
        return
      }
    }
    userError.value = errorText(e)
  } finally {
    if (request === detailRequest) loadingUser.value = false
  }
}
watch(() => [user.value, user.value?.mode, savedConfig.value] as const, ([profile, mode, config]) => {
  if (profile && mode === 'custom' && !profile.override.custom_config && config)
    profile.override.custom_config = cloneConfig(config)
}, { flush: 'sync' })

const full = computed(() => scope.value === 'global' ? global.value?.config :
  scope.value === 'user' && user.value?.mode === 'custom' ? user.value.override.custom_config : null)
const inherited = computed(() => scope.value === 'user' && user.value?.mode === 'inherit' ? user.value.override : null)
const activeLayerOverride = computed(() => scope.value === 'layer' ? layer.value?.override ?? null : null)
const effectiveOverride = computed(() => scope.value === 'layer' ? activeLayerOverride.value : inherited.value)

const userBaselineConfig = computed<MRSConfig | undefined>(() => {
  const base = savedConfig.value
  if (!base) return undefined
  if (scope.value !== 'user' || !user.value || user.value.mode !== 'inherit') return base
  const ids = user.value.layer_ids ?? []
  if (!ids.length) return base
  const ordered = layers.value
    .filter(item => ids.includes(item.id) && item.enabled)
    .map(item => layerDrafts[item.id])
    .filter((d): d is MRSLayerDetail => !!d)
  if (!ordered.length) return base
  return foldLayersOntoConfig(base, ordered)
})

const counts = computed(() => {
  const config = full.value
  const overlay = effectiveOverride.value
  const dns = config?.dns
  const dnsCount = dns
    ? (dns.fake_ip_filter ?? []).length + (dns.nameserver_policy ?? []).length + (dns.hosts ?? []).length +
      (dns.default_nameserver ?? []).length + (dns.proxy_server_nameserver ?? []).length +
      (dns.nameserver ?? []).length + (dns.direct_nameserver ?? []).length
    : (overlay?.extra_fake_ip_filter ?? []).length + (overlay?.extra_nameserver_policy ?? []).length + (overlay?.extra_hosts ?? []).length
  return {
    providers: (config?.builtin_provider ? 1 : 0) + (config?.proxy_providers ?? overlay?.proxy_providers ?? []).length +
      (config?.custom_proxies ?? overlay?.custom_proxies ?? []).length,
    groups: (config?.proxy_groups ?? overlay?.extra_groups ?? []).length,
    rules: (config?.rules ?? overlay?.extra_rules ?? []).length,
    ruleProviders: (config?.rule_providers ?? overlay?.extra_rule_providers ?? []).length,
    network: dnsCount,
  }
})
const urlError = computed(() => {
  const providers = full.value?.proxy_providers ?? effectiveOverride.value?.proxy_providers ?? []
  const rules = full.value?.rule_providers ?? effectiveOverride.value?.extra_rule_providers ?? []
  return providerError(providers, rules, full.value?.builtin_provider)
})
const groupNames = computed(() => {
  const overlay = effectiveOverride.value
  const baseGroups = (scope.value === 'user' ? userBaselineConfig.value?.proxy_groups : savedConfig.value?.proxy_groups) ?? []
  const groups = full.value
    ? (full.value.proxy_groups ?? [])
    : reorderByName(
        mergeByName(baseGroups, overlay?.extra_groups ?? [], g => g.name),
        overlay?.group_order,
        g => g.name,
      ).filter(group => !overlay?.disabled_groups?.includes(group.name))
  return [...new Set(groups.filter(g => g.enabled).map(g => g.name))]
})
const customProxyNames = computed(() => {
  const overlay = effectiveOverride.value
  const baseProxies = (scope.value === 'user' ? userBaselineConfig.value?.custom_proxies : savedConfig.value?.custom_proxies) ?? []
  const proxies = full.value
    ? (full.value.custom_proxies ?? [])
    : reorderByName(
        mergeByName(baseProxies, overlay?.custom_proxies ?? [], p => p.name),
        overlay?.custom_proxy_order,
        p => p.name,
      ).filter(p => !overlay?.disabled_custom_proxies?.includes(p.name))
  return [...new Set(proxies.filter(p => p.enabled && p.name).map(p => p.name))]
})
const providerNames = computed(() => {
  const config = full.value ?? (scope.value === 'user' ? userBaselineConfig.value : savedConfig.value)
  const overlay = effectiveOverride.value
  const merged = overlay
    ? mergeByName(config?.proxy_providers ?? [], overlay.proxy_providers ?? [], p => p.name)
      .filter(p => !overlay.disabled_providers?.includes(p.name))
    : (config?.proxy_providers ?? [])
  const names = merged.filter(p => p.enabled).map(p => p.name)
  if (!isSub.value && config?.builtin_provider?.enabled) names.unshift(config.builtin_provider.name)
  return [...new Set(names)]
})
function userPayload(profile: MRSUserDetailResponse) {
  const { enabled, mode, node_prefix, override, layer_ids } = profile
  return {
    enabled,
    mode,
    node_prefix,
    ...(layer_ids !== undefined ? { layer_ids: [...new Set(layer_ids)].sort((a, b) => a - b) } : {}),
    override: { ...override, custom_config: mode === 'custom' ? override.custom_config : null },
  }
}
function panelRouting(value: MRSGlobalResponse) {
  const { panel_domain, panel_proxy_group, panel_node_filter } = value
  return { panel_domain, panel_proxy_group, panel_node_filter }
}
function globalSnapshot(value: MRSGlobalResponse) {
  return JSON.stringify([value.config, panelRouting(value)])
}
const dirty = computed(() => {
  if (scope.value === 'global') return !!global.value && globalSnapshot(global.value) !== savedGlobal.value
  if (scope.value === 'layer') return !!layer.value && (layer.value.id === 0 || JSON.stringify(layerPayload(layer.value)) !== savedLayers[layer.value.id])
  return !!user.value && JSON.stringify(userPayload(user.value)) !== savedUsers[user.value.uid]
})
const ruleEditor = ref<InstanceType<typeof MrsRulesTab>>()
const editor = ref<HTMLElement>()
const cloneOpen = ref(false)
function applyCopy(value: UserMRSOverride) {
  if (!user.value || !inherited.value) return
  const changed = JSON.stringify(inherited.value) !== JSON.stringify(value)
  user.value.override = value
  cloneOpen.value = false
  notify(changed ? '复制完成，请检查草稿后保存' : '勾选的内容与当前草稿相同')
}
let switchRequest = 0
let retainedScroll = 0
function canLeaveText() {
  return !ruleEditor.value?.pending || window.confirm('批量规则文本尚未应用，离开将放弃这些文本修改。继续？')
}
async function switchScope(id?: number) {
  if (id === undefined ? scope.value === 'global' : scope.value === 'user' && id === selectedSummary.value?.user_id) return
  if (!canLeaveText() || (dirty.value && !window.confirm('当前配置有未保存的修改，切换后将保留此草稿。继续切换？'))) return
  const request = ++switchRequest
  if (!loadingUser.value && !loadingLayer.value) retainedScroll = editor.value?.scrollTop ?? 0
  if (id === undefined) {
    ++detailRequest
    loadingUser.value = false
    scope.value = 'global'
  } else {
    scope.value = 'user'
    await selectUser(id)
  }
  await nextTick()
  if (request === switchRequest && editor.value) editor.value.scrollTop = retainedScroll
}
async function switchToLayer(id: number) {
  if (scope.value === 'layer' && selectedLayerId.value === id) return
  if (!canLeaveText() || (dirty.value && !window.confirm('当前配置有未保存的修改，切换后将保留此草稿。继续切换？'))) return
  const request = ++switchRequest
  scope.value = 'layer'
  await selectLayer(id)
  await nextTick()
  if (request === switchRequest && editor.value) editor.value.scrollTop = 0
}
function switchTab(id: typeof tab.value) {
  if (id === tab.value || !canLeaveText()) return
  tab.value = id
  if (editor.value) editor.value.scrollTop = 0
}
const saveBlocked = computed(() => !!urlError.value || (scope.value === 'global'
  ? globalConflict.value || global.value?.updated_at == null
  : scope.value === 'layer'
    ? loadingLayer.value || !!layerError.value || !layer.value || !layer.value.name.trim() || layerConflicts.has(layer.value.id)
    : loadingUser.value || !!userError.value || user.value?.updated_at == null ||
      user.value.uid !== selectedSummary.value?.uid || conflicts.has(user.value.user_id)))
function save() {
  if (saveBlocked.value) return
  return run(async () => {
    if (scope.value === 'global' && global.value) {
      const draft = global.value
      try {
        const result = await api<{ updated_at: number }>(apiBase.value + '/global', 'PUT', {
          expected_updated_at: draft.updated_at, config: draft.config, ...panelRouting(draft),
        })
        draft.updated_at = result.updated_at
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        globalConflict.value = true
        return
      }
      savedConfig.value = cloneConfig(draft.config)
      savedGlobal.value = globalSnapshot(draft)
      notify('全局' + studioName.value + '模板已保存')
    } else if (scope.value === 'layer' && layer.value) {
      const draft = layer.value
      const payload = layerPayload(draft)
      try {
        const saved = draft.id === 0
          ? await api<MRSLayerDetail>(apiBase.value + '/layers', 'POST', payload)
          : await api<MRSLayerDetail>(apiBase.value + '/layers/' + draft.id, 'PUT', {
              ...payload,
              expected_updated_at: draft.updated_at,
            })
        if (draft.id === 0) delete layerDrafts[0]
        layerDrafts[saved.id] = {
          ...saved,
          user_ids: [...(saved.user_ids ?? [])],
          override: saved.override,
        }
        savedLayers[saved.id] = JSON.stringify(layerPayload(layerDrafts[saved.id]))
        selectedLayerId.value = saved.id
        layerConflicts.delete(saved.id)
        // Refresh cached user drafts' layer_ids if unmodified so switching to a bound user shows fresh bindings.
        for (const key of Object.keys(drafts)) {
          const uid = Number(key)
          const cached = drafts[uid]
          if (cached && JSON.stringify(userPayload(cached)) === savedUsers[cached.uid]) {
            delete drafts[uid]
          }
        }
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        if (draft.id > 0) layerConflicts.add(draft.id)
        throw e
      }
      notify('叠加层「' + payload.name + '」已保存，已为 ' + payload.user_ids.length + ' 位用户生效')
      await Promise.all([loadLayers(), loadUsers()])
      return
    } else if (user.value) {
      const profile = user.value
      try {
        const live = (await items<UserMRSSummary>(usersResource.value)).find(row => row.user_id === profile.user_id)
        if (!live || live.uid !== profile.uid) throw new ApiError(409, '用户已变更')
        const enabled = live.status !== 'disabled' && profile.enabled
        const result = await api<{ updated_at: number }>(apiBase.value + '/users/' + profile.user_id + '?expected_uid=' + encodeURIComponent(profile.uid), 'PUT', {
          ...userPayload(profile), enabled, expected_uid: profile.uid, expected_updated_at: profile.updated_at,
        })
        profile.updated_at = result.updated_at
        profile.enabled = enabled
        savedUsers[profile.uid] = JSON.stringify(userPayload(profile))
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        conflicts.add(profile.user_id)
        await loadUsers()
        if (!users.value.some(row => row.uid === profile.uid)) notify('用户列表已变化，请重新选择用户', true)
        return
      }
      notify('用户配置已保存')
      await Promise.all([loadUsers(), loadLayers()])
      return
    }
    await loadUsers()
  })
}
function deleteCurrentLayer() {
  const draft = layer.value
  if (!draft) return
  if (draft.id === 0) {
    delete layerDrafts[0]
    selectedLayerId.value = null
    scope.value = 'global'
    return
  }
  if (!window.confirm('删除叠加层「' + draft.name + '」？已勾选该层的 ' + draft.user_ids.length + ' 位用户将自动移除此层叠加。')) return
  return run(async () => {
    await api(apiBase.value + '/layers/' + draft.id, 'DELETE')
    delete layerDrafts[draft.id]
    delete savedLayers[draft.id]
    layerConflicts.delete(draft.id)
    for (const key of Object.keys(drafts)) {
      const uid = Number(key)
      const cached = drafts[uid]
      if (cached && cached.layer_ids?.includes(draft.id)) {
        cached.layer_ids = cached.layer_ids.filter(id => id !== draft.id)
        if (JSON.stringify(userPayload(cached)) !== savedUsers[cached.uid]) {
          savedUsers[cached.uid] = JSON.stringify(userPayload(cached))
        }
      }
    }
    selectedLayerId.value = null
    scope.value = 'global'
    await Promise.all([loadLayers(), loadUsers()])
  }, '叠加层已删除')
}
const importOpen = ref(false)
const yamlInput = ref('')
const importWarnings = ref<string[]>([])
const importLifetime = useSecretLifetime(() => {
  importOpen.value = false
  yamlInput.value = ''
})
function readFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (file) run(async () => {
    if (file.size > 512 * 1024) throw new Error('模板文件超过 512 KB 大小限制')
    const current = importLifetime.guard()
    const text = await file.text()
    if (current()) yamlInput.value = text
  })
  input.value = ''
}
function importYaml() {
  run(async () => {
    if (!global.value) return
    const current = importLifetime.guard()
    const yamlError = templateProviderError(yamlInput.value)
    if (yamlError) throw new Error(yamlError)
    try {
      const result = await importMrsYaml(yamlInput.value, props.variant)
      if (!current()) return
      const { proxy_providers, rule_providers, builtin_provider } = result.config
      const error = providerError(proxy_providers ?? [], rule_providers ?? [], builtin_provider)
      if (error) throw new Error(error)
      global.value.config = explicitRuleUrls(result.config)
      importWarnings.value = (result.warnings ?? []).map(redactPreviewText)
      importOpen.value = false
      yamlInput.value = ''
      notify(importWarnings.value.length ? 'YAML 已导入 · ' + importWarnings.value.join('；') : 'YAML 已载入编辑器，请检查后保存')
    } catch (e) {
      throw new Error(redactPreviewText(errorText(e)))
    }
  })
}
const previewOpen = ref(false)
const previewLoading = ref(false)
const preview = ref<MRSPreviewResponse>()
const previewError = ref('')
let previewRequest = 0
function closePreview() {
  ++previewRequest
  previewOpen.value = false
  preview.value = undefined
  previewError.value = ''
}
useSecretLifetime(closePreview)
onBeforeUnmount(() => { ++detailRequest; ++layerRequest })
async function showPreview() {
  if (urlError.value || !global.value) return
  const request = ++previewRequest
  previewOpen.value = true
  previewLoading.value = true
  previewError.value = ''
  preview.value = undefined
  try {
    const profile = user.value
    const draft = scope.value === 'layer' && layer.value
      ? { layer_override: layerPayload(layer.value).override }
      : scope.value === 'user' && profile
        ? {
            user_id: profile.user_id,
            expected_uid: profile.uid,
            mode: profile.mode,
            node_prefix: profile.node_prefix,
            user_override: userPayload(profile).override,
            ...(profile.layer_ids !== undefined ? { layer_ids: profile.layer_ids } : {}),
          }
        : { global_config: global.value.config, ...panelRouting(global.value) }
    const result = await previewMrs(draft, props.variant)
    if (request === previewRequest) preview.value = {
      stats: result.stats,
      yaml: redactPreviewYaml(result.yaml),
      warnings: (result.warnings ?? []).map(redactPreviewText),
      validation: result.validation ? {
        ...result.validation,
        error: result.validation.error ? redactPreviewText(result.validation.error) : undefined,
      } : undefined,
    }
  } catch (e) {
    if (request === previewRequest) previewError.value = redactPreviewText(errorText(e))
  } finally {
    if (request === previewRequest) previewLoading.value = false
  }
}
</script>

<template>
  <LoadState :loading="loading" :error="error" @retry="load">
    <fieldset v-if="global" class="mrs-fieldset" :disabled="busy" :aria-label="studioName + ' 配置工作区'">
      <div class="mrs-studio">
      <MrsScopeNav :users="users" :drafts="drafts" :selected-uid="selectedSummary?.uid" :global-active="scope === 'global'"
        :layers="layers" :layer-drafts="layerDrafts" :selected-layer-id="selectedLayerId" :layer-active="scope === 'layer'"
        :loading="loadingUsers" :error="usersError"
        @select="switchScope" @select-layer="switchToLayer" @create-layer="startCreateLayer()" @retry="loadUsers" />
      <div class="workspace">
        <header class="workspace-head glass">
          <div class="action-bar">
            <h1>{{
              scope === 'global'
                ? (isSub ? '标准订阅 · 全局默认模板' : 'MRS · 全局默认模板')
                : scope === 'layer'
                  ? ('叠加层：' + (layer?.name || '新建叠加层'))
                  : '用户：' + (selectedSummary?.username ?? '用户已变更')
            }}</h1>
            <div v-if="scope === 'global' || (scope === 'layer' && layer && !loadingLayer && !layerError) || (scope === 'user' && user && !loadingUser && !userError)" class="actions">
              <button v-if="scope === 'global'" class="btn mini" @click="importOpen = true"><FileUp :size="15" />导入 YAML</button>
              <button v-if="scope !== 'layer'" class="btn mini" title="为服务端已保存的订阅配置创建快照" @click="saveSnapshot"><Archive :size="15" />保存快照</button>
              <button v-if="inherited && userHasExtractableOverrides" class="btn mini" :disabled="ruleEditor?.pending" title="把该用户的个人覆写抽成可复用叠加层，方便直接勾选分享给其他人" @click="extractUserToLayer">
                <Layers :size="15" />抽为叠加层
              </button>
              <button v-if="inherited" class="btn mini" :disabled="users.length < 2 || ruleEditor?.pending" @click="cloneOpen = true"><Copy :size="15" />从其他用户复制</button>
              <button v-if="scope === 'layer' && layer" class="btn mini danger-text" @click="deleteCurrentLayer"><Trash2 :size="15" />{{ layer.id === 0 ? '取消新建' : '删除叠加层' }}</button>
              <button class="btn mini" :disabled="!!urlError || ruleEditor?.pending" @click="showPreview"><Eye :size="15" />实时预览</button>
              <button class="btn mini primary" :title="dirty || ruleEditor?.pending ? '当前有未保存的修改' : '保存当前配置'"
                :disabled="saveBlocked || ruleEditor?.pending" @click="save">
                <Save :size="15" />保存<span v-if="dirty || ruleEditor?.pending" class="dirty-dot" aria-label="有未保存的修改" />
              </button>
            </div>
          </div>
          <div v-if="scope === 'user' && user && !loadingUser && !userError" class="settings-bar">
            <label class="check-row enable"><input type="checkbox" :checked="selectedSummary?.status !== 'disabled' && user.enabled"
              :disabled="selectedSummary?.status === 'disabled'" @change="user.enabled = ($event.target as HTMLInputElement).checked" />启用</label>
            <div class="mode-switch" role="group" aria-label="配置模式">
              <button v-for="option in modes" :key="option.id" :aria-pressed="user.mode === option.id"
                @click="user.mode !== option.id && canLeaveText() && (user.mode = option.id)">{{ option.label }}</button>
            </div>
            <div v-if="selectedSummary?.enabled && selectedSummary.status === 'active'" class="link-actions">
              <SubscriptionLink :key="user.uid + '-' + linkVersion" :label="user.username + (isSub ? ' 的标准订阅链接' : ' 的 MRS 链接')"
                :user-id="user.user_id" :uid="user.uid" :kind="isSub ? 'standard' : 'mrs'" />
              <button class="icon" :title="'轮换' + studioName + '链接'" :aria-label="'轮换' + studioName + '链接'" @click="rotateMrsLink"><RotateCw :size="15" /></button>
            </div>
          </div>
          <div class="studio-tabs" role="group" aria-label="配置分类">
            <button v-for="[id, title] in tabs" :key="id" :aria-pressed="tab === id" @click="switchTab(id)">
              {{ title }}<span class="count">{{ (loadingUser && scope === 'user') || (loadingLayer && scope === 'layer') ? '…' : counts[id] }}</span>
            </button>
          </div>
        </header>
        <div ref="editor" class="editor-scroll" tabindex="0" aria-label="配置编辑区">
          <div v-if="scope === 'global' && (globalConflict || global.updated_at == null)" class="help-box" role="alert">
            {{ globalConflict ? '全局模板或面板路由已被修改，当前草稿已保留。' : '服务器未提供全局配置版本，暂时无法保存。' }}
            <button class="btn mini" @click="load">放弃草稿并重新加载</button>
          </div>
          <div v-if="scope === 'layer' && layer && layerConflicts.has(layer.id)" class="help-box" role="alert">
            其他管理员已修改此叠加层。当前草稿已保留。
            <button class="btn mini" @click="selectLayer(layer.id, true)">放弃草稿并重新加载</button>
          </div>
          <div v-if="scope === 'user' && user && (conflicts.has(user.user_id) || user.updated_at == null)" class="help-box" role="alert">
            {{ conflicts.has(user.user_id) ? '其他管理员已修改此用户的配置。当前草稿已保留。' : '未取得配置版本，暂时无法保存。' }}
            <button class="btn mini" @click="selectUser(user.user_id, true)">放弃草稿并重新加载</button>
          </div>
          <details v-if="scope === 'global'" class="routing glass">
            <summary>隐身面板与订阅地址</summary>
            <div class="form-grid">
              <label>隐身面板域名<input v-model.trim="global.panel_domain" placeholder="dash.example.com" /></label>
              <label>面板专线分组名<input v-model.trim="global.panel_proxy_group" placeholder="SingPlane 面板专线" /></label>
              <label>面板专线节点正则<input v-model="global.panel_node_filter" class="mono" spellcheck="false" placeholder="(?i)panel|control|edge-1" /></label>
            </div>
            <p>标准节点订阅 <code>https://{{ global.sub_domain || '{sub_domain}' }}/sub/{token}</code><br>
              MRS 聚合订阅 <code>https://{{ global.sub_domain || '{sub_domain}' }}/mrs/{token}</code></p>
          </details>
          <p v-if="urlError" class="danger-text" role="alert">{{ urlError }}</p>
          <details v-if="scope === 'global' && importWarnings.length" class="routing glass">
            <summary>导入提示（{{ importWarnings.length }}）</summary>
            <ul><li v-for="(warning, i) in importWarnings" :key="i">{{ warning }}</li></ul>
          </details>
          <LoadState v-if="scope === 'layer'" :loading="loadingLayer" :error="layerError" :empty="!layer" empty-text="请选择或新建叠加层"
            @retry="selectedLayerId != null && selectLayer(selectedLayerId, true)">
            <div v-if="layer && savedConfig" :key="'layer-' + layer.id">
              <section class="glass panel layer-meta-card">
                <div class="layer-meta-grid">
                  <label>叠加层名称<input v-model="layer.name" maxlength="64" placeholder="例如：公司内网 / 流媒体增强" /></label>
                  <label>备注说明<input v-model="layer.description" maxlength="256" placeholder="可选：简述此叠加层用途" /></label>
                  <label class="sort-field">叠加顺序<input v-model.number="layer.sort_order" type="number" min="0" max="100000" title="数值越小越先叠加" /></label>
                </div>
                <div class="layer-flags">
                  <label class="check-row"><input v-model="layer.enabled" type="checkbox" />启用此叠加层</label>
                </div>
                <div class="layer-bind-box">
                  <div class="layer-bind-head">
                    <strong>直接勾选适用用户（已选 {{ layer.user_ids.length }} / {{ users.length }}）</strong>
                    <div class="bind-actions">
                      <button type="button" class="btn mini" @click="layer.user_ids = users.map(u => u.user_id)">全选</button>
                      <button type="button" class="btn mini" @click="layer.user_ids = []">清空</button>
                    </div>
                  </div>
                  <p class="hint">勾选后的用户保存即实时叠加生效；后续修改本层的节点、策略组、规则或 DNS，所有已勾选用户自动同步。</p>
                  <div class="user-chips" role="group" aria-label="绑定适用用户">
                    <button v-for="u in users" :key="u.uid" type="button" class="user-chip"
                      :aria-pressed="layer.user_ids.includes(u.user_id)" @click="toggleLayerUser(u.user_id)">
                      <Check v-if="layer.user_ids.includes(u.user_id)" :size="13" />
                      <span>{{ u.username }}</span>
                    </button>
                  </div>
                </div>
              </section>

              <MrsProvidersTab v-if="tab === 'providers'" :variant="variant" mode="user" :hide-builtin-prefix="true"
                v-model:proxy-providers="layer.override.proxy_providers" :global-proxy-providers="savedConfig.proxy_providers"
                v-model:disabled-providers="layer.override.disabled_providers"
                v-model:custom-proxies="layer.override.custom_proxies" :global-custom-proxies="savedConfig.custom_proxies"
                v-model:disabled-custom-proxies="layer.override.disabled_custom_proxies" v-model:custom-proxy-order="layer.override.custom_proxy_order" />
              <MrsGroupsTab v-else-if="tab === 'groups'" mode="user" v-model:groups="layer.override.extra_groups"
                :global-groups="savedConfig.proxy_groups" v-model:disabled-groups="layer.override.disabled_groups"
                v-model:group-order="layer.override.group_order" :available-group-names="groupNames"
                :available-provider-names="providerNames" :available-proxy-names="customProxyNames" />
              <MrsRulesTab ref="ruleEditor" v-else-if="tab === 'rules'" mode="user" v-model:rules="layer.override.extra_rules"
                :global-rules="savedConfig.rules" v-model:disabled-rules="layer.override.disabled_rules" :target-groups="groupNames" />
              <MrsRuleProvidersTab v-else-if="tab === 'ruleProviders'" mode="user" v-model:providers="layer.override.extra_rule_providers"
                :global-providers="savedConfig.rule_providers" v-model:disabled-providers="layer.override.disabled_rule_providers" />
              <MrsNetworkDnsTab v-else mode="user" v-model:extra-fake-ip-filter="layer.override.extra_fake_ip_filter"
                v-model:extra-nameserver-policy="layer.override.extra_nameserver_policy" v-model:extra-hosts="layer.override.extra_hosts" />
            </div>
          </LoadState>

          <LoadState v-else :loading="scope === 'user' && loadingUser" :error="scope === 'user' ? userError : ''"
            :empty="scope === 'user' && !user" empty-text="请选择有效用户" @retry="selectedSummary && selectUser(selectedSummary.user_id, true)">
            <div :key="scope === 'global' ? 'global' : user?.uid + '-' + user?.mode">
              <section v-if="scope === 'user' && inherited && user" class="glass panel user-layers-bar">
                <div class="layer-bind-head">
                  <strong><Layers :size="15" /> 已叠加的配置层</strong>
                  <button type="button" class="btn mini" @click="startCreateLayer('', undefined, [user.user_id])">
                    <Plus :size="13" />新建叠加层
                  </button>
                </div>
                <div v-if="layers.length" class="user-chips" role="group" aria-label="为用户勾选叠加层">
                  <div v-for="l in layers" :key="l.id" class="layer-chip-wrap">
                    <button type="button" class="user-chip" :aria-pressed="(user.layer_ids ?? []).includes(l.id)" @click="toggleUserLayer(l.id)">
                      <Check v-if="(user.layer_ids ?? []).includes(l.id)" :size="13" />
                      <span>{{ l.name }}</span>
                      <small v-if="!l.enabled" class="muted">（已停用）</small>
                    </button>
                    <button type="button" class="chip-edit-link" title="编辑此叠加层" @click="switchToLayer(l.id)">编辑</button>
                  </div>
                </div>
                <p v-else class="hint">暂无叠加层。点击右侧「新建叠加层」或顶部「抽为叠加层」，即可一次配置、勾选多人实时复用。</p>
              </section>
              <label v-if="scope === 'user' && user?.mode === 'custom' && tab === 'providers'" class="glass prefix">
                此用户的 SingPlane 节点前缀<input v-model="user.node_prefix" />
              </label>
              <template v-if="full">
                <MrsProvidersTab v-if="tab === 'providers'" :variant="variant" mode="global" v-model:builtin-provider="full.builtin_provider"
                  v-model:proxy-providers="full.proxy_providers" v-model:custom-proxies="full.custom_proxies" />
                <MrsGroupsTab v-else-if="tab === 'groups'" mode="global" v-model:groups="full.proxy_groups"
                  :available-group-names="groupNames" :available-provider-names="providerNames" :available-proxy-names="customProxyNames" />
                <MrsRulesTab ref="ruleEditor" v-else-if="tab === 'rules'" mode="global" v-model:rules="full.rules" :target-groups="groupNames" />
                <MrsRuleProvidersTab v-else-if="tab === 'ruleProviders'" v-model:providers="full.rule_providers" />
                <MrsNetworkDnsTab v-else mode="global" v-model:basic="full.basic" v-model:dns="full.dns" />
              </template>
              <template v-else-if="inherited && user && userBaselineConfig">
                <MrsProvidersTab v-if="tab === 'providers'" :variant="variant" mode="user" v-model:node-prefix="user.node_prefix"
                  v-model:proxy-providers="inherited.proxy_providers" :global-proxy-providers="userBaselineConfig.proxy_providers"
                  v-model:disabled-providers="inherited.disabled_providers"
                  v-model:custom-proxies="inherited.custom_proxies" :global-custom-proxies="userBaselineConfig.custom_proxies"
                  v-model:disabled-custom-proxies="inherited.disabled_custom_proxies" v-model:custom-proxy-order="inherited.custom_proxy_order" />
                <MrsGroupsTab v-else-if="tab === 'groups'" mode="user" v-model:groups="inherited.extra_groups"
                  :global-groups="userBaselineConfig.proxy_groups" v-model:disabled-groups="inherited.disabled_groups"
                  v-model:group-order="inherited.group_order" :available-group-names="groupNames"
                  :available-provider-names="providerNames" :available-proxy-names="customProxyNames" />
                <MrsRulesTab ref="ruleEditor" v-else-if="tab === 'rules'" mode="user" v-model:rules="inherited.extra_rules"
                  :global-rules="userBaselineConfig.rules" v-model:disabled-rules="inherited.disabled_rules" :target-groups="groupNames" />
                <MrsRuleProvidersTab v-else-if="tab === 'ruleProviders'" mode="user" v-model:providers="inherited.extra_rule_providers"
                  :global-providers="userBaselineConfig.rule_providers" v-model:disabled-providers="inherited.disabled_rule_providers" />
                <MrsNetworkDnsTab v-else mode="user" v-model:extra-fake-ip-filter="inherited.extra_fake_ip_filter"
                  v-model:extra-nameserver-policy="inherited.extra_nameserver_policy" v-model:extra-hosts="inherited.extra_hosts" />
              </template>
            </div>
          </LoadState>
        </div>
      </div>
      </div>
    </fieldset>
  </LoadState>
  <MrsCloneModal v-if="cloneOpen && inherited && user" :key="user.uid" :variant="variant" :users="users" :target="inherited"
    :username="user.username" :target-uid="user.uid" @close="cloneOpen = false" @apply="applyCopy" />
  <Modal v-if="importOpen" wide title="导入 YAML" :busy="busy" @close="importLifetime.invalidate">
    <form class="import-form" @submit.prevent="importYaml">
      <label>选择 Mihomo / MRS 文件<input type="file" accept=".yaml,.yml" :disabled="busy" @change="readFile" /></label>
      <label>YAML 内容<textarea v-model="yamlInput" class="mono" rows="13" spellcheck="false" required :disabled="busy" placeholder="粘贴 YAML，或选择文件载入内容" /></label>
      <p class="fine">导入会替换编辑器中的全局模板草稿。保存全局模板后生效。</p>
      <div class="form-actions"><button class="btn primary" :disabled="busy || !yamlInput.trim()"><FileUp :size="16" />载入编辑器</button></div>
    </form>
  </Modal>
  <MrsPreviewModal v-if="previewOpen" :loading="previewLoading" :yaml="preview?.yaml ?? ''"
    :warnings="previewError ? [previewError] : preview?.warnings ?? []" :stats="preview?.stats ?? null"
    :validation="preview?.validation ?? null"
    :title="scope === 'global' ? '全局' + studioName + '模板预览' : scope === 'layer' ? '叠加层「' + (layer?.name || '新建') + '」预览' : (user?.username ?? '') + ' 的 ' + studioName + ' 预览'"
    @close="closePreview" @refresh="showPreview" />
</template>

<style scoped>
.mrs-fieldset { display: block; border: 0; margin: 0; padding: 0; min-width: 0; min-inline-size: 0; width: 100%; max-width: 100%; }
.mrs-studio { display: grid; grid-template-columns: clamp(208px, 20vw, 248px) minmax(0, 1fr); gap: 14px; width: 100%; max-width: 100%; min-width: 0; }
.workspace { display: flex; flex-direction: column; min-width: 0; width: 100%; max-width: 100%; height: calc(100dvh - 116px); min-height: 360px; overflow-x: hidden; }
.workspace-head { position: sticky; top: 0; z-index: 10; border-radius: 18px; flex: none; min-width: 0; max-width: 100%; background: color-mix(in srgb, var(--solid) 82%, transparent); }
.action-bar, .actions, .settings-bar, .mode-switch, .link-actions, .studio-tabs { display: flex; align-items: center; }
.action-bar, .actions, .settings-bar { flex-wrap: wrap; gap: 8px; min-width: 0; max-width: 100%; }
.action-bar { justify-content: space-between; padding: 13px 15px; }
.action-bar h1 { min-width: 0; overflow-wrap: anywhere; font-size: clamp(17px, 1.5vw, 22px); line-height: 1.25; }
.settings-bar { padding: 0 15px 10px; gap: 8px 14px; }
.enable, .mode-switch button { white-space: nowrap; }
.mode-switch { border: 1px solid var(--line); border-radius: 9px; padding: 2px; background: var(--field); }
.mode-switch button { color: var(--muted); border-radius: 6px; padding: 3px 8px; font-size: 12px; }
.mode-switch button[aria-pressed='true'] { background: var(--accent-bg); color: var(--accent); font-weight: 650; }
.link-actions { margin-left: auto; max-width: 100%; }
.link-actions :deep(.subscription-link) { min-width: 0; }
.link-actions :deep(code) { min-width: 0; max-width: 14rem; font-size: 11px; }
.link-actions :deep(.icon) { width: 28px; height: 28px; flex-shrink: 0; }
.dirty-dot { width: 7px; height: 7px; background: currentColor; border-radius: 50%; }
.studio-tabs { overflow-x: auto; gap: 4px; padding: 6px 9px; border-top: 1px solid var(--line); scrollbar-width: thin; }
.studio-tabs button { display: flex; align-items: center; gap: 5px; padding: 6px 8px; border-radius: 8px; white-space: nowrap; color: var(--muted); font-size: 12px; }
.studio-tabs button[aria-pressed='true'] { color: var(--accent); background: var(--accent-bg); font-weight: 650; }
.count { background: var(--hover); color: inherit; border-radius: 5px; padding: 0 4px; font-size: 10px; }
.editor-scroll { flex: 1; min-height: 0; min-width: 0; max-width: 100%; overflow-y: auto; overflow-x: hidden; overflow-anchor: none; scrollbar-width: thin; padding: 12px 2px 4px; }
.editor-scroll > * { min-width: 0; max-width: 100%; }
.editor-scroll > * + *, .prefix + *, .layer-meta-card + *, .user-layers-bar + * { margin-top: 12px; }
.layer-meta-card, .user-layers-bar { display: grid; gap: 12px; padding: 14px 16px; }
.layer-meta-grid { display: grid; grid-template-columns: minmax(160px, 1.2fr) minmax(180px, 1.8fr) minmax(90px, 0.6fr); gap: 10px; }
.layer-flags { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; }
.layer-bind-box { display: grid; gap: 8px; padding-top: 10px; border-top: 1px solid var(--line); }
.layer-bind-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.layer-bind-head strong { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.bind-actions { display: flex; gap: 6px; }
.hint { margin: 0; font-size: 12px; color: var(--muted); }
.user-chips { display: flex; flex-wrap: wrap; gap: 7px; }
.layer-chip-wrap { display: inline-flex; align-items: center; gap: 2px; }
.user-chip {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 5px 10px; border-radius: 10px; font-size: 12px;
  border: 1px solid var(--line); background: var(--field); color: var(--muted);
  transition: background 120ms, border-color 120ms, color 120ms;
}
.user-chip:hover { background: var(--hover); }
.user-chip[aria-pressed='true'] {
  color: #0f766e; background: color-mix(in srgb, #14b8a6 15%, transparent);
  border-color: color-mix(in srgb, #14b8a6 45%, transparent); font-weight: 600;
}
.chip-edit-link { padding: 4px 6px; border-radius: 7px; font-size: 11px; color: var(--muted); }
.chip-edit-link:hover { background: var(--hover); color: var(--accent); }
.routing { border-radius: 13px; padding: 9px 14px; color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
.routing summary { font-weight: 600; cursor: pointer; }
.routing[open] > * + * { margin-top: 12px; }
.prefix, .import-form { display: grid; gap: 10px; min-width: 0; }
.prefix { padding: 12px; }
.help-box { flex-wrap: wrap; }
@media (max-width: 1023px) {
  .mrs-studio { grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .workspace { height: calc(100dvh - 148px); }
  .layer-meta-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 640px) {
  .action-bar { gap: 7px; padding: 9px 10px; }
  .action-bar h1 { font-size: 17px; }
  .actions { gap: 5px; }
  .actions .btn { gap: 4px; padding: 5px 7px; }
  .settings-bar { padding: 0 10px 7px; gap: 5px 8px; }
  .link-actions { margin-left: 0; }
  .studio-tabs { padding: 4px 6px; }
}
</style>
