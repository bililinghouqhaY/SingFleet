import type { MRSConfig, MRSLayerDetail, MRSUserDetailResponse, UserMRSOverride } from '../types'
import { api, ApiError } from './api'
import { mergeByName, normalizeOverride, reorderByName } from './mrs'

// Keep subscription links and other response-only fields out of editable drafts.
export async function fetchMrsDraft(id: number, expectedUid: string, variant: 'mrs' | 'sub' = 'mrs'): Promise<MRSUserDetailResponse> {
  if (!expectedUid) throw new Error('用户身份不可用，请刷新列表')
  const base = variant === 'sub' ? 'admin/sub-config' : 'admin/mrs'
  const detail = await api<MRSUserDetailResponse>(base + '/users/' + id + '?expected_uid=' + encodeURIComponent(expectedUid))
  if (detail.uid !== expectedUid || detail.user_id !== id) throw new ApiError(409, '用户已变更，请刷新列表')
  const { user_id, uid, username, enabled, mode, node_prefix, override, updated_at, layer_ids } = detail
  return {
    user_id,
    uid,
    username,
    enabled,
    mode,
    node_prefix,
    ...(layer_ids !== undefined ? { layer_ids: [...layer_ids] } : {}),
    override: normalizeOverride(override),
    updated_at,
  }
}

export async function fetchLayerDraft(id: number, variant: 'mrs' | 'sub' = 'mrs'): Promise<MRSLayerDetail> {
  const base = variant === 'sub' ? 'admin/sub-config' : 'admin/mrs'
  const detail = await api<MRSLayerDetail>(base + '/layers/' + id)
  return {
    ...detail,
    user_ids: [...(detail.user_ids ?? [])],
    override: normalizeOverride({ ...detail.override, custom_config: null }),
  }
}

export function createEmptyLayerDraft(
  variant: 'mrs' | 'sub' = 'mrs',
  name = '',
  override?: Partial<UserMRSOverride>,
  userIds: number[] = [],
): MRSLayerDetail {
  return {
    id: 0,
    scope: variant,
    name,
    description: '',
    enabled: true,
    sort_order: 100,
    override: normalizeOverride({ ...(override ?? {}), custom_config: null } as UserMRSOverride),
    user_ids: [...new Set(userIds)],
    created_at: 0,
    updated_at: 0,
  }
}

// Mirror backend applyMRSOverride so a user inheriting overlay layers sees their combined baseline.
export function foldLayersOntoConfig(base: MRSConfig, layers: MRSLayerDetail[]): MRSConfig {
  if (!layers.length) return base
  let c: MRSConfig = JSON.parse(JSON.stringify(base))
  for (const layer of layers) {
    if (!layer.enabled) continue
    const o = layer.override
    c.proxy_providers = mergeByName(c.proxy_providers ?? [], o.proxy_providers ?? [], p => p.name)
      .map(p => (o.disabled_providers ?? []).includes(p.name) ? { ...p, enabled: false } : p)
    c.custom_proxies = reorderByName(
      mergeByName(c.custom_proxies ?? [], o.custom_proxies ?? [], p => p.name),
      o.custom_proxy_order,
      p => p.name,
    ).map(p => (o.disabled_custom_proxies ?? []).includes(p.name) ? { ...p, enabled: false } : p)
    c.proxy_groups = reorderByName(
      mergeByName(c.proxy_groups ?? [], o.extra_groups ?? [], g => g.name),
      o.group_order,
      g => g.name,
    ).map(g => (o.disabled_groups ?? []).includes(g.name) ? { ...g, enabled: false } : g)
    c.rule_providers = mergeByName(c.rule_providers ?? [], o.extra_rule_providers ?? [], p => p.name)
      .map(p => (o.disabled_rule_providers ?? []).includes(p.name) ? { ...p, enabled: false } : p)
    c.dns.hosts = mergeByName(c.dns.hosts ?? [], o.extra_hosts ?? [], h => h.domain)
    c.dns.nameserver_policy = mergeByName(c.dns.nameserver_policy ?? [], o.extra_nameserver_policy ?? [], p => p.key)
    c.dns.fake_ip_filter = mergeByName(o.extra_fake_ip_filter ?? [], c.dns.fake_ip_filter ?? [], s => s)
    const seen = new Set(o.disabled_rules ?? [])
    const merged = []
    const fallback = []
    for (const rules of [o.extra_rules ?? [], c.rules ?? []]) {
      for (const r of rules) {
        if (seen.has(r.rule)) continue
        seen.add(r.rule)
        if (r.rule.startsWith('MATCH,')) fallback.push(r)
        else merged.push(r)
      }
    }
    c.rules = [...merged, ...fallback]
  }
  return c
}

export const copySections = [
  { id: 'providers', label: '订阅源与禁用的全局订阅源', keys: ['proxy_providers', 'disabled_providers'] },
  { id: 'proxies', label: '自定义静态节点、禁用与顺序', keys: ['custom_proxies', 'disabled_custom_proxies', 'custom_proxy_order'] },
  { id: 'groups', label: '专属策略组、禁用与排序', keys: ['extra_groups', 'disabled_groups', 'group_order'] },
  { id: 'rules', label: '前置分流规则与禁用的全局规则', keys: ['extra_rules', 'disabled_rules'] },
  { id: 'ruleProviders', label: '专属 MRS 规则集与禁用的全局规则集', keys: ['extra_rule_providers', 'disabled_rule_providers'] },
  { id: 'network', label: 'DNS / Fake-IP / Hosts 覆写', keys: ['extra_nameserver_policy', 'extra_fake_ip_filter', 'extra_hosts'] },
] as const
export type SectionId = typeof copySections[number]['id']

export function copySource(profile: MRSUserDetailResponse): UserMRSOverride {
  if (profile.mode === 'inherit') return profile.override
  const config = profile.override.custom_config
  if (!config) throw new Error('来源用户缺少独立配置')
  return normalizeOverride({
    proxy_providers: config.proxy_providers,
    disabled_providers: [],
    custom_proxies: config.custom_proxies,
    disabled_custom_proxies: [],
    custom_proxy_order: config.custom_proxies.map(p => p.name).filter(Boolean),
    extra_groups: config.proxy_groups,
    group_order: config.proxy_groups.map(g => g.name).filter(Boolean),
    extra_rules: config.rules, extra_rule_providers: config.rule_providers,
    disabled_rule_providers: [],
    extra_nameserver_policy: config.dns?.nameserver_policy, extra_fake_ip_filter: config.dns?.fake_ip_filter,
    extra_hosts: config.dns?.hosts, disabled_groups: [], disabled_rules: [], custom_config: null,
  })
}

// JSON object member order is insignificant. Array order matters for rules and group members.
function itemKey(item: unknown) {
  return JSON.stringify(item, (_key, value) => value && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value)
}

export function copyOverrides(target: UserMRSOverride, source: UserMRSOverride, selected: SectionId[], replace: boolean) {
  const result = { ...target }
  for (const section of copySections) {
    if (!selected.includes(section.id)) continue
    for (const key of section.keys) {
      const targetList = target[key] ?? []
      const sourceList = source[key] ?? []
      const rows: unknown[] = replace ? [] : [...targetList]
      const seen = new Set(rows.map(itemKey))
      for (const row of sourceList) {
        const signature = itemKey(row)
        if (replace || !seen.has(signature)) {
          rows.push(JSON.parse(JSON.stringify(row)))
          seen.add(signature)
        }
      }
      Object.assign(result, { [key]: rows })
    }
  }
  return result
}
