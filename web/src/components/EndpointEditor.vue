<script setup lang="ts">
import { computed, ref, watch, watchEffect } from 'vue'
import type { EgressProxy, Endpoint, EndpointFields, PhysicalNode, TLSCertificate } from '../types'
import { buildEndpointPortChecklist, DEFAULT_VLESS_SNI, effectiveRelayListenPort, endpointBandwidthError, endpointBody, endpointDefaults, endpointForm, endpointSaveBody, hostPort, normalizedRelay, protocolLabel, recommendedAnyTLSPadding, relayTransport, tierFields, type PortChecklistEndpoint } from '../lib/endpoints'
import { api, generateHy2Cert, generateReality, items, useAction } from '../lib/api'
import { KeyRound } from 'lucide-vue-next'
import Modal from './Modal.vue'
import FormActions from './FormActions.vue'
const props = withDefaults(
  defineProps<{
    row: Endpoint | null
    nodes: PhysicalNode[]
    certs?: TLSCertificate[]
    egressProxies?: EgressProxy[]
  }>(),
  { certs: () => [], egressProxies: () => [] },
)
const emit = defineEmits<{ close: []; saved: [checklist: ReturnType<typeof buildEndpointPortChecklist>] }>()
const original =
  props.row
    ? endpointBody({ ...props.row, reality_private_key: '', tls_key_pem: '', hy2_obfs_password: '' })
    : { ...endpointDefaults(), physical_node_id: props.nodes[0]?.id || 0 }
const form = ref(endpointForm(original))
const activeCerts = computed(() =>
  props.certs.filter(c => c.status === 'active' || c.id === form.value.tls_cert_id),
)
const selectedCert = computed(() =>
  props.certs.find(c => c.id === form.value.tls_cert_id) ?? null,
)
const selectedEgressProxy = computed(() =>
  props.egressProxies.find(p => p.id === form.value.egress_proxy_id) ?? null,
)
const portPreview = computed(() => buildEndpointPortChecklist(form.value, props.nodes))
const { run, busy } = useAction()
const stored = '已安全存储（留空则保持不变）'
function hasObfsPassword(row: Endpoint | null) {
  return Boolean(row?.has_hy2_obfs_password ?? row?.hy2_obfs_password)
}
const hasStoredObfsPassword = hasObfsPassword(props.row)
const obfsEnabled = computed(() => Boolean(form.value.hy2_obfs.trim()))
const disablingObfs = computed(() => Boolean(original.hy2_obfs.trim()) && !obfsEnabled.value)
const manuallyClearObfsPassword = ref(false)
const clearObfsPassword = computed({
  get: () => manuallyClearObfsPassword.value || (hasStoredObfsPassword && disablingObfs.value),
  set: (value: boolean) => { manuallyClearObfsPassword.value = value },
})
const clearObfsMessage = '保存后将清除已存混淆密码'
const obfsStatus = computed(() => {
  if (clearObfsPassword.value)
    return obfsEnabled.value ? clearObfsMessage : '保存后将关闭混淆并清除已存混淆密码'
  if (disablingObfs.value) return '保存后将关闭混淆（无混淆密码）'
  if (!obfsEnabled.value)
    return hasStoredObfsPassword ? '当前未启用混淆，仍有已存混淆密码' : '当前未启用混淆（无混淆密码）'
  if (form.value.hy2_obfs_password.trim()) return '保存后将设置混淆密码'
  return hasStoredObfsPassword ? '已存混淆密码' : '暂无已存混淆密码'
})
watch([obfsEnabled, clearObfsPassword], ([enabled, clear]) => {
  if (!enabled || clear) form.value.hy2_obfs_password = ''
}, { flush: 'sync' })
const targetInput = ref<HTMLInputElement | null>(null)
const missingTarget = '启用自动转发时，请填写落地目标地址'
watchEffect(() => {
  targetInput.value?.setCustomValidity(form.value.relay_target_host.trim() ? '' : missingTarget)
})
watch(() => form.value.relay_node_id, id => {
  if (id == null) Object.assign(form.value, normalizedRelay(form.value))
})
function nodeCode(id: number | null) {
  return props.nodes.find(node => node.id === id)?.code.toUpperCase() || '…'
}
watch(() => form.value.tls_cert_id, (certId) => {
  if (!certId) return
  const cert = props.certs.find(c => c.id === certId)
  if (!cert) return
  if (!form.value.tls_sni.trim() && cert.domains.length > 0) {
    const preferred = cert.domains.find(d => !d.startsWith('*.')) || cert.domains[0].replace(/^\*\./, '')
    form.value.tls_sni = preferred
  }
  if (cert.source === 'acme_cf') {
    form.value.skip_cert_verify = false
  }
})
watch(() => form.value.protocol, (protocol, previous) => {
  const f = form.value
  if (protocol === 'vless') {
    if (!f.tls_sni.trim()) f.tls_sni = DEFAULT_VLESS_SNI
    if (!f.reality_handshake_server.trim()) f.reality_handshake_server = DEFAULT_VLESS_SNI
  } else if (previous === 'vless') {
    f.reality_handshake_server = ''
    if (f.tls_sni === DEFAULT_VLESS_SNI) f.tls_sni = ''
  }
  if (protocol !== 'anytls' && previous !== 'anytls') return
  const anytls = protocol === 'anytls'
  const previousPort = anytls ? 443 : 8443
  if (!f.inbound_tag || (!anytls && f.inbound_tag === 'in-anytls')) f.inbound_tag = anytls ? 'in-anytls' : ''
  if (f.tag_suffix === (anytls ? 'direct' : 'anytls')) f.tag_suffix = anytls ? 'anytls' : 'direct'
  if (f.listen_port === previousPort) f.listen_port = anytls ? 8443 : 443
  if (f.client_port === previousPort) f.client_port = anytls ? 8443 : 443
  if (previous === 'hysteria2' && f.tls_alpn === 'h3') f.tls_alpn = ''
})
function generate() {
  const f = form.value
  if (f.protocol === 'vless') {
    run(async () => {
      const keys = await generateReality()
      f.reality_public_key = keys.public_key
      f.reality_private_key = keys.private_key
      f.reality_short_id = keys.short_id
    }, 'Reality 密钥对与 Short ID 已填入')
  } else {
    run(async () => {
      const cert = await generateHy2Cert(f.tls_sni.trim() || 'example.com')
      f.tls_sni = cert.sni
      f.tls_cert_pem = cert.tls_cert_pem
      f.tls_key_pem = cert.tls_key_pem
      if (f.protocol === 'hysteria2') f.tls_alpn = 'h3'
      f.skip_cert_verify = false
    }, '自签证书与私钥已填入')
  }
}
function save() {
  return run(async () => {
    const f = endpointSaveBody(form.value)
    const bandwidthError = endpointBandwidthError(f)
    if (bandwidthError) throw new Error(bandwidthError)
    if (!f.physical_node_id || f.relay_node_id === f.physical_node_id)
      throw new Error('请选择落地节点，并将中转节点设置为另一台服务器或直连')
    if (f.relay_managed && !f.relay_target_host) throw new Error(missingTarget)
    const payload: Partial<EndpointFields> & { clear_hy2_obfs_password?: true } = { ...f }
    if (props.row) {
      const clearPassword = clearObfsPassword.value
      if (clearPassword) delete payload.hy2_obfs_password
      for (const key of ['reality_private_key', 'tls_key_pem', 'hy2_obfs_password'] as const) {
        if (!f[key].trim()) delete payload[key]
      }
      for (const key of Object.keys(payload) as (keyof EndpointFields)[]) {
        if (f[key] === original[key]) delete payload[key]
      }
      const changed = Object.keys(payload) as (keyof EndpointFields)[]
      if (!changed.length && !clearPassword) {
        emit('close')
        return
      }
      const row = (await items<Endpoint>('endpoints')).find(item => item.id === props.row?.id)
      if (!row) throw new Error('线路已变更，请重新加载')
      const live = endpointBody({ ...row, reality_private_key: '', tls_key_pem: '', hy2_obfs_password: '' })
      if (changed.some(key => live[key] !== original[key]) ||
        (clearPassword && hasObfsPassword(row) !== hasStoredObfsPassword))
        throw new Error('线路配置已更新，请重新加载后再编辑')
      if (clearPassword) payload.clear_hy2_obfs_password = true
    }
    const saved = await api<PortChecklistEndpoint>(
      props.row ? 'admin/endpoints/' + props.row.id : 'admin/endpoints',
      props.row ? 'PUT' : 'POST',
      payload,
    )
    emit('saved', buildEndpointPortChecklist(saved, props.nodes))
  }, '订阅线路已保存')
}
</script>
<template>
  <Modal :title="row ? '编辑订阅线路' : '创建订阅线路'" wide :busy="busy" @close="emit('close')"
    ><form @submit.prevent="save">
      <div class="form-grid">
        <label>显示名称<input required v-model="form.name" /></label
        ><label
          >代理协议<select v-model="form.protocol" :disabled="busy">
            <option value="vless">VLESS Reality</option>
            <option value="hysteria2">Hysteria 2</option>
            <option value="anytls">AnyTLS (sing-box)</option>
          </select></label
        >
        <label
          >物理落地节点<select required v-model="form.physical_node_id">
            <option v-for="n in nodes" :key="n.id" :value="n.id">
              {{ n.code.toUpperCase() }} · {{ n.name }}
            </option>
          </select></label
        ><label
          >中转节点<select v-model="form.relay_node_id">
            <option :value="null">直连</option>
            <option
              v-for="n in nodes.filter((n) => n.id !== form.physical_node_id)"
              :key="n.id"
              :value="n.id"
            >
              {{ n.code.toUpperCase() }} · {{ n.name }}
            </option>
          </select></label
        >
        <label
          >入站标签<input v-model="form.inbound_tag" required placeholder="in-edge-1-direct" /></label
        ><label>统计后缀<input v-model="form.tag_suffix" required placeholder="direct" /></label>
        <label>内部监听地址<input v-model="form.listen_addr" required /></label
        ><label
          >内部监听端口<input
            v-model.number="form.listen_port"
            type="number"
            min="1"
            max="65535"
            required
        /></label>
        <label>客户端主机（NAT）<input v-model="form.client_host" placeholder="node-1.example.com" required /></label
        ><label
          >客户端端口（NAT）<input
            v-model.number="form.client_port"
            type="number"
            min="1"
            max="65535"
            required
        /></label>
        <section v-if="form.relay_node_id != null" class="full relay-settings" aria-labelledby="relay-heading">
          <h3 id="relay-heading">中转节点自动转发（sing-box 原生转发）</h3>
          <label class="check-row">
            <input v-model="form.relay_managed" type="checkbox" aria-describedby="relay-help" />
            启用由中转节点 sing-box 自动转发
          </label>
          <p id="relay-help" class="fine">开启后，中转节点无需安装 Realm，将在 1 分钟内自动监听本地端口并透明转发至下方落地地址（VLESS/AnyTLS 走 TCP，Hysteria2 走 UDP）。关闭则保留手工 Realm 模式，避免端口冲突。</p>
          <template v-if="form.relay_managed">
            <div class="form-grid">
              <label class="full">中转机本地监听端口（0 则同客户端端口）
                <input v-model.number="form.relay_listen_port" type="number" min="0" max="65535" placeholder="0 = 与客户端端口一致" />
              </label>
              <label>落地目标地址（中转机连接用）
                <input ref="targetInput" v-model="form.relay_target_host" required placeholder="example.com 或 NAT 公网 IP" />
              </label>
              <label>落地目标端口（NAT 外网端口，0 则同落地监听端口）
                <input v-model.number="form.relay_target_port" type="number" min="0" max="65535" placeholder="0 = 与落地监听端口一致" />
              </label>
            </div>
            <p class="relay-chain">转发链路：客户端 → {{ hostPort(form.client_host, form.client_port) }} → {{ hostPort(nodeCode(form.relay_node_id), effectiveRelayListenPort(form)) }}（自动转发 {{ relayTransport(form.protocol) }}）→ {{ hostPort(form.relay_target_host, form.relay_target_port || form.listen_port) }} → {{ hostPort(nodeCode(form.physical_node_id), form.listen_port) }}</p>
          </template>
        </section>
        <h3 class="full form-section">
          出站代理（第三方静态出口 · Fail-Closed）
        </h3>
        <label class="full"
          >静态代理出口
          <select v-model="form.egress_proxy_id" :disabled="busy">
            <option :value="null">直连出网（Direct）</option>
            <option v-for="p in egressProxies" :key="p.id" :value="p.id">
              {{ p.name }} · {{ p.protocol.toUpperCase() }}{{ p.tls_enabled ? '+TLS' : '' }} ({{ p.server }}:{{ p.port }}){{ p.region ? ' · ' + p.region : '' }}{{ p.enabled ? '' : ' [已停用·阻断]' }}
            </option>
          </select>
        </label>
        <p v-if="form.egress_proxy_id" class="fine full">
          {{
            selectedEgressProxy && !selectedEgressProxy.enabled
              ? '警告：所选出口当前处于停用状态，该线路将严格 Fail-Closed 拒绝全部转发，绝不回落直连。'
              : selectedEgressProxy && selectedEgressProxy.protocol === 'http' && form.protocol === 'hysteria2'
                ? '注意：HTTP 出口仅支持 TCP 代理，不转发 UDP/QUIC；Hysteria 2 线路绑定 HTTP 出口时 UDP 流量会被 Fail-Closed 拒绝，建议改用 SOCKS5 出口。'
                : '严格 Fail-Closed：该入站流量将固定通过所选第三方静态代理出网；代理故障时自动中断，绝不回落节点源 IP（需节点 Agent ≥ v1.3.2）。'
          }}
        </p>
        <h3 class="full form-section">
          {{ protocolLabel(form.protocol) }} 参数
        </h3>
        <label class="full">TLS SNI<input v-model="form.tls_sni" :disabled="busy" :placeholder="form.protocol === 'vless' ? 'www.cloudflare.com' : 'node-1.example.com'" /></label>
        <div v-if="form.protocol === 'vless' || !form.tls_cert_id" class="full">
          <button class="btn mini" type="button" :disabled="busy" @click="generate">
            <KeyRound :size="15" />
            {{ form.protocol === 'vless' ? '一键生成 Reality 密钥对' : '生成自签证书' }}
          </button>
        </div>
        <template v-if="form.protocol === 'vless'"
          ><label
            >Reality 公钥<input
              class="mono"
              v-model="form.reality_public_key"
              autocomplete="off" /></label
          ><label
            >Reality 私钥<input
              class="mono"
              type="password"
              v-model="form.reality_private_key"
              :placeholder="row?.has_reality_private_key || row?.reality_private_key ? stored : ''"
              autocomplete="new-password" /></label
          ><label>Short ID<input class="mono" v-model="form.reality_short_id" /></label
          ><label>Flow<input v-model="form.vless_flow" /></label
          ><label>握手服务器<input v-model="form.reality_handshake_server" placeholder="www.cloudflare.com" /></label
          ><label
            >握手端口<input
              type="number"
              v-model.number="form.reality_handshake_port"
              min="1"
              max="65535"
              required /></label
        ></template>
        <template v-else>
          <label class="full">
            TLS 证书来源
            <select v-model="form.tls_cert_id" :disabled="busy">
              <option :value="null">手动粘贴 / 自签 PEM</option>
              <option v-for="c in activeCerts" :key="c.id" :value="c.id">
                {{ c.name }}（{{ c.source === 'acme_cf' ? 'ACME CF DNS-01' : '手动托管' }} · {{ c.domains.join(', ') }}）
              </option>
            </select>
          </label>
          <p v-if="form.tls_cert_id" class="fine full">
            已绑定证书中心托管证书{{ selectedCert ? `「${selectedCert.name}」` : '' }}，到期前将自动续期并经节点心跳热推送，无需手动粘贴 PEM。
          </p>
          <template v-else>
            <label class="full"
              >TLS 证书（PEM）<textarea
                class="mono"
                v-model="form.tls_cert_pem"
                rows="4"
                spellcheck="false"
            /></label>
            <label class="full"
              >TLS 私钥（PEM）<textarea
                class="mono"
                v-model="form.tls_key_pem"
                :placeholder="row?.has_tls_key_pem || row?.tls_key_pem ? stored : ''"
                rows="4"
                spellcheck="false"
                autocomplete="off"
            /></label>
          </template>
          <label>ALPN<input v-model="form.tls_alpn" :placeholder="form.protocol === 'anytls' ? 'h2,http/1.1' : 'h3'" /></label>
          <label class="check-row"
            ><input type="checkbox" v-model="form.skip_cert_verify" />跳过证书验证（有效证书优先）</label
          >
          <p v-if="!form.tls_cert_id && form.tls_cert_pem.trim() && !form.skip_cert_verify" class="fine full">{{
            form.protocol === 'anytls'
              ? '证书指纹/证书固定在 Mihomo 与 sing-box 订阅中生效；启用证书固定后，不支持证书固定的通用 URI / Base64 订阅会自动省略该线路以避免降级为跳过验证。'
              : '订阅将自动注入证书 SHA-256 指纹固定验证'
          }}</p>
        </template>
        <template v-if="form.protocol === 'anytls'">
          <label class="full">填充方案（JSON 数组，可选）
            <textarea class="mono" v-model="form.anytls_padding_scheme" rows="5" spellcheck="false" placeholder='["stop=8", "0=30-30"]' />
          </label>
          <div class="full">
            <button type="button" class="btn mini" :disabled="busy" @click="form.anytls_padding_scheme = JSON.stringify(recommendedAnyTLSPadding, null, 2)">
              填入推荐填充方案
            </button>
          </div>
        </template>
        <template v-if="form.protocol === 'hysteria2'">
          <label>混淆类型<input v-model="form.hy2_obfs" placeholder="salamander" aria-describedby="hy2-obfs-status" /></label>
          <label>混淆密码<input
              type="password"
              v-model="form.hy2_obfs_password"
              :disabled="!obfsEnabled || clearObfsPassword"
              :placeholder="clearObfsPassword ? clearObfsMessage : obfsEnabled && hasStoredObfsPassword ? stored : ''"
              aria-describedby="hy2-obfs-status"
              autocomplete="new-password" /></label>
          <label v-if="hasStoredObfsPassword" class="full check-row">
            <input type="checkbox" v-model="clearObfsPassword" :disabled="disablingObfs" aria-describedby="hy2-obfs-status" />
            清除已存混淆密码
          </label>
          <p id="hy2-obfs-status" class="fine full" role="status">{{ obfsStatus }}</p>
          <label>上行带宽（Mbps）<input
              type="number"
              v-model.number="form.hy2_up_mbps"
              min="0"
              step="1"
              placeholder="留空不限（自动）" /></label>
          <label>下行带宽（Mbps）<input
              type="number"
              v-model.number="form.hy2_down_mbps"
              min="0"
              step="1"
              placeholder="留空不限（自动）" /></label>
        </template>
        <h3 class="full form-section">计费与权限</h3>
        <label
          >流量倍率<input
            type="number"
            v-model.number="form.rate_multiplier"
            min=".01"
            step="any"
            required /></label
        ><label>显示顺序<input v-model.number="form.sort_order" type="number" required /></label>
        <div class="full checks">
          <label v-for="t in tierFields" :key="t.key"
            ><input type="checkbox" v-model="form[t.key]" />{{ t.label }}</label
          ><label><input type="checkbox" v-model="form.enabled" />启用线路</label>
        </div>
        <section class="full relay-settings" aria-labelledby="port-preview-heading">
          <h3 id="port-preview-heading">端口放行预览</h3>
          <div v-for="step in portPreview.steps" :key="step.node">
            <strong>{{ step.node }}</strong>
            <p>{{ step.action }}</p>
            <p class="fine">{{ step.detail }}</p>
          </div>
        </section>
      </div>
      <FormActions :busy="busy" @cancel="emit('close')" /></form
  ></Modal>
</template>

<style scoped>
.relay-settings {
  display: grid;
  gap: 12px;
  padding: 16px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--card);
}
.relay-settings h3, .relay-settings p {
  margin: 0;
}
.relay-chain {
  padding: 8px 12px;
  border-radius: 8px;
  background: var(--accent-bg);
  color: var(--ink);
  font-size: 13px;
  overflow-wrap: anywhere;
}
</style>
