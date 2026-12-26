<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  CheckCircle2,
  CircleAlert,
  Globe,
  KeyRound,
  LockKeyhole,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-vue-next'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import PageHead from '../components/PageHead.vue'
import FormActions from '../components/FormActions.vue'
import { api, items, notify, useAction, useResource } from '../lib/api'
import { date } from '../lib/display'
import type { ACMEConfig, EgressProxy, EgressProxyTestResult, TLSCertificate } from '../types'

const activeTab = ref<'certs' | 'egress'>('certs')
const { run, busy } = useAction()

const { data, loading, error, load } = useResource(
  async () => {
    const [acme, certs, proxies] = await Promise.all([
      api<ACMEConfig>('admin/certs/acme-config'),
      items<TLSCertificate>('certs'),
      items<EgressProxy>('egress-proxies'),
    ])
    return { acme, certs, proxies }
  },
  {
    acme: {
      email: '',
      directory_url: 'https://acme-v02.api.letsencrypt.org/directory',
      has_cf_api_token: false,
      has_account_key: false,
      production_url: 'https://acme-v02.api.letsencrypt.org/directory',
      staging_url: 'https://acme-staging-v02.api.letsencrypt.org/directory',
    } as ACMEConfig,
    certs: [] as TLSCertificate[],
    proxies: [] as EgressProxy[],
  },
)

// ACME global settings modal
const acmeOpen = ref(false)
const acmeForm = ref({
  email: '',
  directory_url: '',
  cf_api_token: '',
  clear_cf_api_token: false,
})
function openACMEConfig() {
  acmeForm.value = {
    email: data.value.acme.email,
    directory_url: data.value.acme.directory_url,
    cf_api_token: '',
    clear_cf_api_token: false,
  }
  acmeOpen.value = true
}
function saveACMEConfig() {
  return run(async () => {
    await api('admin/certs/acme-config', 'PUT', {
      email: acmeForm.value.email.trim(),
      directory_url: acmeForm.value.directory_url,
      cf_api_token: acmeForm.value.clear_cf_api_token ? '' : acmeForm.value.cf_api_token.trim(),
      clear_cf_api_token: acmeForm.value.clear_cf_api_token,
    })
    acmeOpen.value = false
    await load()
  }, 'ACME / Cloudflare DNS-01 配置已保存')
}

// Certificate create/edit modal
const certOpen = ref(false)
const editingCert = ref<TLSCertificate | null>(null)
const certForm = ref({
  name: '',
  source: 'acme_cf' as 'acme_cf' | 'manual',
  domains_text: '',
  auto_renew: true,
  cert_pem: '',
  key_pem: '',
})
function openCertModal(cert: TLSCertificate | null = null) {
  editingCert.value = cert
  certForm.value = cert
    ? {
        name: cert.name,
        source: cert.source,
        domains_text: cert.domains.join('\n'),
        auto_renew: cert.auto_renew,
        cert_pem: '',
        key_pem: '',
      }
    : {
        name: '',
        source: 'acme_cf',
        domains_text: '',
        auto_renew: true,
        cert_pem: '',
        key_pem: '',
      }
  certOpen.value = true
}
function saveCert() {
  return run(async () => {
    const domains = certForm.value.domains_text
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const payload: Record<string, unknown> = {
      name: certForm.value.name.trim(),
      source: certForm.value.source,
      auto_renew: certForm.value.auto_renew,
    }
    if (certForm.value.source === 'acme_cf') {
      payload.domains = domains
    } else if (certForm.value.cert_pem.trim() || certForm.value.key_pem.trim() || !editingCert.value) {
      payload.cert_pem = certForm.value.cert_pem
      payload.key_pem = certForm.value.key_pem
    }
    if (editingCert.value) {
      await api('admin/certs/' + editingCert.value.id, 'PUT', payload)
    } else {
      await api('admin/certs', 'POST', payload)
    }
    certOpen.value = false
    await load()
  }, editingCert.value ? '证书记录已更新' : '证书记录已创建')
}
function issueCert(cert: TLSCertificate) {
  return run(async () => {
    await api('admin/certs/' + cert.id + '/issue', 'POST')
    await load()
  }, `证书「${cert.name}」已签发并将在下次心跳推送至关联节点`)
}
const deletingCert = ref<TLSCertificate | null>(null)
function confirmDeleteCert() {
  const c = deletingCert.value
  if (!c) return
  return run(async () => {
    await api('admin/certs/' + c.id, 'DELETE')
    deletingCert.value = null
    await load()
  }, '证书已删除')
}

// Egress proxy create/edit modal
const proxyOpen = ref(false)
const editingProxy = ref<EgressProxy | null>(null)
const proxyForm = ref({
  name: '',
  protocol: 'socks5' as 'socks5' | 'http',
  server: '',
  port: 1080,
  username: '',
  password: '',
  clear_password: false,
  tls_enabled: false,
  tls_sni: '',
  region: '',
  remark: '',
  enabled: true,
})
const testResults = ref<Record<number, EgressProxyTestResult>>({})
function openProxyModal(proxy: EgressProxy | null = null) {
  editingProxy.value = proxy
  proxyForm.value = proxy
    ? {
        name: proxy.name,
        protocol: proxy.protocol,
        server: proxy.server,
        port: proxy.port,
        username: proxy.username,
        password: '',
        clear_password: false,
        tls_enabled: proxy.tls_enabled,
        tls_sni: proxy.tls_sni,
        region: proxy.region,
        remark: proxy.remark,
        enabled: proxy.enabled,
      }
    : {
        name: '',
        protocol: 'socks5',
        server: '',
        port: 1080,
        username: '',
        password: '',
        clear_password: false,
        tls_enabled: false,
        tls_sni: '',
        region: '',
        remark: '',
        enabled: true,
      }
  proxyOpen.value = true
}
function saveProxy() {
  return run(async () => {
    const f = proxyForm.value
    const payload = {
      name: f.name.trim(),
      protocol: f.protocol,
      server: f.server.trim(),
      port: Number(f.port),
      username: f.username.trim(),
      password: f.clear_password ? '' : f.password,
      clear_password: f.clear_password,
      tls_enabled: f.protocol === 'http' ? Boolean(f.tls_enabled) : false,
      tls_sni: f.protocol === 'http' && f.tls_enabled ? f.tls_sni.trim() : '',
      region: f.region.trim(),
      remark: f.remark.trim(),
      enabled: Boolean(f.enabled),
    }
    if (editingProxy.value) {
      await api('admin/egress-proxies/' + editingProxy.value.id, 'PUT', payload)
    } else {
      await api('admin/egress-proxies', 'POST', payload)
    }
    proxyOpen.value = false
    await load()
  }, editingProxy.value ? '静态代理出口已更新' : '静态代理出口已创建')
}
function toggleProxyEnabled(proxy: EgressProxy) {
  return run(async () => {
    await api('admin/egress-proxies/' + proxy.id, 'PUT', {
      name: proxy.name,
      protocol: proxy.protocol,
      server: proxy.server,
      port: proxy.port,
      username: proxy.username,
      tls_enabled: proxy.tls_enabled,
      tls_sni: proxy.tls_sni,
      region: proxy.region,
      remark: proxy.remark,
      enabled: !proxy.enabled,
    })
    await load()
  }, proxy.enabled ? '出口已停用（绑定线路将 Fail-Closed 阻断，不回落直连）' : '出口已启用')
}
function testProxy(proxy: EgressProxy) {
  return run(async () => {
    const res = await api<EgressProxyTestResult>('admin/egress-proxies/' + proxy.id + '/test', 'POST')
    testResults.value = { ...testResults.value, [proxy.id]: res }
    notify(res.ok ? `${proxy.name} 连通正常（${res.latency_ms} ms · ${res.detail}）` : `${proxy.name} 探测失败：${res.detail}`, !res.ok)
  })
}
const deletingProxy = ref<EgressProxy | null>(null)
function confirmDeleteProxy() {
  const p = deletingProxy.value
  if (!p) return
  return run(async () => {
    await api('admin/egress-proxies/' + p.id, 'DELETE')
    deletingProxy.value = null
    await load()
  }, '静态代理出口已删除')
}

const isStaging = computed(() => data.value.acme.directory_url === data.value.acme.staging_url)
function certDaysLeft(notAfter: number) {
  if (!notAfter) return null
  return Math.floor((notAfter - Math.floor(Date.now() / 1000)) / 86400)
}
</script>

<template>
  <PageHead
    title="证书与静态出口"
    description="集中管理 ACME Cloudflare DNS-01 自动续期证书，以及严格 Fail-Closed 的第三方 SOCKS5/HTTP 静态住宅出口。"
  >
    <div class="head-controls">
      <div class="view-switch" role="tablist" aria-label="功能切换">
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'certs'"
          :class="{ active: activeTab === 'certs' }"
          @click="activeTab = 'certs'"
        >
          <KeyRound :size="15" />ACME 证书中心 ({{ data.certs.length }})
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'egress'"
          :class="{ active: activeTab === 'egress' }"
          @click="activeTab = 'egress'"
        >
          <Globe :size="15" />静态代理出口 ({{ data.proxies.length }})
        </button>
      </div>
    </div>
  </PageHead>

  <section v-if="activeTab === 'certs'" class="glass panel section-stack">
    <header class="card-head wrap">
      <div class="card-title">
        <KeyRound :size="19" />
        <h2>TLS 证书中心（Cloudflare DNS-01）</h2>
        <span class="pill" :class="data.acme.has_cf_api_token ? 'mint' : 'amber'">
          <LockKeyhole :size="12" />
          {{ data.acme.has_cf_api_token ? 'CF Token 已加密存储' : '未配置 CF Token' }}
        </span>
        <span class="pill" :class="isStaging ? 'amber' : 'violet'">
          {{ isStaging ? 'Let\'s Encrypt Staging' : 'Let\'s Encrypt 生产环境' }}
        </span>
      </div>
      <div class="head-actions">
        <button class="btn" :disabled="busy" @click="openACMEConfig"><LockKeyhole :size="15" />CF DNS-01 设置</button>
        <button class="btn primary" :disabled="busy" @click="openCertModal()"><Plus :size="15" />新增证书</button>
      </div>
    </header>

    <p class="info-banner">
      <ShieldCheck :size="16" />
      <span>证书私钥与 Cloudflare API Token 均在库内使用独立 AES-256-GCM 密钥加密保存；距离到期不足 30 天时后台自动续期，关联的 Hysteria2 / AnyTLS 节点将在下次 60s 心跳自动热加载新证书。</span>
    </p>

    <LoadState :loading="loading" :error="error" :empty="!data.certs.length" empty-text="暂无托管证书，点击「新增证书」开始签发或导入。" @retry="load">
      <div class="item-list">
        <article v-for="c in data.certs" :key="c.id" class="item-card">
          <div class="item-head">
            <div>
              <div class="item-title">
                <strong>{{ c.name }}</strong>
                <span class="pill" :class="c.source === 'acme_cf' ? 'blue' : 'neutral'">
                  {{ c.source === 'acme_cf' ? 'ACME CF DNS-01' : '手动 PEM' }}
                </span>
                <span class="pill" :class="c.status === 'active' ? 'mint' : c.status === 'error' ? 'rose' : 'amber'">
                  {{ c.status === 'active' ? '已生效' : c.status === 'error' ? '签发失败' : '待签发' }}
                </span>
                <span v-if="c.source === 'acme_cf' && c.auto_renew" class="pill violet">自动续期</span>
              </div>
              <div class="domain-chips">
                <code v-for="d in c.domains" :key="d">{{ d }}</code>
              </div>
            </div>
            <div class="item-actions">
              <button v-if="c.source === 'acme_cf'" class="btn mini primary" :disabled="busy || !data.acme.has_cf_api_token" @click="issueCert(c)">
                <RefreshCw :size="13" />{{ c.status === 'active' ? '立即续期' : '立即签发' }}
              </button>
              <button class="icon" title="编辑证书" aria-label="编辑证书" :disabled="busy" @click="openCertModal(c)"><Pencil /></button>
              <button class="icon danger-text" title="删除证书" aria-label="删除证书" :disabled="busy || c.endpoint_count > 0" @click="deletingCert = c"><Trash2 /></button>
            </div>
          </div>
          <div class="item-meta">
            <span>签发方：<b>{{ c.issuer || '—' }}</b></span>
            <span>到期时间：<b>{{ c.not_after ? date(c.not_after, false) : '未签发' }}</b>
              <template v-if="certDaysLeft(c.not_after) !== null">（剩余 {{ certDaysLeft(c.not_after) }} 天）</template>
            </span>
            <span>绑定线路：<b>{{ c.endpoint_count }} 条</b></span>
          </div>
          <p v-if="c.last_error" class="inline-alert" role="alert"><CircleAlert :size="14" />{{ c.last_error }}</p>
        </article>
      </div>
    </LoadState>
  </section>

  <section v-else class="glass panel section-stack">
    <header class="card-head wrap">
      <div class="card-title">
        <Globe :size="19" />
        <h2>第三方静态代理出口（SOCKS5 / HTTP）</h2>
        <span class="pill mint">Fail-Closed 严格阻断</span>
      </div>
      <div class="head-actions">
        <button class="btn primary" :disabled="busy" @click="openProxyModal()"><Plus :size="15" />新增静态出口</button>
      </div>
    </header>

    <p class="info-banner">
      <ShieldCheck :size="16" />
      <span>在线路编辑器中绑定静态出口后，该入站流量将强制通过指定 SOCKS5/HTTP 代理出网。<strong>若出口被停用、断连或鉴权失败，节点将严格 Fail-Closed 拒绝转发，绝不回落直连泄露 VPS 源 IP。</strong></span>
    </p>

    <LoadState :loading="loading" :error="error" :empty="!data.proxies.length" empty-text="暂无第三方静态代理出口，点击「新增静态出口」添加住宅/家宽代理。" @retry="load">
      <div class="item-list">
        <article v-for="p in data.proxies" :key="p.id" class="item-card">
          <div class="item-head">
            <div>
              <div class="item-title">
                <strong>{{ p.name }}</strong>
                <span class="pill blue">{{ p.protocol.toUpperCase() }}{{ p.tls_enabled ? ' + TLS' : '' }}</span>
                <span v-if="p.region" class="pill neutral">{{ p.region }}</span>
                <span class="pill" :class="p.enabled ? 'mint' : 'rose'">{{ p.enabled ? '已启用' : '已停用（Fail-Closed 阻断中）' }}</span>
              </div>
              <div class="item-sub">
                <code>{{ p.server }}:{{ p.port }}</code>
                <span v-if="p.username"> · 用户 {{ p.username }}</span>
                <span v-if="p.has_password"> · 密码已加密</span>
                <span v-if="p.remark"> · {{ p.remark }}</span>
              </div>
            </div>
            <div class="item-actions">
              <button class="btn mini" :disabled="busy" @click="testProxy(p)"><Play :size="13" />测试连通</button>
              <button
                class="switch"
                role="switch"
                :aria-checked="p.enabled"
                :aria-label="'启用出口 ' + p.name"
                :disabled="busy"
                @click="toggleProxyEnabled(p)"
              ><i /></button>
              <button class="icon" title="编辑出口" aria-label="编辑出口" :disabled="busy" @click="openProxyModal(p)"><Pencil /></button>
              <button class="icon danger-text" title="删除出口" aria-label="删除出口" :disabled="busy || p.endpoint_count > 0" @click="deletingProxy = p"><Trash2 /></button>
            </div>
          </div>
          <div class="item-meta">
            <span>绑定线路：<b>{{ p.endpoint_count }} 条</b></span>
            <span v-if="testResults[p.id]" :class="testResults[p.id].ok ? 'ok-text' : 'danger-text'">
              <CheckCircle2 v-if="testResults[p.id].ok" :size="13" />
              <CircleAlert v-else :size="13" />
              {{ testResults[p.id].detail }}（{{ testResults[p.id].latency_ms }} ms）
            </span>
          </div>
        </article>
      </div>
    </LoadState>
  </section>

  <!-- ACME Global Config Modal -->
  <Modal v-if="acmeOpen" title="ACME Cloudflare DNS-01 设置" :busy="busy" @close="acmeOpen = false">
    <form class="form-grid" @submit.prevent="saveACMEConfig">
      <label class="full">ACME 联系邮箱（用于 Let's Encrypt 到期通知，可选）
        <input v-model="acmeForm.email" type="email" placeholder="admin@example.com" />
      </label>
      <label class="full">ACME 目录环境
        <select v-model="acmeForm.directory_url">
          <option :value="data.acme.production_url">Let's Encrypt 生产环境（正式可信证书）</option>
          <option :value="data.acme.staging_url">Let's Encrypt Staging（测试调试，不计正式配额）</option>
        </select>
      </label>
      <label class="full">Cloudflare API Token（需 Zone:DNS:Edit + Zone:Read 权限）
        <input
          v-model="acmeForm.cf_api_token"
          type="password"
          autocomplete="new-password"
          :disabled="acmeForm.clear_cf_api_token"
          :placeholder="data.acme.has_cf_api_token ? '已安全加密存储（留空则保持不变）' : '粘贴 Cloudflare API Token'"
        />
      </label>
      <label v-if="data.acme.has_cf_api_token" class="full check-row">
        <input v-model="acmeForm.clear_cf_api_token" type="checkbox" />清除已保存的 Cloudflare API Token
      </label>
      <div class="full"><FormActions :busy="busy" @cancel="acmeOpen = false" /></div>
    </form>
  </Modal>

  <!-- Certificate Create/Edit Modal -->
  <Modal v-if="certOpen" :title="editingCert ? '编辑 TLS 证书' : '新增 TLS 证书'" wide :busy="busy" @close="certOpen = false">
    <form class="form-grid" @submit.prevent="saveCert">
      <label>证书名称<input v-model="certForm.name" required placeholder="例如：主域名泛证书 (*.example.com)" /></label>
      <label>证书来源
        <select v-model="certForm.source" :disabled="Boolean(editingCert)">
          <option value="acme_cf">ACME 自动签发（Cloudflare DNS-01）</option>
          <option value="manual">手动导入 PEM 证书</option>
        </select>
      </label>
      <template v-if="certForm.source === 'acme_cf'">
        <label class="full">域名 / 泛域名列表（每行或逗号分隔，最多 10 个）
          <textarea v-model="certForm.domains_text" rows="3" required placeholder="example.com&#10;*.example.com" />
        </label>
        <label class="full check-row">
          <input v-model="certForm.auto_renew" type="checkbox" />到期前 30 天自动续期并推送节点
        </label>
      </template>
      <template v-else>
        <label class="full">证书链 PEM（fullchain.pem）
          <textarea class="mono" v-model="certForm.cert_pem" rows="4" :required="!editingCert" spellcheck="false" placeholder="粘贴 PEM 证书链内容" />
        </label>
        <label class="full">私钥 PEM（privkey.pem，留空则保持不变）
          <textarea
            class="mono"
            v-model="certForm.key_pem"
            rows="4"
            :required="!editingCert"
            spellcheck="false"
            autocomplete="off"
            :placeholder="editingCert ? '已安全存储（留空则保持不变）' : '粘贴 PEM 私钥内容'"
          />
        </label>
      </template>
      <div class="full"><FormActions :busy="busy" @cancel="certOpen = false" /></div>
    </form>
  </Modal>

  <!-- Delete Certificate Confirm -->
  <Modal v-if="deletingCert" title="删除 TLS 证书" :busy="busy" @close="deletingCert = null">
    <p>确定要删除证书 <strong>「{{ deletingCert.name }}」</strong> 吗？</p>
    <div class="form-actions">
      <button class="btn" :disabled="busy" @click="deletingCert = null">取消</button>
      <button class="btn danger-text" :disabled="busy" @click="confirmDeleteCert">确认删除</button>
    </div>
  </Modal>

  <!-- Egress Proxy Create/Edit Modal -->
  <Modal v-if="proxyOpen" :title="editingProxy ? '编辑静态代理出口' : '新增静态代理出口'" wide :busy="busy" @close="proxyOpen = false">
    <form class="form-grid" @submit.prevent="saveProxy">
      <label>显示名称<input v-model="proxyForm.name" required placeholder="例如：日本软银静态家宽" /></label>
      <label>代理协议
        <select v-model="proxyForm.protocol">
          <option value="socks5">SOCKS5（支持 TCP + UDP）</option>
          <option value="http">HTTP / HTTPS（仅 TCP）</option>
        </select>
      </label>
      <label>代理服务器地址<input v-model="proxyForm.server" required placeholder="203.0.113.10 或 proxy.example.com" /></label>
      <label>代理端口<input v-model.number="proxyForm.port" type="number" min="1" max="65535" required /></label>
      <label>用户名（可选）<input v-model="proxyForm.username" autocomplete="off" /></label>
      <label>密码（可选）
        <input
          v-model="proxyForm.password"
          type="password"
          autocomplete="new-password"
          :disabled="proxyForm.clear_password"
          :placeholder="editingProxy?.has_password ? '已加密存储（留空保持不变）' : ''"
        />
      </label>
      <label v-if="editingProxy?.has_password" class="full check-row">
        <input v-model="proxyForm.clear_password" type="checkbox" />清除已保存的密码
      </label>
      <template v-if="proxyForm.protocol === 'http'">
        <label class="check-row"><input v-model="proxyForm.tls_enabled" type="checkbox" />启用 HTTPS 代理（TLS）</label>
        <label>TLS SNI（可选）<input v-model="proxyForm.tls_sni" :disabled="!proxyForm.tls_enabled" placeholder="留空默认同服务器地址" /></label>
      </template>
      <label>地区标签（可选）<input v-model="proxyForm.region" placeholder="JP / US / TW" /></label>
      <label>备注（可选）<input v-model="proxyForm.remark" placeholder="家宽商 / 到期日等" /></label>
      <label class="full check-row"><input v-model="proxyForm.enabled" type="checkbox" />启用该出口（关闭后绑定线路将 Fail-Closed 阻断，不回落直连）</label>
      <div class="full"><FormActions :busy="busy" @cancel="proxyOpen = false" /></div>
    </form>
  </Modal>

  <!-- Delete Egress Proxy Confirm -->
  <Modal v-if="deletingProxy" title="删除静态代理出口" :busy="busy" @close="deletingProxy = null">
    <p>确定要删除静态代理出口 <strong>「{{ deletingProxy.name }}」</strong> 吗？</p>
    <div class="form-actions">
      <button class="btn" :disabled="busy" @click="deletingProxy = null">取消</button>
      <button class="btn danger-text" :disabled="busy" @click="confirmDeleteProxy">确认删除</button>
    </div>
  </Modal>
</template>

<style scoped>
.section-stack { display: grid; gap: 16px; }
.head-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.info-banner {
  display: flex; align-items: flex-start; gap: 8px; margin: 0; padding: 10px 12px;
  border-radius: 10px; background: var(--accent-bg); color: var(--ink); font-size: 13px; line-height: 1.55;
}
.info-banner svg { flex: 0 0 auto; margin-top: 2px; color: var(--accent); }
.item-list { display: grid; gap: 12px; }
.item-card {
  display: grid; gap: 10px; padding: 14px 16px; border: 1px solid var(--line);
  border-radius: 14px; background: var(--card);
}
.item-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.item-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.item-sub { margin-top: 4px; font-size: 13px; color: var(--muted); }
.item-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.domain-chips { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 6px; }
.domain-chips code { font-size: 12px; padding: 2px 7px; border-radius: 6px; background: var(--hover); }
.item-meta { display: flex; gap: 16px; flex-wrap: wrap; font-size: 12px; color: var(--muted); }
.ok-text { color: var(--green); display: inline-flex; align-items: center; gap: 4px; }
</style>
