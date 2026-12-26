<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { api, useAction } from '../lib/api'
import type { PhysicalNode } from '../types'
import Modal from './Modal.vue'

interface AgentReleaseRow {
  version: string
  arch: string
  sha256: string
  signature_amd64: string
  signature_arm64: string
}

interface AgentReleasesResponse {
  items: AgentReleaseRow[]
  target_version: string
}

const props = defineProps<{
  node: PhysicalNode | null
  globalTargetVersion: string
  fleetArches: string[]
  busy?: boolean
}>()
const emit = defineEmits<{ close: []; done: [] }>()
const { busy: submitting, run } = useAction()
const busy = computed(() => Boolean(props.busy || submitting.value))
const architectures = ['amd64', 'arm64'] as const
const version = ref(props.node?.desired_agent_version || '')
const releaseBase = ref('')
const digest = ref({ amd64: '', arm64: '' })
const signature = ref({ amd64: '', arm64: '' })
const releases = ref<AgentReleaseRow[]>([])
const targetFromReleases = ref<string>()
const fleetTargetVersion = computed(() => targetFromReleases.value ?? props.globalTargetVersion)
const loadingReleases = ref(true)
const releaseLoadFailed = ref(false)
const showManualFields = ref(false)
let versionEdited = false
let active = true

interface ReleaseSummary {
  version: string
  arches: string[]
}

const signedVersions = computed<ReleaseSummary[]>(() => {
  const byVersion = new Map<string, Set<string>>()
  for (const row of releases.value) {
    const hasSig = row.arch === 'amd64' ? Boolean(row.signature_amd64) : row.arch === 'arm64' ? Boolean(row.signature_arm64) : false
    if (!row.version || !row.sha256 || !hasSig) continue
    if (!byVersion.has(row.version)) byVersion.set(row.version, new Set())
    byVersion.get(row.version)!.add(row.arch)
  }
  return Array.from(byVersion.entries()).map(([ver, arches]) => ({
    version: ver,
    arches: Array.from(arches).sort(),
  }))
})

const bareVersion = (value?: string) => (value || '').trim().replace(/^v/, '')
const normalizedVersion = computed(() => bareVersion(version.value))

const requiredArches = computed(() =>
  props.node ? [props.node.arch || 'amd64'] : props.fleetArches,
)
const eligibleReleases = computed(() =>
  signedVersions.value.filter(item => requiredArches.value.every(arch => item.arches.includes(arch))),
)
const selectedRelease = computed(() =>
  eligibleReleases.value.find(item => item.version === normalizedVersion.value),
)
const inheritsFleetTarget = computed(() => props.node && !version.value)

async function loadReleases() {
  try {
    const data = await api<AgentReleasesResponse>('admin/agent-releases')
    if (!active) return
    releases.value = Array.isArray(data.items) ? data.items : []
    targetFromReleases.value = data.target_version
    const latest = eligibleReleases.value[0]?.version
    if (!latest || version.value || versionEdited) return
    const current = bareVersion(props.node?.agent_version)
    const fleet = bareVersion(fleetTargetVersion.value)
    if (props.node && (latest === current || latest === fleet)) return
    version.value = latest
  } catch {
    if (active) releaseLoadFailed.value = true
  } finally {
    if (active) loadingReleases.value = false
  }
}

onMounted(loadReleases)
onBeforeUnmount(() => { active = false })

function selectSignedVersion(ver: string) {
  versionEdited = true
  version.value = ver
  digest.value = { amd64: '', arm64: '' }
  signature.value = { amd64: '', arm64: '' }
  showManualFields.value = false
}

function submit() {
  if (busy.value) return
  const node = props.node
  const body: Record<string, string> = { version: version.value }
  if (!inheritsFleetTarget.value) {
    for (const arch of architectures) {
      if (digest.value[arch]) body[`sha256_${arch}`] = digest.value[arch]
      if (signature.value[arch]) body[`signature_${arch}`] = signature.value[arch]
    }
  }
  if (!node && releaseBase.value) body.release_base = releaseBase.value
  void run(async () => {
    await api(node ? `admin/nodes/${node.id}/upgrade-agent` : 'admin/nodes/upgrade-agent-all', 'POST', body)
    emit('done')
    emit('close')
  }, '代理升级目标已保存')
}
</script>

<template>
  <Modal :title="(node?.name || '全部节点') + ' · singplane-agent 升级'" :busy="busy" @close="emit('close')">
    <form @submit.prevent="submit">
      <p v-if="loadingReleases" class="muted" role="status">正在加载已签名版本…</p>
      <p v-else-if="releaseLoadFailed" class="muted" role="status">无法加载已签名版本，可输入已知版本或手动录入签名。</p>
      <div v-if="eligibleReleases.length > 0" class="signed-releases">
        <span class="signed-label">已签名可用版本（点击直接选用）</span>
        <div class="signed-chips">
          <button
            v-for="item in eligibleReleases"
            :key="item.version"
            type="button"
            class="chip"
            :class="{ active: normalizedVersion === item.version }"
            :disabled="busy"
            @click="selectSignedVersion(item.version)"
          >
            v{{ item.version }}
            <small>{{ item.arches.map((a) => a.toUpperCase()).join(' + ') }}</small>
          </button>
        </div>
      </div>

      <label>目标版本
        <input v-model.trim="version" placeholder="1.3.0" :required="!node" :disabled="busy" @input="versionEdited = true" />
      </label>
      <p class="muted">
        <template v-if="node">
          当前版本：<code>{{ node.agent_version || '未知' }}</code> · 架构：<code>{{ (node.arch || 'amd64').toUpperCase() }}</code>。
          版本留空可让此节点跟随全局目标{{ fleetTargetVersion ? `（当前全局：v${fleetTargetVersion}）` : '' }}。
        </template>
        <template v-else>
          提交后，所有节点将自动跟随此版本并触发 OTA，已有的单节点目标将清除。
        </template>
      </p>

      <p v-if="node?.last_error?.includes('ota_public_key not configured')" class="help-box">
        此节点缺少 OTA 公钥。请在该节点使用最新安装命令配置 <code>--ota-public-key</code>，然后重试升级。
      </p>

      <div v-if="selectedRelease" class="signed-banner">
        版本 <strong>v{{ normalizedVersion }}</strong> 已登记 Ed25519 签名（{{ selectedRelease.arches.map((a) => a.toUpperCase()).join(' + ') }}），可直接保存升级目标。
      </div>

      <div v-if="!inheritsFleetTarget && (!selectedRelease || showManualFields)" class="manual-block">
        <template v-for="arch in architectures" :key="arch">
          <label>SHA-256 · {{ arch.toUpperCase() }}
            <input v-model.trim="digest[arch]" pattern="[A-Fa-f0-9]{64}" spellcheck="false" :disabled="busy" />
          </label>
          <label>Ed25519 签名 · {{ arch.toUpperCase() }}
            <input v-model.trim="signature[arch]" spellcheck="false" :disabled="busy" />
          </label>
        </template>
        <p class="muted">首次录入新版本时需填写 SHA-256 与离线 Ed25519 签名，可使用 <code>scripts/publish-agent-ota.py</code> 签发入库。</p>
      </div>
      <div v-else-if="selectedRelease" class="manual-toggle">
        <button type="button" class="link-btn" :disabled="busy" @click="showManualFields = true">
          {{ node ? '高级：手动录入版本签名' : '高级：手动录入或覆盖版本签名' }}
        </button>
      </div>

      <label v-if="!node">发布目录 URL（可选）
        <input v-model.trim="releaseBase" type="url" placeholder="https://sub.example.com/downloads" :disabled="busy" />
        <small>下载地址须与节点配置的面板地址同源。</small>
      </label>
      <footer class="form-actions">
        <button type="button" class="btn" :disabled="busy" @click="emit('close')">取消</button>
        <button type="submit" class="btn primary" :disabled="busy">{{ busy ? '提交中…' : '保存升级目标' }}</button>
      </footer>
    </form>
  </Modal>
</template>

<style scoped>
.signed-releases {
  margin-bottom: 12px;
}
.signed-label {
  display: block;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 6px;
}
.signed-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--field);
  color: var(--ink);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.chip small {
  font-size: 11px;
  font-weight: 500;
  color: var(--muted);
}
.chip.active {
  border-color: var(--accent);
  background: var(--accent-bg);
  color: var(--accent);
}
.chip.active small {
  color: var(--accent);
}
.signed-banner {
  margin: 10px 0 12px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, #16a34a 35%, var(--line));
  background: color-mix(in srgb, #16a34a 10%, var(--field));
  color: var(--ink);
  font-size: 13px;
  line-height: 1.5;
}
.manual-toggle {
  margin-bottom: 10px;
}
.link-btn {
  padding: 0;
  border: 0;
  background: none;
  color: var(--muted);
  font-size: 12px;
  text-decoration: underline;
  cursor: pointer;
}
.link-btn:hover {
  color: var(--ink);
}
</style>
