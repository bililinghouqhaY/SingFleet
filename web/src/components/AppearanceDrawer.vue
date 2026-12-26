<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  Check,
  Palette,
  Pipette,
  RotateCcw,
  Trash2,
  Upload,
  X,
} from 'lucide-vue-next'
import { errorText, notify } from '../lib/api'
import {
  ACCENT_PRESETS,
  DEFAULT_APPEARANCE,
  ICON_PRESETS,
  MAX_SITE_NAME_LEN,
  MAX_SITE_SUBTITLE_LEN,
  appearance,
  applyAppearance,
  buildPresetFaviconDataUri,
  findAccentPreset,
  findIconPreset,
  isSafeRasterIconDataUrl,
  isValidHexColor,
  resizeIconFileToDataUrl,
  resolveAccentHexes,
  saveAppearance,
  type AppearanceConfig,
} from '../lib/appearance'

const emit = defineEmits<{ close: [] }>()

const dialog = ref<HTMLDialogElement>()
const fileInput = ref<HTMLInputElement>()

const snapshot: AppearanceConfig = { ...appearance.value }
const draft = ref<AppearanceConfig>({ ...snapshot })
const hexInput = ref(resolveAccentHexes(snapshot.ui_theme_accent).lightHex)

const uploading = ref(false)
const saving = ref(false)
const saved = ref(false)
const uploadError = ref('')
const saveError = ref('')
const dragOver = ref(false)

const isCustomIcon = computed(() => isSafeRasterIconDataUrl(draft.value.ui_site_icon))
const activeIconPreset = computed(() => findIconPreset(draft.value.ui_site_icon))
const activeAccentPreset = computed(() => findAccentPreset(draft.value.ui_theme_accent))
const isCustomAccent = computed(
  () => !activeAccentPreset.value && isValidHexColor(draft.value.ui_theme_accent),
)
const resolvedHexes = computed(() => resolveAccentHexes(draft.value.ui_theme_accent))
const displayTitle = computed(() => draft.value.ui_site_name.trim() || DEFAULT_APPEARANCE.ui_site_name)
const displaySubtitle = computed(
  () => draft.value.ui_site_subtitle.trim() || DEFAULT_APPEARANCE.ui_site_subtitle,
)
const previewFaviconSrc = computed(() =>
  isCustomIcon.value
    ? draft.value.ui_site_icon
    : buildPresetFaviconDataUri(draft.value.ui_site_icon, draft.value.ui_theme_accent),
)
const customIconSizeKb = computed(() => {
  if (!isCustomIcon.value) return ''
  return (draft.value.ui_site_icon.length / 1024).toFixed(1) + ' KB'
})
const hexInvalid = computed(() => {
  const v = hexInput.value.trim()
  return v.length > 0 && !isValidHexColor(v.startsWith('#') ? v : '#' + v)
})
const isDirty = computed(
  () =>
    draft.value.ui_site_name !== snapshot.ui_site_name ||
    draft.value.ui_site_subtitle !== snapshot.ui_site_subtitle ||
    draft.value.ui_theme_accent !== snapshot.ui_theme_accent ||
    draft.value.ui_site_icon !== snapshot.ui_site_icon,
)

watch(
  draft,
  (val) => {
    applyAppearance(val)
  },
  { deep: true },
)

function selectAccentPreset(id: string) {
  const preset = findAccentPreset(id)
  if (!preset) return
  draft.value.ui_theme_accent = preset.id
  hexInput.value = preset.light
  saveError.value = ''
}

function onColorPickerInput(event: Event) {
  const value = (event.target as HTMLInputElement).value.trim().toLowerCase()
  if (!isValidHexColor(value)) return
  draft.value.ui_theme_accent = value
  hexInput.value = value
  saveError.value = ''
}

function onHexTextInput(event: Event) {
  const raw = (event.target as HTMLInputElement).value.trim()
  hexInput.value = raw
  const candidate = raw.startsWith('#') ? raw : '#' + raw
  if (isValidHexColor(candidate)) {
    draft.value.ui_theme_accent = candidate.toLowerCase()
    saveError.value = ''
  }
}

function selectPresetIcon(id: string) {
  draft.value.ui_site_icon = id
  uploadError.value = ''
  saveError.value = ''
}

function triggerFilePick() {
  if (uploading.value || saving.value) return
  fileInput.value?.click()
}

async function processIconFile(file: File | undefined) {
  if (!file) return
  uploading.value = true
  uploadError.value = ''
  saveError.value = ''
  try {
    const dataUrl = await resizeIconFileToDataUrl(file)
    draft.value.ui_site_icon = dataUrl
  } catch (err) {
    uploadError.value = errorText(err)
  } finally {
    uploading.value = false
    if (fileInput.value) fileInput.value.value = ''
  }
}

function onFileChange(event: Event) {
  const input = event.target as HTMLInputElement
  void processIconFile(input.files?.[0])
}

function onDropFile(event: DragEvent) {
  dragOver.value = false
  if (uploading.value || saving.value) return
  void processIconFile(event.dataTransfer?.files?.[0])
}

function removeCustomIcon() {
  draft.value.ui_site_icon = DEFAULT_APPEARANCE.ui_site_icon
  uploadError.value = ''
}

function resetToDefault() {
  draft.value = { ...DEFAULT_APPEARANCE }
  hexInput.value = ACCENT_PRESETS[0].light
  uploadError.value = ''
  saveError.value = ''
}

function cancelAndClose() {
  if (saving.value) return
  applyAppearance(snapshot)
  emit('close')
}

async function handleSave() {
  if (saving.value || uploading.value) return
  saving.value = true
  saveError.value = ''
  try {
    await saveAppearance({
      ui_site_name: displayTitle.value.slice(0, MAX_SITE_NAME_LEN),
      ui_site_subtitle: displaySubtitle.value.slice(0, MAX_SITE_SUBTITLE_LEN),
      ui_theme_accent: draft.value.ui_theme_accent,
      ui_site_icon: draft.value.ui_site_icon,
    })
    saved.value = true
    notify('外观设置已保存并同步全站')
    emit('close')
  } catch (err) {
    saveError.value = errorText(err)
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  dialog.value?.showModal()
})

onBeforeUnmount(() => {
  if (!saved.value) {
    applyAppearance(snapshot)
  }
  dialog.value?.close()
})
</script>

<template>
  <Teleport to="body">
    <dialog
      ref="dialog"
      class="appearance-drawer"
      aria-labelledby="appearance-drawer-title"
      @cancel.prevent="cancelAndClose"
      @click="$event.target === dialog && cancelAndClose()"
    >
      <section class="appearance-sheet">
        <header class="appearance-head">
          <div class="appearance-title-wrap">
            <span class="tile violet"><Palette :size="18" /></span>
            <div>
              <h2 id="appearance-drawer-title">外观工作室</h2>
              <small>实时预览品牌标识、浏览器标签图标与全站主题色</small>
            </div>
          </div>
          <button
            type="button"
            class="icon"
            aria-label="关闭"
            :disabled="saving"
            @click="cancelAndClose"
          >
            <X :size="18" />
          </button>
        </header>

        <div class="appearance-body">
          <!-- Live Mini Preview -->
          <div class="appearance-preview">
            <div class="preview-browser-bar">
              <span class="preview-dots"><i /><i /><i /></span>
              <span class="preview-tab">
                <img :src="previewFaviconSrc" class="preview-favicon" alt="" />
                <span>{{ displayTitle }} · 管理控制台</span>
              </span>
              <span v-if="isDirty" class="preview-live-tag">预览中</span>
            </div>
            <div class="preview-stage">
              <div class="preview-brand-row">
                <span class="brand-symbol" :class="{ 'is-custom': isCustomIcon }">
                  <img
                    v-if="isCustomIcon"
                    :src="draft.ui_site_icon"
                    class="brand-custom-img"
                    alt=""
                  />
                  <component v-else :is="activeIconPreset.component" :size="22" :stroke-width="2.1" />
                </span>
                <div class="preview-brand-text">
                  <strong>{{ displayTitle }}</strong>
                  <small>{{ displaySubtitle }}</small>
                </div>
                <span class="preview-btn-pill">主按钮</span>
              </div>
              <div class="preview-nav-row">
                <span class="preview-nav-pill active">仪表盘<i /></span>
                <span class="preview-nav-pill">物理节点</span>
                <span class="preview-meter"><i style="width: 72%" /></span>
              </div>
            </div>
          </div>

          <!-- Section 1: Brand Identity -->
          <div class="appearance-section">
            <div class="appearance-section-head">
              <h3>品牌标识</h3>
              <span class="fine">同步更新侧边栏与浏览器标题</span>
            </div>
            <div class="appearance-fields">
              <label>
                <span class="label-row">
                  <span>站点名称</span>
                  <small class="inline">{{ draft.ui_site_name.length }}/{{ MAX_SITE_NAME_LEN }}</small>
                </span>
                <input
                  v-model="draft.ui_site_name"
                  :maxlength="MAX_SITE_NAME_LEN"
                  placeholder="SingPlane"
                  autocomplete="off"
                />
              </label>
              <label>
                <span class="label-row">
                  <span>侧边栏副标题</span>
                  <small class="inline">{{ draft.ui_site_subtitle.length }}/{{ MAX_SITE_SUBTITLE_LEN }}</small>
                </span>
                <input
                  v-model="draft.ui_site_subtitle"
                  :maxlength="MAX_SITE_SUBTITLE_LEN"
                  placeholder="网络控制台"
                  autocomplete="off"
                />
              </label>
            </div>
          </div>

          <!-- Section 2: Site Icon & Favicon -->
          <div class="appearance-section">
            <div class="appearance-section-head">
              <h3>网站图标（Favicon &amp; Logo）</h3>
              <span class="fine">同步侧边栏徽标与标签页图标</span>
            </div>

            <div class="icon-picker-grid" role="radiogroup" aria-label="内置矢量图标">
              <button
                v-for="item in ICON_PRESETS"
                :key="item.id"
                type="button"
                class="icon-tile"
                :class="{ active: !isCustomIcon && draft.ui_site_icon === item.id }"
                :aria-checked="!isCustomIcon && draft.ui_site_icon === item.id"
                role="radio"
                @click="selectPresetIcon(item.id)"
              >
                <span class="icon-tile-glyph">
                  <component :is="item.component" :size="20" :stroke-width="2" />
                </span>
                <span>{{ item.label }}</span>
                <span v-if="!isCustomIcon && draft.ui_site_icon === item.id" class="icon-tile-check">
                  <Check :size="11" :stroke-width="3" />
                </span>
              </button>
            </div>

            <input
              ref="fileInput"
              type="file"
              accept="image/png,image/jpeg,image/webp,image/x-icon,.ico"
              class="sr-only-input"
              @change="onFileChange"
            />

            <div
              class="icon-upload-box"
              :class="{ 'drag-over': dragOver, 'has-custom': isCustomIcon }"
              @dragover.prevent="dragOver = true"
              @dragleave.prevent="dragOver = false"
              @drop.prevent="onDropFile"
            >
              <template v-if="isCustomIcon">
                <img :src="draft.ui_site_icon" class="icon-upload-thumb" alt="自定义图标预览" />
                <div class="icon-upload-meta">
                  <strong>已启用自定义图片</strong>
                  <small>128×128 居中裁剪压缩 · {{ customIconSizeKb }}</small>
                </div>
                <div class="icon-upload-actions">
                  <button
                    type="button"
                    class="btn mini"
                    :disabled="uploading || saving"
                    @click="triggerFilePick"
                  >
                    <Upload :size="13" />更换
                  </button>
                  <button
                    type="button"
                    class="btn mini danger-text"
                    :disabled="uploading || saving"
                    title="移除自定义图片并恢复默认图标"
                    @click="removeCustomIcon"
                  >
                    <Trash2 :size="13" />移除
                  </button>
                </div>
              </template>
              <template v-else>
                <div class="icon-upload-meta">
                  <strong>上传自定义图片</strong>
                  <small>支持 PNG / JPG / WebP / ICO，自动压缩为 128×128</small>
                </div>
                <button
                  type="button"
                  class="btn mini"
                  :disabled="uploading || saving"
                  @click="triggerFilePick"
                >
                  <Upload :size="14" />{{ uploading ? '处理中…' : '上传图片' }}
                </button>
              </template>
            </div>
            <p v-if="uploadError" class="inline-alert" role="alert" style="margin-top: 8px; margin-bottom: 0">
              {{ uploadError }}
            </p>
          </div>

          <!-- Section 3: Theme Accent Color -->
          <div class="appearance-section">
            <div class="appearance-section-head">
              <h3>主题色彩</h3>
              <span class="fine">自动协调浅色 / 深色模式与背景光晕</span>
            </div>

            <div class="accent-swatch-grid" role="radiogroup" aria-label="精选主题配色">
              <button
                v-for="preset in ACCENT_PRESETS"
                :key="preset.id"
                type="button"
                class="accent-swatch-item"
                :class="{ active: draft.ui_theme_accent === preset.id }"
                :aria-checked="draft.ui_theme_accent === preset.id"
                role="radio"
                @click="selectAccentPreset(preset.id)"
              >
                <span
                  class="accent-orb"
                  :style="{
                    '--orb-light': preset.light,
                    '--orb-dark': preset.dark,
                  }"
                >
                  <Check v-if="draft.ui_theme_accent === preset.id" :size="14" :stroke-width="3" />
                </span>
                <span>{{ preset.label }}</span>
              </button>
            </div>

            <div class="custom-color-row">
              <label class="color-well" :class="{ active: isCustomAccent }" title="自定义取色器">
                <input
                  type="color"
                  :value="resolvedHexes.lightHex"
                  aria-label="自定义主题色取色器"
                  @input="onColorPickerInput"
                />
                <span class="color-well-swatch" :style="{ background: resolvedHexes.lightHex }">
                  <Pipette :size="14" />
                </span>
              </label>
              <div class="custom-color-input-wrap">
                <input
                  :value="hexInput"
                  type="text"
                  class="mono"
                  maxlength="7"
                  placeholder="#6951bc"
                  spellcheck="false"
                  aria-label="HEX 主题色值"
                  @input="onHexTextInput"
                />
                <small v-if="hexInvalid" class="danger-text">请输入 6 位 HEX 色值，如 #2563eb</small>
                <small v-else>深色模式自动提亮为 <code>{{ resolvedHexes.darkHex }}</code></small>
              </div>
            </div>
          </div>

          <div v-if="saveError" class="modal-notice failed" role="alert">
            {{ saveError }}
          </div>
        </div>

        <footer class="appearance-foot">
          <button
            type="button"
            class="btn mini"
            :disabled="saving || uploading"
            @click="resetToDefault"
          >
            <RotateCcw :size="14" />恢复默认
          </button>
          <div class="appearance-foot-right">
            <button type="button" class="btn" :disabled="saving" @click="cancelAndClose">
              取消
            </button>
            <button
              type="button"
              class="btn primary"
              :disabled="saving || uploading || hexInvalid"
              @click="handleSave"
            >
              <Check :size="15" />{{ saving ? '保存中…' : '保存外观' }}
            </button>
          </div>
        </footer>
      </section>
    </dialog>
  </Teleport>
</template>
