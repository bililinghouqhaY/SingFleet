import { ref, type Component } from 'vue'
import {
  Layers3,
  Globe,
  Shield,
  Cpu,
  Sparkles,
  Compass,
  Zap,
  Orbit,
} from 'lucide-vue-next'
import { api } from './api'

export interface AppearanceConfig {
  ui_site_name: string
  ui_site_subtitle: string
  ui_theme_accent: string
  ui_site_icon: string
}

export interface AccentPreset {
  id: AccentPresetId
  label: string
  light: string
  dark: string
}

export type AccentPresetId =
  | 'lavender'
  | 'ocean'
  | 'emerald'
  | 'indigo'
  | 'rose'
  | 'amber'
  | 'crimson'
  | 'graphite'

export type IconPresetId =
  | 'layers'
  | 'globe'
  | 'shield'
  | 'cpu'
  | 'sparkles'
  | 'compass'
  | 'zap'
  | 'orbit'

export interface IconPreset {
  id: IconPresetId
  label: string
  component: Component
  svgPaths: string
}

export const STORAGE_KEY = 'singplane-appearance-v1'
export const MAX_SITE_NAME_LEN = 32
export const MAX_SITE_SUBTITLE_LEN = 40
export const MAX_ICON_DATA_URL_BYTES = 65536
const PREFERRED_ICON_MAX_BYTES = 49152

export const DEFAULT_APPEARANCE: AppearanceConfig = {
  ui_site_name: 'SingPlane',
  ui_site_subtitle: '网络控制台',
  ui_theme_accent: 'lavender',
  ui_site_icon: 'layers',
}

export const ACCENT_PRESETS: readonly AccentPreset[] = [
  { id: 'lavender', label: '紫韵默认', light: '#6951bc', dark: '#c4b1ff' },
  { id: 'ocean', label: '冰川蓝', light: '#2563eb', dark: '#93c5fd' },
  { id: 'emerald', label: '翡翠青', light: '#0d9488', dark: '#5eead4' },
  { id: 'indigo', label: '极光靛', light: '#4f46e5', dark: '#a5b4fc' },
  { id: 'rose', label: '绯樱粉', light: '#db2777', dark: '#f9a8d4' },
  { id: 'amber', label: '琥珀金', light: '#d97706', dark: '#fcd34d' },
  { id: 'crimson', label: '朱砂红', light: '#dc2626', dark: '#fca5a5' },
  { id: 'graphite', label: '曜石灰', light: '#334155', dark: '#cbd5e1' },
] as const

export const ICON_PRESETS: readonly IconPreset[] = [
  {
    id: 'layers',
    label: '叠层',
    component: Layers3,
    svgPaths:
      '<path d="M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z"/>' +
      '<path d="M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12"/>' +
      '<path d="M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17"/>',
  },
  {
    id: 'globe',
    label: '全球',
    component: Globe,
    svgPaths:
      '<circle cx="12" cy="12" r="10"/>' +
      '<path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/>' +
      '<path d="M2 12h20"/>',
  },
  {
    id: 'shield',
    label: '护盾',
    component: Shield,
    svgPaths:
      '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  },
  {
    id: 'cpu',
    label: '核心',
    component: Cpu,
    svgPaths:
      '<rect width="16" height="16" x="4" y="4" rx="2"/>' +
      '<rect width="6" height="6" x="9" y="9" rx="1"/>' +
      '<path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/>' +
      '<path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
  },
  {
    id: 'sparkles',
    label: '星芒',
    component: Sparkles,
    svgPaths:
      '<path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"/>' +
      '<path d="M20 3v4"/><path d="M22 5h-4"/>',
  },
  {
    id: 'compass',
    label: '罗盘',
    component: Compass,
    svgPaths:
      '<circle cx="12" cy="12" r="10"/>' +
      '<polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/>',
  },
  {
    id: 'zap',
    label: '闪电',
    component: Zap,
    svgPaths:
      '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
  },
  {
    id: 'orbit',
    label: '轨道',
    component: Orbit,
    svgPaths:
      '<circle cx="12" cy="12" r="3"/>' +
      '<circle cx="19" cy="5" r="2"/>' +
      '<circle cx="5" cy="19" r="2"/>' +
      '<path d="M10.4 21.9a10 10 0 0 0 9.941-15.416"/>' +
      '<path d="M13.5 2.1a10 10 0 0 0-9.841 15.416"/>',
  },
] as const

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/
const RASTER_DATA_URL_RE =
  /^data:image\/(png|jpeg|webp|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=]+$/

export function isValidHexColor(value: string): boolean {
  return HEX_COLOR_RE.test(value.trim())
}

export function isSafeRasterIconDataUrl(value: string): boolean {
  return value.length <= MAX_ICON_DATA_URL_BYTES && RASTER_DATA_URL_RE.test(value)
}

export function findAccentPreset(value: string): AccentPreset | undefined {
  return ACCENT_PRESETS.find((preset) => preset.id === value)
}

export function findIconPreset(value: string): IconPreset {
  return ICON_PRESETS.find((preset) => preset.id === value) || ICON_PRESETS[0]
}

export function normalizeAppearance(raw?: Partial<AppearanceConfig> | null): AppearanceConfig {
  const siteName =
    typeof raw?.ui_site_name === 'string'
      ? raw.ui_site_name.trim().slice(0, MAX_SITE_NAME_LEN)
      : DEFAULT_APPEARANCE.ui_site_name
  const siteSubtitle =
    typeof raw?.ui_site_subtitle === 'string'
      ? raw.ui_site_subtitle.trim().slice(0, MAX_SITE_SUBTITLE_LEN)
      : DEFAULT_APPEARANCE.ui_site_subtitle

  let accent = ''
  if (typeof raw?.ui_theme_accent === 'string') {
    const trimmed = raw.ui_theme_accent.trim().toLowerCase()
    if (trimmed === '' || findAccentPreset(trimmed)) {
      accent = trimmed || DEFAULT_APPEARANCE.ui_theme_accent
    } else if (isValidHexColor(trimmed)) {
      accent = trimmed
    } else {
      accent = DEFAULT_APPEARANCE.ui_theme_accent
    }
  } else {
    accent = DEFAULT_APPEARANCE.ui_theme_accent
  }

  let icon = DEFAULT_APPEARANCE.ui_site_icon
  if (typeof raw?.ui_site_icon === 'string') {
    const trimmed = raw.ui_site_icon.trim()
    if (ICON_PRESETS.some((p) => p.id === trimmed)) {
      icon = trimmed
    } else if (isSafeRasterIconDataUrl(trimmed)) {
      icon = trimmed
    }
  }

  return {
    ui_site_name: siteName || DEFAULT_APPEARANCE.ui_site_name,
    ui_site_subtitle: siteSubtitle || DEFAULT_APPEARANCE.ui_site_subtitle,
    ui_theme_accent: accent,
    ui_site_icon: icon,
  }
}

function readCachedAppearance(): AppearanceConfig {
  if (typeof localStorage === 'undefined') return { ...DEFAULT_APPEARANCE }
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return { ...DEFAULT_APPEARANCE }
    return normalizeAppearance(JSON.parse(raw) as Partial<AppearanceConfig>)
  } catch {
    return { ...DEFAULT_APPEARANCE }
  }
}

function writeCachedAppearance(cfg: AppearanceConfig): void {
  if (typeof localStorage === 'undefined') return
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg))
  } catch {
    // Ignore storage quota / private-mode restrictions.
  }
}

export const appearance = ref<AppearanceConfig>(readCachedAppearance())

// --- Color Math Helpers ---

interface RGB {
  r: number
  g: number
  b: number
}

interface HSL {
  h: number
  s: number
  l: number
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v))
}

function hexToRgb(hex: string): RGB {
  const clean = hex.replace('#', '')
  const num = parseInt(clean, 16)
  return {
    r: (num >> 16) & 255,
    g: (num >> 8) & 255,
    b: num & 255,
  }
}

function rgbToHex({ r, g, b }: RGB): string {
  const toHex = (n: number) => clamp(Math.round(n), 0, 255).toString(16).padStart(2, '0')
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`
}

function rgbToHsl({ r, g, b }: RGB): HSL {
  const rn = r / 255
  const gn = g / 255
  const bn = b / 255
  const max = Math.max(rn, gn, bn)
  const min = Math.min(rn, gn, bn)
  const l = (max + min) / 2
  let h = 0
  let s = 0

  if (max !== min) {
    const d = max - min
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
    switch (max) {
      case rn:
        h = (gn - bn) / d + (gn < bn ? 6 : 0)
        break
      case gn:
        h = (bn - rn) / d + 2
        break
      default:
        h = (rn - gn) / d + 4
        break
    }
    h *= 60
  }

  return { h, s: s * 100, l: l * 100 }
}

function hslToRgb({ h, s, l }: HSL): RGB {
  const hn = (((h % 360) + 360) % 360) / 360
  const sn = clamp(s, 0, 100) / 100
  const ln = clamp(l, 0, 100) / 100

  if (sn === 0) {
    const v = Math.round(ln * 255)
    return { r: v, g: v, b: v }
  }

  const q = ln < 0.5 ? ln * (1 + sn) : ln + sn - ln * sn
  const p = 2 * ln - q
  const hue2rgb = (t: number) => {
    let tt = t
    if (tt < 0) tt += 1
    if (tt > 1) tt -= 1
    if (tt < 1 / 6) return p + (q - p) * 6 * tt
    if (tt < 1 / 2) return q
    if (tt < 2 / 3) return p + (q - p) * (2 / 3 - tt) * 6
    return p
  }

  return {
    r: Math.round(hue2rgb(hn + 1 / 3) * 255),
    g: Math.round(hue2rgb(hn) * 255),
    b: Math.round(hue2rgb(hn - 1 / 3) * 255),
  }
}

function hslToHex(hsl: HSL): string {
  return rgbToHex(hslToRgb(hsl))
}

function rgba(rgb: RGB, alpha: number): string {
  return `rgba(${Math.round(rgb.r)}, ${Math.round(rgb.g)}, ${Math.round(rgb.b)}, ${alpha})`
}

export interface AccentPalette {
  lightHex: string
  darkHex: string
  accent: string
  accentBg: string
  accentStrong: string
  hover: string
  mesh1: string
  mesh3: string
  brandGrad1: string
  brandGrad2: string
  brandGrad3: string
  accentShadow: string
  themeColor: string
}

export function resolveAccentHexes(accentIdOrHex: string): { lightHex: string; darkHex: string } {
  const trimmed = (accentIdOrHex || '').trim().toLowerCase()
  const preset = findAccentPreset(trimmed)
  if (preset) {
    return { lightHex: preset.light, darkHex: preset.dark }
  }
  if (isValidHexColor(trimmed)) {
    const hsl = rgbToHsl(hexToRgb(trimmed))
    // Keep light mode accent readable if user picks a pastel/near-white custom hex.
    const lightHex = hsl.l > 60 ? hslToHex({ h: hsl.h, s: clamp(hsl.s, 18, 92), l: 48 }) : trimmed
    // Auto-lighten dark mode accent for crisp contrast on dark frosted cards.
    const darkL = hsl.l < 70 ? clamp(Math.max(hsl.l + 28, 74), 74, 85) : clamp(hsl.l, 74, 88)
    const darkS = hsl.s < 16 ? hsl.s : clamp(hsl.s, 48, 86)
    const darkHex = hslToHex({ h: hsl.h, s: darkS, l: darkL })
    return { lightHex, darkHex }
  }
  return { lightHex: ACCENT_PRESETS[0].light, darkHex: ACCENT_PRESETS[0].dark }
}

export function deriveAccentPalette(accentIdOrHex: string, darkMode: boolean): AccentPalette {
  const { lightHex, darkHex } = resolveAccentHexes(accentIdOrHex)
  const lightRgb = hexToRgb(lightHex)
  const lightHsl = rgbToHsl(lightRgb)
  const darkRgb = hexToRgb(darkHex)
  const isNeutral = lightHsl.s < 18

  const grad1 = hslToHex({
    h: lightHsl.h - 4,
    s: isNeutral ? lightHsl.s : clamp(lightHsl.s + 10, 30, 88),
    l: clamp(lightHsl.l + 14, 42, 72),
  })
  const grad2 = hslToHex({
    h: lightHsl.h,
    s: lightHsl.s,
    l: clamp(lightHsl.l, 32, 54),
  })
  const grad3 = hslToHex({
    h: lightHsl.h + 10,
    s: isNeutral ? lightHsl.s : clamp(lightHsl.s + 4, 24, 84),
    l: clamp(lightHsl.l - 11, 22, 42),
  })

  if (!darkMode) {
    const accentBg = hslToHex({
      h: lightHsl.h,
      s: isNeutral ? Math.min(lightHsl.s, 18) : clamp(lightHsl.s, 42, 76),
      l: 95,
    })
    const accentStrong = hslToHex({
      h: lightHsl.h + 4,
      s: lightHsl.s,
      l: clamp(lightHsl.l - 9, 22, 46),
    })
    const mesh1Rgb = hslToRgb({
      h: lightHsl.h,
      s: isNeutral ? 16 : clamp(lightHsl.s, 38, 68),
      l: 87,
    })
    const mesh3Rgb = hslToRgb({
      h: lightHsl.h + 16,
      s: isNeutral ? 14 : clamp(lightHsl.s - 6, 30, 62),
      l: 89,
    })
    return {
      lightHex,
      darkHex,
      accent: lightHex,
      accentBg,
      accentStrong,
      hover: rgba(lightRgb, 0.08),
      mesh1: rgba(mesh1Rgb, 0.62),
      mesh3: rgba(mesh3Rgb, 0.52),
      brandGrad1: grad1,
      brandGrad2: grad2,
      brandGrad3: grad3,
      accentShadow: rgba(lightRgb, 0.24),
      themeColor: '#f1f3f9',
    }
  }

  const darkAccentStrong = hslToHex({
    h: lightHsl.h + 4,
    s: lightHsl.s,
    l: clamp(lightHsl.l - 4, 26, 48),
  })
  const darkMesh1Rgb = hslToRgb({
    h: lightHsl.h,
    s: isNeutral ? 16 : clamp(lightHsl.s * 0.72, 24, 52),
    l: 28,
  })
  const darkMesh3Rgb = hslToRgb({
    h: lightHsl.h + 14,
    s: isNeutral ? 14 : clamp(lightHsl.s * 0.65, 20, 46),
    l: 23,
  })

  return {
    lightHex,
    darkHex,
    accent: darkHex,
    accentBg: rgba(darkRgb, 0.16),
    accentStrong: darkAccentStrong,
    hover: rgba(darkRgb, 0.1),
    mesh1: rgba(darkMesh1Rgb, 0.5),
    mesh3: rgba(darkMesh3Rgb, 0.56),
    brandGrad1: grad1,
    brandGrad2: grad2,
    brandGrad3: grad3,
    accentShadow: rgba(lightRgb, 0.34),
    themeColor: '#141623',
  }
}

export function buildPresetFaviconDataUri(iconId: string, accentIdOrHex: string): string {
  const preset = findIconPreset(iconId)
  const palette = deriveAccentPalette(accentIdOrHex, false)
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">` +
    `<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">` +
    `<stop offset="0%" stop-color="${palette.brandGrad1}"/>` +
    `<stop offset="68%" stop-color="${palette.brandGrad2}"/>` +
    `<stop offset="100%" stop-color="${palette.brandGrad3}"/>` +
    `</linearGradient></defs>` +
    `<rect width="40" height="40" rx="11" fill="url(#g)"/>` +
    `<g transform="translate(8 8)" fill="none" stroke="#ffffff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">` +
    `${preset.svgPaths}</g></svg>`
  return 'data:image/svg+xml,' + encodeURIComponent(svg)
}

function updateFaviconAndMeta(cfg: AppearanceConfig, themeColor: string): void {
  if (typeof document === 'undefined' || !document.head) return

  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
  if (!link) {
    link = document.createElement('link')
    link.rel = 'icon'
    document.head.appendChild(link)
  }

  if (isSafeRasterIconDataUrl(cfg.ui_site_icon)) {
    const mimeMatch = /^data:(image\/[a-z0-9.+-]+);base64,/i.exec(cfg.ui_site_icon)
    link.type = mimeMatch?.[1] || 'image/png'
    link.href = cfg.ui_site_icon
  } else {
    link.type = 'image/svg+xml'
    link.href = buildPresetFaviconDataUri(cfg.ui_site_icon, cfg.ui_theme_accent)
  }

  let meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')
  if (!meta) {
    meta = document.createElement('meta')
    meta.name = 'theme-color'
    document.head.appendChild(meta)
  }
  meta.content = themeColor
}

function updateDocumentTitle(cfg: AppearanceConfig): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return
  const pathname = window.location?.pathname || ''
  const isAdmin = /^\/admin(?:\/|$)/.test(pathname)
  const titleName = cfg.ui_site_name.trim() || DEFAULT_APPEARANCE.ui_site_name
  document.title = `${titleName} · ${isAdmin ? '管理控制台' : '成员入口'}`
}

export function applyAppearance(cfg?: Partial<AppearanceConfig>): AppearanceConfig {
  const next = cfg ? normalizeAppearance({ ...appearance.value, ...cfg }) : normalizeAppearance(appearance.value)
  appearance.value = next

  if (typeof document !== 'undefined' && document.documentElement) {
    const root = document.documentElement
    const darkMode = root.dataset.theme === 'dark'
    const palette = deriveAccentPalette(next.ui_theme_accent, darkMode)

    root.style.setProperty('--accent', palette.accent)
    root.style.setProperty('--accent-bg', palette.accentBg)
    root.style.setProperty('--accent-strong', palette.accentStrong)
    root.style.setProperty('--hover', palette.hover)
    root.style.setProperty('--mesh1', palette.mesh1)
    root.style.setProperty('--mesh3', palette.mesh3)
    root.style.setProperty('--brand-grad-1', palette.brandGrad1)
    root.style.setProperty('--brand-grad-2', palette.brandGrad2)
    root.style.setProperty('--brand-grad-3', palette.brandGrad3)
    root.style.setProperty('--accent-shadow', palette.accentShadow)

    updateFaviconAndMeta(next, palette.themeColor)
  }

  updateDocumentTitle(next)
  return next
}

export async function loadAppearance(): Promise<AppearanceConfig> {
  try {
    const remote = await api<Partial<AppearanceConfig>>('ui-appearance')
    const normalized = normalizeAppearance(remote)
    writeCachedAppearance(normalized)
    return applyAppearance(normalized)
  } catch {
    return applyAppearance(appearance.value)
  }
}

export async function saveAppearance(cfg: Partial<AppearanceConfig>): Promise<AppearanceConfig> {
  const normalized = normalizeAppearance({ ...appearance.value, ...cfg })
  const payload: AppearanceConfig = {
    ui_site_name: normalized.ui_site_name,
    ui_site_subtitle: normalized.ui_site_subtitle,
    ui_theme_accent: normalized.ui_theme_accent,
    ui_site_icon: normalized.ui_site_icon,
  }
  await api('admin/settings', 'PUT', payload)
  writeCachedAppearance(payload)
  return applyAppearance(payload)
}

export function resetAppearance(): AppearanceConfig {
  return applyAppearance({ ...DEFAULT_APPEARANCE })
}

// --- Custom Raster Icon Upload & Canvas Downscale ---

const ALLOWED_ICON_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/x-icon',
  'image/vnd.microsoft.icon',
])
const ALLOWED_ICON_EXT_RE = /\.(png|jpe?g|webp|ico)$/i
const MAX_UPLOAD_SOURCE_BYTES = 10 * 1024 * 1024

function renderSquareDataUrl(
  img: HTMLImageElement,
  size: number,
  mime: 'image/png' | 'image/webp',
  quality?: number,
): string {
  const canvas = document.createElement('canvas')
  canvas.width = size
  canvas.height = size
  const ctx = canvas.getContext('2d')
  if (!ctx) throw new Error('浏览器不支持画布缩放，无法处理图标')

  const srcW = img.naturalWidth || img.width
  const srcH = img.naturalHeight || img.height
  if (!srcW || !srcH) throw new Error('无法读取图片尺寸，请换一张图片')

  const crop = Math.min(srcW, srcH)
  const sx = (srcW - crop) / 2
  const sy = (srcH - crop) / 2

  ctx.clearRect(0, 0, size, size)
  ctx.imageSmoothingEnabled = true
  ctx.imageSmoothingQuality = 'high'
  ctx.drawImage(img, sx, sy, crop, crop, 0, 0, size, size)

  return quality !== undefined ? canvas.toDataURL(mime, quality) : canvas.toDataURL(mime)
}

export async function resizeIconFileToDataUrl(file: File): Promise<string> {
  const mime = (file.type || '').toLowerCase()
  if (mime === 'image/svg+xml' || /\.svgz?$/i.test(file.name)) {
    throw new Error('出于安全限制不支持 SVG 图片，请上传 PNG、JPG、WebP 或 ICO 图标')
  }
  if ((mime && !ALLOWED_ICON_MIMES.has(mime)) || (!mime && !ALLOWED_ICON_EXT_RE.test(file.name))) {
    throw new Error('仅支持 PNG、JPG、WebP 或 ICO 格式的图片')
  }
  if (file.size > MAX_UPLOAD_SOURCE_BYTES) {
    throw new Error('图片文件过大（超过 10 MB），请先裁剪后再上传')
  }

  const objectUrl = URL.createObjectURL(file)
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image()
      el.onload = () => resolve(el)
      el.onerror = () => reject(new Error('图片解码失败，请确认文件未损坏'))
      el.src = objectUrl
    })

    // Prefer lossless crisp PNG at 128 -> 96 -> 64 to keep broad backend & favicon compatibility.
    const candidates: Array<{ size: number; mime: 'image/png' | 'image/webp'; quality?: number }> = [
      { size: 128, mime: 'image/png' },
      { size: 96, mime: 'image/png' },
      { size: 64, mime: 'image/png' },
      { size: 128, mime: 'image/webp', quality: 0.86 },
      { size: 96, mime: 'image/webp', quality: 0.8 },
    ]

    for (const c of candidates) {
      const dataUrl = renderSquareDataUrl(img, c.size, c.mime, c.quality)
      if (dataUrl.length <= PREFERRED_ICON_MAX_BYTES && isSafeRasterIconDataUrl(dataUrl)) {
        return dataUrl
      }
    }

    throw new Error('压缩后的图标仍超过体积上限，请选择画面更简洁的图片')
  } finally {
    URL.revokeObjectURL(objectUrl)
  }
}
