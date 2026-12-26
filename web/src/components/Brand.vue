<script setup lang="ts">
import { computed } from 'vue'
import { appearance, findIconPreset, isSafeRasterIconDataUrl } from '../lib/appearance'

const isCustomIcon = computed(() => isSafeRasterIconDataUrl(appearance.value.ui_site_icon))
const presetIcon = computed(() => findIconPreset(appearance.value.ui_site_icon).component)
const siteName = computed(() => appearance.value.ui_site_name || 'SingFleet')
</script>
<template>
  <span class="brand"
    ><span class="brand-symbol" :class="{ 'is-custom': isCustomIcon }"
      ><img
        v-if="isCustomIcon"
        :src="appearance.ui_site_icon"
        class="brand-custom-img"
        alt=""
      /><component v-else :is="presetIcon" :size="23" :stroke-width="2.1" /></span
    ><b>{{ siteName }}</b></span
  >
</template>
