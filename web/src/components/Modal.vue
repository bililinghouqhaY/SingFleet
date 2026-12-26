<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount, useId } from 'vue'
import { X } from 'lucide-vue-next'
import { notice } from '../lib/api'
const props = defineProps<{ title: string; wide?: boolean; busy?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const dialog = ref<HTMLDialogElement>()
const titleId = useId()
let observer: MutationObserver | undefined
let closing = false

function close() {
  if (closing) return
  closing = true
  emit('close')
}

function dismiss() {
  if (!props.busy) close()
}

function onNativeClose() {
  // Restoring a moved dialog queues a close event before it reopens.
  if (!dialog.value?.open) close()
}

function ensureModal(el: HTMLDialogElement) {
  if (el.matches(':modal')) return
  if (el.open) el.close()
  el.showModal()
}

onMounted(() => {
  notice.value = null
  const el = dialog.value
  if (!el?.isConnected) {
    close()
    return
  }
  ensureModal(el)
  observer = new MutationObserver(() => {
    if (closing) return
    if (!el.isConnected || !el.open) {
      close()
      return
    }
    // Moving a dialog can remove it from the top layer while leaving it open.
    ensureModal(el)
  })
  observer.observe(document.body, { childList: true })
  observer.observe(el, { attributes: true, attributeFilter: ['open'] })
})
onBeforeUnmount(() => {
  closing = true
  observer?.disconnect()
  dialog.value?.close()
})
</script>
<template>
  <Teleport to="body"
    ><dialog
      ref="dialog"
      class="modal"
      :class="{ wide }"
      :aria-labelledby="titleId"
      @cancel.prevent="dismiss"
      @click.self="dismiss"
      @close="onNativeClose"
    >
      <section class="modal-inner">
        <header>
          <h2 :id="titleId">{{ title }}</h2>
          <button
            type="button"
            class="icon"
            aria-label="关闭"
            :disabled="busy"
            @click="dismiss"
          >
            <X :size="18" />
          </button>
        </header>
        <slot />
        <div v-if="notice" class="modal-notice" :class="{ failed: notice.error }" role="status">
          {{ notice.message }}
        </div>
      </section>
    </dialog></Teleport
  >
</template>
