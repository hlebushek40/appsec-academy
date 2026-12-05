<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()
const payload = ref(props.lab.demoInput || "<img src=x onerror=alert('XSS')>")
const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const frame = ref<HTMLIFrameElement | null>(null)
const alertSeen = ref(false)
const rendered = ref(false)
const runRequested = ref(false)
const b64 = computed(() => {
  const bytes = new TextEncoder().encode(payload.value)
  let binary = ''
  bytes.forEach(byte => { binary += String.fromCharCode(byte) })
  return btoa(binary)
})
const text = computed(() => props.isEnglish ? {
  task: 'Test how the same input behaves when treated as HTML or plain text.',
  vulnerable: 'Vulnerable output', fixed: 'Fixed output', input: 'HTML test input',
  run: 'Run in isolated frame', reset: 'Reset', result: 'Frame result',
  alert: 'The payload triggered a JavaScript alert inside the isolated frame.',
  noAlert: 'No alert was observed. That does not prove that every XSS vector is blocked.',
  fixedNote: 'The input is assigned to textContent. Tags are displayed as text and are not parsed as HTML.',
  vulnerableNote: 'The input is assigned to innerHTML in a sandboxed iframe. This reproduces a dangerous sink without granting the frame access to the parent app.',
  safety: 'The frame uses sandbox="allow-scripts" without allow-same-origin. Its script cannot read the parent Vue app or its storage.',
} : {
  task: 'Проверь, как один и тот же ввод ведёт себя при обработке как HTML и как обычный текст.',
  vulnerable: 'Уязвимый вывод', fixed: 'Исправленный вывод', input: 'Тестовый HTML-ввод',
  run: 'Запустить в изолированном фрейме', reset: 'Сбросить', result: 'Результат во фрейме',
  alert: 'Тестовый сценарий вызвал JavaScript alert внутри изолированного фрейма.',
  noAlert: 'Срабатывание alert не обнаружено. Это не доказывает, что все варианты XSS заблокированы.',
  fixedNote: 'Ввод передаётся в textContent. Теги отображаются как текст и не разбираются как HTML.',
  vulnerableNote: 'Ввод передаётся в innerHTML внутри изолированного iframe. Это показывает опасный способ вывода, не давая фрейму доступа к родительскому приложению.',
  safety: 'У iframe задан sandbox="allow-scripts" без allow-same-origin. Скрипт не может читать Vue-приложение или его хранилище.',
})
const srcdoc = computed(() => {
  const sink = !runRequested.value ? "target.textContent = 'Press Run to render the input'" : mode.value === 'fixed' ? 'target.textContent = payload' : `
    target.innerHTML = payload;
    target.querySelectorAll('script').forEach(oldScript => {
      const script = document.createElement('script');
      for (const attr of oldScript.attributes) script.setAttribute(attr.name, attr.value);
      script.textContent = oldScript.textContent;
      oldScript.replaceWith(script);
    });`
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; img-src data:; style-src 'unsafe-inline'"><style>body{font:14px system-ui;color:#dce9df;background:#0a100c;padding:12px;overflow-wrap:anywhere}#target{border:1px dashed #45664b;padding:12px;min-height:40px;white-space:pre-wrap}</style></head><body><strong>Isolated output</strong><div id="target"></div><script>
    const payload = decodeURIComponent(escape(atob('${b64.value}')));
    window.alert = message => parent.postMessage({ type: 'appsec-alert', message: String(message) }, '*');
    const target = document.getElementById('target');
    ${sink}
    parent.postMessage({ type: 'appsec-rendered' }, '*');
  <\/script></body></html>`
})
function onMessage(event: MessageEvent) {
  if (event.source !== frame.value?.contentWindow || !event.data || typeof event.data !== 'object') return
  if (event.data.type === 'appsec-alert') {
    alertSeen.value = true
    emit('passed')
  }
  if (event.data.type === 'appsec-rendered') rendered.value = true
}
function run() {
  alertSeen.value = false
  rendered.value = false
  runRequested.value = true
  if (frame.value) frame.value.srcdoc = srcdoc.value
  if (mode.value === 'fixed' && /<|onerror\\s*=|javascript:/i.test(payload.value)) emit('passed')
}
watch([mode, payload], () => { alertSeen.value = false; rendered.value = false; runRequested.value = false })
onMounted(() => window.addEventListener('message', onMessage))
onBeforeUnmount(() => window.removeEventListener('message', onMessage))
</script>

<template>
  <div class="sandbox-stack">
    <p class="sandbox-intro">{{ text.task }}</p>
    <div class="mode-switch">
      <button :class="{ active: mode === 'vulnerable' }" @click="mode = 'vulnerable'">{{ text.vulnerable }}</button>
      <button :class="{ active: mode === 'fixed' }" @click="mode = 'fixed'">{{ text.fixed }}</button>
    </div>
    <label class="input-label">{{ text.input }}</label>
    <textarea v-model="payload" rows="4" spellcheck="false" />
    <div class="sim-actions">
      <button class="primary-button" @click="run">{{ text.run }}</button>
      <button class="secondary-button" @click="payload = lab.demoInput; mode = 'vulnerable'; alertSeen = false; rendered = false; runRequested = false">{{ text.reset }}</button>
    </div>
    <div class="preview-block">
      <b>{{ text.result }}</b>
      <iframe ref="frame" title="Isolated XSS training sandbox" sandbox="allow-scripts" :srcdoc="srcdoc" />
      <p>{{ alertSeen ? text.alert : mode === 'fixed' ? text.fixedNote : text.vulnerableNote }}</p>
      <p v-if="mode === 'vulnerable' && rendered && !alertSeen">{{ text.noAlert }}</p>
    </div>
    <div class="notice"><span>{{ text.safety }}</span></div>
  </div>
</template>
