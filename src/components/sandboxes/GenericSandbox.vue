<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const input = ref('')
const result = ref<'idle' | 'exploited' | 'blocked' | 'clean'>('idle')

watch(() => props.lab.id, () => {
  mode.value = 'vulnerable'
  input.value = ''
  result.value = 'idle'
})

const categoryPattern = computed(() => {
  const meta = `${props.lab.title} ${props.lab.category}`.toLowerCase()

  if (meta.includes('ssrf') || meta.includes('request forgery')) {
    return /(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|file:\/\/|gopher:\/\/|internal)/i
  }
  if (meta.includes('redirect')) {
    return /^(\/\/|https?:\/\/(?!appsec\.local)|\\|javascript:|data:)/i
  }
  if (meta.includes('prototype') || meta.includes('pollution')) {
    return /("__proto__"|"constructor"\s*:\s*\{\s*"prototype")/i
  }
  if (meta.includes('command') || meta.includes('rce') || meta.includes('os ')) {
    return /(;|\||&&|\$\(|`|\n)\s*(id|whoami|cat|ls|uname|curl|wget|nc|bash|sh)\b/i
  }
  if (meta.includes('xxe') || meta.includes('xml')) {
    return /<!DOCTYPE[^>]*\[[\s\S]*ENTITY/i
  }
  if (meta.includes('password') || meta.includes('hash') || meta.includes('crypto')) {
    return /(md5|sha1|sha256|plaintext|password|123456|admin|weak|unsalted)/i
  }
  if (meta.includes('brute') || meta.includes('rate') || meta.includes('stuffing')) {
    return /(100|120|500|1000|attempts|flood|spray|brute)/i
  }
  if (meta.includes('mfa') || meta.includes('session') || meta.includes('cookie') || meta.includes('jwt') || meta.includes('auth')) {
    return /(missing|false|none|demo|bypass|admin|true|expired|alg|samesite=none|httponly:\s*false)/i
  }
  if (meta.includes('logic') || meta.includes('price') || meta.includes('race') || meta.includes('coupon')) {
    return /(-1|0\.00|negative|repeat|parallel|coupon|discount|bypass)/i
  }
  return /(script|select|union|\.\.\/|admin|true|false|none|debug|eval|exec|http:\/\/)/i
})

const t = computed(() => props.isEnglish ? {
  task: 'Test how the endpoint reacts to the payload in vulnerable vs hardened mode.',
  vulnerable: 'Vulnerable Handler',
  fixed: 'Fixed Handler',
  input: 'Payload / Request Parameter',
  run: 'Send Request',
  insertSample: 'Insert Demo Payload',
  reset: 'Reset',
  exploited: 'HTTP 200 OK — Vulnerability Triggered',
  blocked: 'HTTP 403 Forbidden — Blocked by Control',
  clean: 'HTTP 200 OK — Benign Input (No Exploit)',
  cleanDesc: 'The input did not trigger the vulnerability pattern. Try using the demo payload or an attack vector.',
  note: `Category: ${props.lab.category} | Safe local simulation`
} : {
  task: 'Проверь, как обработчик реагирует на пейлоад в уязвимом и защищённом режимах.',
  vulnerable: 'Уязвимый обработчик',
  fixed: 'Исправленный обработчик',
  input: 'Пейлоад / параметры запроса',
  run: 'Отправить запрос',
  insertSample: 'Вставить пример пейлоада',
  reset: 'Сбросить',
  exploited: 'HTTP 200 OK — Уязвимость сработала',
  blocked: 'HTTP 403 Forbidden — Атака заблокирована',
  clean: 'HTTP 200 OK — Штатный ввод (без эксплуатации)',
  cleanDesc: 'Введённые данные не задействовали уязвимость. Попробуй вставить пример пейлоада или вектор атаки.',
  note: `Категория: ${props.lab.category} | Безопасная локальная симуляция`
})

function isPayloadMatch(value: string): boolean {
  const normalized = value.toLowerCase()
  const demo = (props.lab.demoInput || '').trim().toLowerCase()

  if (demo && (normalized === demo || normalized.includes(demo))) {
    return true
  }
  return categoryPattern.value.test(value)
}

function run() {
  const value = input.value.trim()
  if (!value) return

  if (!isPayloadMatch(value)) {
    result.value = 'clean'
    return
  }

  if (mode.value === 'vulnerable') {
    result.value = 'exploited'
    emit('passed')
  } else {
    result.value = 'blocked'
  }
}

function fillSample() {
  input.value = props.lab.demoInput || ''
  result.value = 'idle'
}

function reset() {
  mode.value = 'vulnerable'
  input.value = ''
  result.value = 'idle'
}
</script>

<template>
  <div class="sandbox-stack">
    <p class="sandbox-intro">{{ t.task }}</p>

    <div class="mode-switch">
      <button
        :class="{ active: mode === 'vulnerable' }"
        @click="mode = 'vulnerable'; result = 'idle'"
      >
        {{ t.vulnerable }}
      </button>
      <button
        :class="{ active: mode === 'fixed' }"
        @click="mode = 'fixed'; result = 'idle'"
      >
        {{ t.fixed }}
      </button>
    </div>

    <label class="input-label">{{ t.input }}</label>
    <textarea
      v-model="input"
      rows="3"
      spellcheck="false"
      :placeholder="props.lab.demoInput"
      @input="result = 'idle'"
    />

    <div class="sim-actions">
      <button class="primary-button" @click="run">{{ t.run }}</button>
      <button class="secondary-button" @click="fillSample">{{ t.insertSample }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div
      v-if="result !== 'idle'"
      class="result-box"
      :class="result === 'exploited' ? 'flagged' : 'safe'"
    >
      <b>
        {{
          result === 'exploited'
            ? t.exploited
            : result === 'blocked'
              ? t.blocked
              : t.clean
        }}
      </b>
      <p>
        {{
          result === 'exploited'
            ? (props.isEnglish ? props.lab.impact : props.lab.summary)
            : result === 'blocked'
              ? (props.isEnglish ? props.lab.resultExplanationEn : props.lab.mitigation)
              : t.cleanDesc
        }}
      </p>
    </div>

    <div class="notice">{{ t.note }}</div>
  </div>
</template>

