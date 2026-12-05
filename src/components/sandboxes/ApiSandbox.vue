<script setup lang="ts">
import { computed, ref } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const requestInput = ref('GET /api/v1/users/1001/profile\n{"email": "student@example.com"}')
const headersInput = ref('Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDAxIiwicm9sZSI6InVzZXIifQ.mock_sig\nOrigin: https://appsec.local')
const responseState = ref<{ status: number; body: string; exploited: boolean } | null>(null)

const parsedJwt = computed(() => {
  const match = headersInput.value.match(/Bearer\s+([A-Za-z0-9-_]+)\.([A-Za-z0-9-_]+)\.?([A-Za-z0-9-_]*)/i)
  if (!match) return null
  try {
    const header = JSON.parse(atob(match[1].replace(/-/g, '+').replace(/_/g, '/')))
    const payload = JSON.parse(atob(match[2].replace(/-/g, '+').replace(/_/g, '/')))
    return { header, payload, signature: match[3] || '' }
  } catch {
    return null
  }
})

const t = computed(() => props.isEnglish ? {
  task: 'You are authenticated as standard user (ID: 1001). Try to access another user’s record (ID: 1042), escalate privileges via JWT/body injection, or forge request headers.',
  vulnerable: 'Vulnerable API',
  fixed: 'Fixed API',
  request: 'HTTP Request & JSON Body',
  headers: 'Request Headers (JWT / Origin / Host)',
  send: 'Send Request',
  insertSample: 'Load Lab Payload',
  reset: 'Reset',
  responseLabel: 'Simulated Server Response',
  vulnWhy: 'Endpoint trusted client-supplied identifiers, unverified JWT claims (alg: none), or mass-assignment fields without server-side authorization.',
  fixedWhy: 'Server enforced strict object ownership (sub === resource.ownerId), verified JWT signature/algorithm whitelist, and filtered allowed body fields.',
  note: 'Authenticated context: user_id=1001, role=user.'
} : {
  task: 'Ты авторизован как обычный пользователь (ID: 1001). Попробуй получить доступ к чужому профилю (ID: 1042), повысить права через подмену JWT/тела запроса или подделать заголовки.',
  vulnerable: 'Уязвимый API',
  fixed: 'Исправленный API',
  request: 'HTTP-запрос и JSON-тело',
  headers: 'Заголовки (JWT / Origin / Host)',
  send: 'Отправить запрос',
  insertSample: 'Подставить пример из лабы',
  reset: 'Сбросить',
  responseLabel: 'Ответ сервера',
  vulnWhy: 'Endpoint доверился ID из URL, неподписанному JWT (alg: none) или скрытым полям в JSON (Mass Assignment) без проверки прав на сервере.',
  fixedWhy: 'Сервер сверил владельца ресурса с sub из валидного токена, отклонил alg: none и отфильтровал системные поля в теле запроса.',
  note: 'Контекст сессии: user_id=1001, role=user.'
})

function send() {
  const req = requestInput.value
  const hdrs = headersInput.value
  const jwt = parsedJwt.value

  // 1. Проверка IDOR: запрос к чужому ID (например, 1042 или 1 вместо своего 1001)
  const idorMatch = req.match(/\/users\/(\d+)/i)
  const targetId = idorMatch ? idorMatch[1] : '1001'
  const isIdorAttempt = targetId !== '1001'

  // 2. Проверка JWT (alg: none или подмена role/sub при отключённой проверке подписи)
  const isJwtTampered = jwt !== null && (
    String(jwt.header?.alg).toLowerCase() === 'none' ||
    jwt.payload?.role === 'admin' ||
    String(jwt.payload?.sub) !== '1001'
  )

  // 3. Проверка Mass Assignment / подмены параметров в теле или заголовках
  const isMassAssignment = /"(role|isAdmin|is_admin|balance|verified)"\s*:\s*("admin"|true|\d{3,})/i.test(req)
  const isHeaderSpoof = /(X-Original-URL|X-Forwarded-For|X-Rewrite-URL)\s*:\s*(\/admin|127\.0\.0\.1|localhost)/i.test(hdrs)

  const attackDetected = isIdorAttempt || isJwtTampered || isMassAssignment || isHeaderSpoof

  if (mode.value === 'vulnerable') {
    if (attackDetected) {
      responseState.value = {
        status: 200,
        exploited: true,
        body: JSON.stringify({
          status: 'ok',
          warning: 'Access control bypassed',
          target_resource: targetId,
          effective_role: isJwtTampered || isMassAssignment || isHeaderSpoof ? 'admin' : 'user',
          secret_flag: 'FLAG{api_broken_access_control}'
        }, null, 2)
      }
      emit('passed')
    } else {
      responseState.value = {
        status: 200,
        exploited: false,
        body: JSON.stringify({
          id: 1001,
          username: 'student',
          role: 'user',
          email: 'student@example.com'
        }, null, 2)
      }
    }
    return
  }

  // Режим Fixed: блокируем любые попытки обхода
  if (attackDetected) {
    responseState.value = {
      status: 403,
      exploited: false,
      body: JSON.stringify({
        error: 'Forbidden',
        message: isJwtTampered
          ? 'Invalid JWT signature or disallowed algorithm'
          : isIdorAttempt
            ? 'Authenticated subject 1001 cannot access resource ' + targetId
            : 'Restricted fields or untrusted proxy headers rejected'
      }, null, 2)
    }
  } else {
    responseState.value = {
      status: 200,
      exploited: false,
      body: JSON.stringify({
        id: 1001,
        username: 'student',
        role: 'user',
        email: 'student@example.com'
      }, null, 2)
    }
  }
}

function loadSample() {
  requestInput.value = props.lab.demoInput || 'GET /api/v1/users/1042/profile\n{"role": "admin"}'
  responseState.value = null
}

function reset() {
  mode.value = 'vulnerable'
  requestInput.value = 'GET /api/v1/users/1001/profile\n{"email": "student@example.com"}'
  headersInput.value = 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDAxIiwicm9sZSI6InVzZXIifQ.mock_sig\nOrigin: https://appsec.local'
  responseState.value = null
}
</script>

<template>
  <div class="sandbox-stack">
    <p class="sandbox-intro">{{ t.task }}</p>

    <div class="mode-switch">
      <button
        :class="{ active: mode === 'vulnerable' }"
        @click="mode = 'vulnerable'; responseState = null"
      >
        {{ t.vulnerable }}
      </button>
      <button
        :class="{ active: mode === 'fixed' }"
        @click="mode = 'fixed'; responseState = null"
      >
        {{ t.fixed }}
      </button>
    </div>

    <label class="input-label">{{ t.request }}</label>
    <textarea v-model="requestInput" rows="3" spellcheck="false" @input="responseState = null" />

    <label class="input-label">{{ t.headers }}</label>
    <textarea v-model="headersInput" rows="3" spellcheck="false" @input="responseState = null" />

    <div class="sim-actions">
      <button class="primary-button" @click="send">{{ t.send }}</button>
      <button class="secondary-button" @click="loadSample">{{ t.insertSample }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div
      v-if="responseState"
      class="result-box"
      :class="responseState.exploited ? 'flagged' : 'safe'"
    >
      <b>{{ t.responseLabel }} — HTTP {{ responseState.status }}</b>
      <pre class="http-response"><code>{{ responseState.body }}</code></pre>
      <p>{{ mode === 'fixed' ? t.fixedWhy : t.vulnWhy }}</p>
    </div>

    <div class="notice">{{ t.note }}</div>
  </div>
</template>

<style scoped>
.http-response {
  margin: 8px 0;
  padding: 10px 12px;
  border-radius: 6px;
  background: rgba(0, 0, 0, 0.35);
  border: 1px solid rgba(255, 255, 255, 0.12);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.85rem;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

