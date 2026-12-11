<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const frame = ref<HTMLIFrameElement | null>(null)
const currentEmail = ref('student@appsec.local')
const evilHtml = ref(
  `<form id="exploit" action="https://appsec.local" method="POST">\n  <input type="hidden" name="email" value="attacker@evil.com">\n  <button type="submit">Claim Free Bonus</button>\n</form>`
)
const result = ref<'idle' | 'exploited' | 'blocked'>('idle')
const lastPayload = ref<{ email?: string; csrfToken?: string } | null>(null)

const t = computed(() => props.isEnglish ? {
  task: 'You are logged into appsec.local. Craft a malicious form on evil.com that silently changes the victim’s email when submitted.',
  vulnerable: 'Vulnerable (No Token / SameSite=None)',
  fixed: 'Fixed (CSRF Token + SameSite=Lax)',
  victimState: 'Victim Session State',
  emailLabel: 'Account Email',
  cookieLabel: 'Session Cookie',
  attackerCode: 'Attacker Page HTML (evil.com)',
  renderFrame: 'Reload Evil Page',
  reset: 'Reset',
  exploited: 'CSRF Attack Succeeded: Victim Email Changed!',
  blocked: 'CSRF Blocked: Missing or Invalid Anti-CSRF Token',
  vulnWhy: 'Browser automatically attached the session cookie to the cross-origin POST request, and the server accepted it without validating a secret token or Origin header.',
  fixedWhy: 'Server rejected the cross-site request because the secret csrf_token was missing/invalid and SameSite=Lax prevented cross-site cookie transmission.',
  note: 'Click the submit button inside the evil.com frame below (or add an auto-submit script) to trigger the cross-site request.'
} : {
  task: 'Жертва авторизована на appsec.local. Собери вредоносную HTML-форму на сайте evil.com, которая сменит email жертвы при отправке.',
  vulnerable: 'Уязвимый (Без токена / SameSite=None)',
  fixed: 'Исправленный (CSRF-токен + SameSite=Lax)',
  victimState: 'Состояние сессии жертвы',
  emailLabel: 'Текущий Email аккаунта',
  cookieLabel: 'Сессионная Cookie',
  attackerCode: 'HTML-код страницы атакующего (evil.com)',
  renderFrame: 'Обновить страницу злоумышленника',
  reset: 'Сбросить',
  exploited: 'CSRF-атака удалась: Email жертвы изменён!',
  blocked: 'CSRF заблокирован: отсутствует или неверен CSRF-токен',
  vulnWhy: 'Браузер автоматически прикрепил сессионную cookie к кросс-доменному POST-запросу, а сервер принял его без проверки секретного токена и заголовка Origin.',
  fixedWhy: 'Сервер отклонил межсайтовый запрос: секретный csrf_token отсутствует или не совпадает, а политика SameSite=Lax не передаёт cookie со стороннего домена.',
  note: 'Нажми кнопку внутри фрейма evil.com ниже (или добавь авто-отправку формы), чтобы имитировать переход жертвы по ссылке.'
})

const encodedHtml = computed(() => {
  const bytes = new TextEncoder().encode(evilHtml.value)
  let binary = ''
  bytes.forEach(b => { binary += String.fromCharCode(b) })
  return btoa(binary)
})

const srcdoc = computed(() => `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
    <style>
    body {
      font-family: sans-serif;
      padding: 12px;
      background: #111;
      color: #eee;
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 80px;
      margin: 0;
    }

    #mount, form {
      display: flex;
      justify-content: center;
      width: 100%;
    }

    button {
      cursor: pointer;
      padding: 10px 18px;
      background: #16a34a;
      color: #ffffff;
      font-weight: 600;
      border: 1px solid #22c55e;
      border-radius: 6px;
      transition: background 0.2s;
    }

    button:hover {
      background: #15803d;
    }
  </style>
</head>
<body>
  <div id="mount"></div>
  <script>
    const html = decodeURIComponent(escape(atob('${encodedHtml.value}')))
    const mount = document.getElementById('mount')
    mount.innerHTML = html

    function dispatchCsrf(form) {
      const data = new FormData(form)
      parent.postMessage({
        type: 'csrf-submit',
        email: String(data.get('email') || ''),
        csrfToken: String(data.get('csrf_token') || '')
      }, '*')
    }

    mount.addEventListener('click', event => {
      const target = event.target
      if (!(target instanceof Element)) return
      const button = target.closest('button[type="submit"], input[type="submit"]')
      if (!button) return
      const form = button.closest('form')
      if (!form) return
      event.preventDefault()
      dispatchCsrf(form)
    })

    mount.addEventListener('submit', event => {
      event.preventDefault()
      if (event.target instanceof HTMLFormElement) {
        dispatchCsrf(event.target)
      }
    }, true)
  <\/script>
</body>
</html>
`)
function onMessage(event: MessageEvent) {
  if (event.source !== frame.value?.contentWindow || event.data?.type !== 'csrf-submit') return

  const submittedEmail = String(event.data.email || '').trim()
  const submittedToken = String(event.data.csrfToken || '').trim()
  lastPayload.value = { email: submittedEmail, csrfToken: submittedToken }

  if (!submittedEmail || !submittedEmail.includes('@')) return

  if (mode.value === 'vulnerable') {
    currentEmail.value = submittedEmail
    result.value = 'exploited'
    if (submittedEmail !== 'student@appsec.local') {
      emit('passed')
    }
    return
  }

    // В режиме Fixed требуем точный секретный токен сессии
  if (submittedToken === 'sec_token_9f8a7b6c') {
    currentEmail.value = submittedEmail
    result.value = 'exploited'
  } else {
    result.value = 'blocked'
    emit('passed')
  }
}


function reloadFrame() {
  result.value = 'idle'
  if (frame.value) {
    frame.value.srcdoc = srcdoc.value
  }
}

function reset() {
  mode.value = 'vulnerable'
  currentEmail.value = 'student@appsec.local'
  evilHtml.value =
    `<form id="exploit" action="https://appsec.local" method="POST">\n  <input type="hidden" name="email" value="attacker@evil.com">\n  <button type="submit">Claim Free Bonus</button>\n</form>`
  result.value = 'idle'
  lastPayload.value = null
}

onMounted(() => window.addEventListener('message', onMessage))
onBeforeUnmount(() => window.removeEventListener('message', onMessage))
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

    <div class="victim-card">
      <div><strong>{{ t.victimState }}</strong></div>
      <div class="victim-row">
        <span>{{ t.emailLabel }}:</span>
        <code>{{ currentEmail }}</code>
      </div>
      <div class="victim-row">
        <span>{{ t.cookieLabel }}:</span>
        <code>session_id=xyz123; {{ mode === 'vulnerable' ? 'SameSite=None; Secure' : 'SameSite=Lax; HttpOnly' }}</code>
      </div>
    </div>

    <label class="input-label">{{ t.attackerCode }}</label>
    <textarea v-model="evilHtml" rows="5" spellcheck="false" @input="result = 'idle'" />

    <div class="sim-actions">
      <button class="primary-button" @click="reloadFrame">{{ t.renderFrame }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div class="preview-block">
      <iframe
        ref="frame"
        title="Isolated CSRF attacker page"
        sandbox="allow-scripts"
        :srcdoc="srcdoc"
      />
    </div>

    <div
      v-if="result !== 'idle'"
      class="result-box"
      :class="result === 'exploited' ? 'flagged' : 'safe'"
    >
      <b>{{ result === 'exploited' ? t.exploited : t.blocked }}</b>
      <p v-if="lastPayload">
        <code>POST /api/email → email="{{ lastPayload.email }}", csrf_token="{{ lastPayload.csrfToken || 'none' }}"</code>
      </p>
      <p>{{ mode === 'fixed' ? t.fixedWhy : t.vulnWhy }}</p>
    </div>

    <div class="notice">{{ t.note }}</div>
  </div>
</template>

<style scoped>
.victim-card {
  padding: 10px 12px;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.12);
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.9rem;
}

.victim-row {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
</style>

