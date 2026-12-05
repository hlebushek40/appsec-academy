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
    body { font: 14px system-ui; color: #dce9df; background: #0a100c; padding: 12px; margin: 0; }
    .bar { font-size: 12px; color: #8fa896; margin-bottom: 10px; border-bottom: 1px solid #26382b; padding-bottom: 6px; }
    button { padding: 8px 14px; color: #0b130b; background: #a2f47c; border: 0; border-radius: 5px; cursor: pointer; font-weight: 600; }
    input { padding: 6px 8px; margin: 4px 0; background: #131d16; border: 1px solid #354f3c; color: #dce9df; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="bar">Origin: <strong>https://evil.com</strong> (Cross-Origin Frame)</div>
  <div id="mount"></div>
  <script>
    const html = decodeURIComponent(escape(atob('${encodedHtml.value}')));
    const mount = document.getElementById('mount');
    mount.innerHTML = html;

    function dispatchCsrf(form) {
      const data = new FormData(form);
      const email = data.get('email') ? String(data.get('email')) : '';
      const csrfToken = data.get('csrf_token') ? String(data.get('csrf_token')) : '';
      parent.postMessage({ type: 'csrf-submit', email, csrfToken }, '*');
    }

    mount.querySelectorAll('form').forEach(form => {
      form.addEventListener('submit', e => {
        e.preventDefault();
        dispatchCsrf(form);
      });
    });

    // Поддержка авто-отправки, если пользователь добавил скрипт или вызвал submit()
    const origSubmit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function() {
      dispatchCsrf(this);
    };

    mount.querySelectorAll('script').forEach(oldScript => {
      const s = document.createElement('script');
      s.textContent = oldScript.textContent;
      oldScript.replaceWith(s);
    });
  <\/script>
</body>
</html>`)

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

