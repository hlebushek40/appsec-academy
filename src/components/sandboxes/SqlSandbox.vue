<script setup lang="ts">
import { computed, ref } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const username = ref('admin')
const password = ref('')
const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const status = ref<'idle' | 'bypassed' | 'logged_in' | 'rejected'>('idle')

const isCommentBypass = computed(() =>
  /^\s*[a-zA-Z0-9_.-]+'\s*(--|#|\/\*)/.test(username.value)
)

const isTautologyBypass = computed(() =>
  /('|\b)\s*or\s+('1'\s*=\s*'1'|"1"\s*=\s*"1"|1\s*=\s*1|true|'a'\s*=\s*'a'|2\s*>\s*1)/i.test(username.value) ||
  /('|\b)\s*or\s+('1'\s*=\s*'1'|"1"\s*=\s*"1"|1\s*=\s*1|true)/i.test(password.value)
)

const isUnionInjection = computed(() =>
  /'\s*union\s+(all\s+)?select\b/i.test(username.value)
)

const hasInjection = computed(() =>
  isCommentBypass.value || isTautologyBypass.value || isUnionInjection.value
)

const executedQuery = computed(() => {
  if (mode.value === 'fixed') {
    return {
      sql: 'SELECT id, username, role FROM users WHERE username = $1 AND password_hash = sha256($2);',
      params: `[$1: "${username.value}", $2: "${password.value}"]`
    }
  }
  return {
    sql: `SELECT id, username, role FROM users WHERE username = '${username.value}' AND password = '${password.value}';`,
    params: null
  }
})

const t = computed(() => props.isEnglish ? {
  task: 'Inspect how raw string interpolation breaks query boundaries compared to parameterized bindings.',
  vulnerable: 'Vulnerable (String Concat)',
  fixed: 'Fixed (Parameterized)',
  username: 'Username',
  password: 'Password',
  queryPreview: 'Generated SQL Query',
  run: 'Execute Query',
  insertExample: 'Insert Sample Payload',
  reset: 'Reset',
  bypassed: 'Authentication Bypassed (SQLi)',
  loggedIn: 'Authenticated as student',
  rejected: 'Access Denied: Invalid credentials',
  bypassedWhy: 'Injected quotes broke out of the string literal, altering the WHERE clause logic or commenting out the password check.',
  loggedInWhy: 'Valid credentials matched the demo record.',
  fixedWhy: 'Driver sent the query structure and user parameters separately. Special characters inside $1 and $2 were treated strictly as literal text.',
  rejectedWhy: 'No matching user record found in the mock table.',
  hint: 'Test account: student / appsec123. Try bypassing login without knowing the admin password.'
} : {
  task: 'Посмотри, как прямая подстановка строк ломает границы SQL-запроса по сравнению с параметризацией.',
  vulnerable: 'Уязвимый (Конкатенация)',
  fixed: 'Исправленный (Параметры)',
  username: 'Имя пользователя',
  password: 'Пароль',
  queryPreview: 'Формируемый SQL-запрос',
  run: 'Выполнить запрос',
  insertExample: 'Вставить пример пейлоада',
  reset: 'Сбросить',
  bypassed: 'Авторизация обойдена (SQL Injection)',
  loggedIn: 'Успешный вход под учёткой student',
  rejected: 'Доступ запрещён: неверные учётные данные',
  bypassedWhy: 'Кавычка закрыла строковый литерал раньше времени, изменив логику условия WHERE или закомментировав проверку пароля.',
  loggedInWhy: 'Введены корректные данные тестового аккаунта.',
  fixedWhy: 'Драйвер передал шаблон запроса и значения параметров раздельно. Кавычки и операторы внутри $1 и $2 обработаны как обычный текст.',
  rejectedWhy: 'Совпадений в таблице пользователей не найдено.',
  hint: 'Тестовый аккаунт: student / appsec123. Попробуй войти под admin без знания пароля.'
})

function run() {
  if (mode.value === 'vulnerable' && hasInjection.value) {
    status.value = 'bypassed'
    emit('passed')
    return
  }

  if (username.value === 'student' && password.value === 'appsec123') {
    status.value = 'logged_in'
    return
  }

    status.value = 'rejected'
  if (mode.value === 'fixed' && hasInjection.value) {
    emit('passed')
  }
}


function fillSample() {
  username.value = props.lab.demoInput || "admin' --"
  password.value = 'random123'
  status.value = 'idle'
}

function reset() {
  username.value = 'admin'
  password.value = ''
  mode.value = 'vulnerable'
  status.value = 'idle'
}
</script>

<template>
  <div class="sandbox-stack">
    <p class="sandbox-intro">{{ t.task }}</p>

    <div class="mode-switch">
      <button
        :class="{ active: mode === 'vulnerable' }"
        @click="mode = 'vulnerable'; status = 'idle'"
      >
        {{ t.vulnerable }}
      </button>
      <button
        :class="{ active: mode === 'fixed' }"
        @click="mode = 'fixed'; status = 'idle'"
      >
        {{ t.fixed }}
      </button>
    </div>

    <label class="input-label">{{ t.username }}</label>
    <input v-model="username" autocomplete="off" spellcheck="false" @input="status = 'idle'">

    <label class="input-label">{{ t.password }}</label>
    <input v-model="password" type="text" autocomplete="off" spellcheck="false" @input="status = 'idle'">

    <div class="preview-block">
      <b>{{ t.queryPreview }}</b>
      <pre class="sql-preview"><code>{{ executedQuery.sql }}</code></pre>
      <small v-if="executedQuery.params" class="sql-params">{{ executedQuery.params }}</small>
    </div>

    <div class="sim-actions">
      <button class="primary-button" @click="run">{{ t.run }}</button>
      <button class="secondary-button" @click="fillSample">{{ t.insertExample }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div
      v-if="status !== 'idle'"
      class="result-box"
      :class="status === 'bypassed' || status === 'logged_in' ? 'safe' : 'flagged'"
    >
      <b>
        {{
          status === 'bypassed'
            ? t.bypassed
            : status === 'logged_in'
              ? t.loggedIn
              : t.rejected
        }}
      </b>
      <p>
        {{
          status === 'bypassed'
            ? t.bypassedWhy
            : status === 'logged_in'
              ? t.loggedInWhy
              : mode === 'fixed' && hasInjection
                ? t.fixedWhy
                : t.rejectedWhy
        }}
      </p>
    </div>

    <div class="notice">{{ t.hint }}</div>
  </div>
</template>

<style scoped>
.sql-preview {
  margin: 8px 0 4px;
  padding: 10px 12px;
  border-radius: 6px;
  background: rgba(0, 0, 0, 0.35);
  border: 1px solid rgba(255, 255, 255, 0.12);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.85rem;
  white-space: pre-wrap;
  word-break: break-all;
}

.sql-params {
  display: block;
  opacity: 0.8;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.8rem;
}
</style>

