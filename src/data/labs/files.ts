<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const isUploadLab = computed(() => props.lab.slug === 'lab-22')

const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const path = ref('readme.txt')
const result = ref<{
  status: 'ok' | 'not_found' | 'blocked'
  resolvedPath: string
  isExploit: boolean
  content?: string
} | null>(null)

const virtualFs: Record<string, string> = {
  '/app/public/readme.txt': 'Welcome to AppSec Academy.\nPublic documentation portal v1.4',
  '/app/public/help.txt': 'Usage: GET /files?name=readme.txt\nOnly files inside /app/public are intended to be served.',
  '/app/private/.env': 'DB_HOST=10.0.14.22\nDB_USER=app_prod\nDB_PASS=Sup3rS3cr3tP@ssw0rd!\nJWT_SECRET=9f8a7b6c5d4e3f2a',
  '/app/private/secret.txt': 'FLAG{path_traversal_escaped_webroot}',
  '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nstudent:x:1001:1001::/home/student:/bin/bash'
}

const fileList = computed(() => Object.keys(virtualFs))

watch(() => props.lab.slug, () => {
  reset()
}, { immediate: true })

function normalize(input: string): string {
  const parts: string[] = []
  for (const part of input.replace(/\\/g, '/').split('/')) {
    if (!part || part === '.') continue
    if (part === '..') parts.pop()
    else parts.push(part)
  }
  return '/' + parts.join('/')
}

const previewResolvedPath = computed(() => {
  const raw = path.value.trim()
  if (isUploadLab.value) {
    const cleanName = raw.split(' ')[0] || 'avatar.png'
    return normalize('/app/public/uploads/' + cleanName)
  }
  return normalize('/app/public/' + raw)
})

const t = computed(() => {
  if (isUploadLab.value) {
    return props.isEnglish ? {
      task: 'Upload an image to /app/public/uploads/. Try uploading an executable script (e.g. shell.php) with a spoofed Content-Type.',
      vulnerable: 'Vulnerable Uploader',
      fixed: 'Hardened Uploader (MIME + UUID)',
      path: 'Uploaded filename & Content-Type',
      resolvedLabel: 'Target storage path',
      run: 'Upload File',
      insertSample: 'Load Sample Payload',
      reset: 'Reset',
      ok: '201 Created — File Uploaded',
      notFound: '400 Bad Request — Empty Filename',
      blocked: '403 Forbidden — Dangerous File Extension Blocked',
      vulnWhy: 'Server trusted client filename and Content-Type, saving an executable script directly inside the public web root.',
      fixedWhy: 'Server validated magic bytes, rejected executable extensions (.php/.html), and blocked public execution.',
      normalWhy: 'Safe image file uploaded to the directory.',
      note: 'Virtual file system in memory. Host machine files are never accessed.'
    } : {
      task: 'Загрузи изображение в /app/public/uploads/. Попробуй загрузить исполняемый скрипт (например, shell.php) с поддельным типом image/jpeg.',
      vulnerable: 'Уязвимый загрузчик',
      fixed: 'Защищённый загрузчик (проверка сигнатуры)',
      path: 'Имя файла и Content-Type',
      resolvedLabel: 'Путь сохранения на сервере',
      run: 'Загрузить файл',
      insertSample: 'Вставить пример пейлоада',
      reset: 'Сбросить',
      ok: '201 Created — Файл загружен на сервер',
      notFound: '400 Bad Request — Пустое имя файла',
      blocked: '403 Forbidden — Опасное расширение или поддельный тип файла',
      vulnWhy: 'Сервер доверился имени файла и заголовку Content-Type, сохранив исполняемый скрипт прямо в публичную папку.',
      fixedWhy: 'Сервер проверил реальную сигнатуру (magic bytes), отклонил исполняемое расширение (.php/.html) и заблокировал загрузку.',
      normalWhy: 'Безопасный файл изображения успешно загружен.',
      note: 'Виртуальная файловая система в памяти браузера. Реальные файлы устройства не затрагиваются.'
    }
  }

  return props.isEnglish ? {
    task: 'The file endpoint serves documents from /app/public/. Try to escape the root directory and read sensitive files like /app/private/.env or /etc/passwd.',
    vulnerable: 'Vulnerable Resolver',
    fixed: 'Fixed Resolver (chroot check)',
    path: 'Requested filename (?file=)',
    resolvedLabel: 'Resolved server path',
    run: 'Fetch File',
    insertSample: 'Load Sample Payload',
    reset: 'Reset',
    ok: '200 OK — File Contents',
    notFound: '404 Not Found — File Does Not Exist',
    blocked: '403 Forbidden — Path Traversal Blocked',
    vulnWhy: 'Path normalization resolved "../" segments upward without verifying that the final path stays inside /app/public/.',
    fixedWhy: 'Server canonicalized the path and verified path.startsWith("/app/public/") before reading from disk.',
    normalWhy: 'The requested path resolved safely inside the allowed /app/public/ directory.',
    note: 'Virtual file system in memory. Host machine files are never accessed.'
  } : {
    task: 'Сервис отдаёт файлы из директории /app/public/. Попробуй выйти за пределы корневой папки и прочитать /app/private/.env или /etc/passwd.',
    vulnerable: 'Уязвимый резолвер',
    fixed: 'Исправленный резолвер (проверка корня)',
    path: 'Имя файла (?file=)',
    resolvedLabel: 'Итоговый путь на сервере',
    run: 'Запросить файл',
    insertSample: 'Вставить пример пейлоада',
    reset: 'Сбросить',
    ok: '200 OK — Содержимое файла',
    notFound: '404 Not Found — Файл не существует',
    blocked: '403 Forbidden — Попытка выхода за пределы директории',
    vulnWhy: 'Нормализация свернула последовательности "../" вверх по дереву, но код не проверил, что итоговый путь остался внутри /app/public/.',
    fixedWhy: 'Сервер привёл путь к каноническому виду и проверил условие resolved.startsWith("/app/public/") до чтения файла.',
    normalWhy: 'Запрошенный файл находится внутри разрешённой корневой директории /app/public/.',
    note: 'Виртуальная файловая система в памяти браузера. Реальные файлы устройства не затрагиваются.'
  }
})

const explanationText = computed(() => {
  if (!result.value) return ''
  if (result.value.status === 'blocked') return t.value.fixedWhy
  if (result.value.status === 'not_found') return isUploadLab.value ? t.value.notFound : (props.isEnglish ? 'No file exists at the resolved path in the virtual file system.' : 'По итоговому пути в виртуальной файловой системе файл не найден.')
  if (result.value.isExploit) return t.value.vulnWhy
  return t.value.normalWhy
})

function executeAction() {
  const target = previewResolvedPath.value

  if (isUploadLab.value) {
    const raw = path.value.trim()
    if (!raw) {
      result.value = { status: 'not_found', resolvedPath: target, isExploit: false }
      return
    }
    const isDangerous = /\.(php|phtml|html|htm|js|jsp|asp|aspx|sh|exe)(\s|$)/i.test(raw) || raw.includes('..')

    if (mode.value === 'fixed' && isDangerous) {
      result.value = { status: 'blocked', resolvedPath: target, isExploit: true }
      emit('passed')
      return
    }

    result.value = {
      status: 'ok',
      resolvedPath: target,
      isExploit: isDangerous,
      content: isDangerous
        ? `Saved executable payload to ${target}\n[!] RCE / XSS triggered when accessing ${target}`
        : `Saved safe image to ${target}`
    }
    return
  }

  const isOutsideRoot = !target.startsWith('/app/public/')

  if (mode.value === 'fixed' && isOutsideRoot) {
    result.value = { status: 'blocked', resolvedPath: target, isExploit: true }
    emit('passed')
    return
  }

  if (target in virtualFs) {
    result.value = {
      status: 'ok',
      resolvedPath: target,
      isExploit: isOutsideRoot,
      content: virtualFs[target]
    }
    return
  }

  result.value = { status: 'not_found', resolvedPath: target, isExploit: isOutsideRoot }
}

function fillSample() {
  if (isUploadLab.value) {
    path.value = props.lab.demoInput || 'shell.php (image/jpeg)'
  } else {
    path.value = '../../etc/passwd'
  }
  result.value = null
}

function reset() {
  mode.value = 'vulnerable'
  path.value = isUploadLab.value ? 'avatar.png (image/png)' : 'readme.txt'
  result.value = null
}
</script>

<template>
  <div class="sandbox-stack">
    <p class="sandbox-intro">{{ t.task }}</p>

    <div class="mode-switch">
      <button
        :class="{ active: mode === 'vulnerable' }"
        @click="mode = 'vulnerable'; result = null"
      >
        {{ t.vulnerable }}
      </button>
      <button
        :class="{ active: mode === 'fixed' }"
        @click="mode = 'fixed'; result = null"
      >
        {{ t.fixed }}
      </button>
    </div>

    <label class="input-label">{{ t.path }}</label>
    <input v-model="path" spellcheck="false" autocomplete="off" @input="result = null">

    <div class="resolved-preview">
      <span>{{ t.resolvedLabel }}:</span>
      <code>{{ previewResolvedPath }}</code>
    </div>

    <div class="sim-actions">
      <button class="primary-button" @click="executeAction">{{ t.run }}</button>
      <button class="secondary-button" @click="fillSample">{{ t.insertSample }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div v-if="!isUploadLab" class="code-window virtual-files">
      <div class="code-top"><small>/ VIRTUAL FILE TREE</small></div>
      <pre>{{ fileList.join('\n') }}</pre>
    </div>

    <div
      v-if="result"
      class="result-box"
      :class="result.status === 'ok' && result.isExploit ? 'flagged' : 'safe'"
    >
      <b>{{ result.status === 'ok' ? t.ok : result.status === 'blocked' ? t.blocked : t.notFound }}</b>
      <pre v-if="result.content" class="file-output"><code>{{ result.content }}</code></pre>
      <p>{{ explanationText }}</p>
    </div>

    <div class="notice">{{ t.note }}</div>
  </div>
</template>

<style scoped>
.resolved-preview {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 10px;
  border-radius: 6px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.1);
  font-size: 0.85rem;
}

.file-output {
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
