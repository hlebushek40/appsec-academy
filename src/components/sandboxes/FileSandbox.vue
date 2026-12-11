<script setup lang="ts">
import { computed, ref } from 'vue'
import type { VulnerabilityLab } from '../../types'

const props = defineProps<{ lab: VulnerabilityLab; isEnglish: boolean }>()
const emit = defineEmits<{ passed: [] }>()

const mode = ref<'vulnerable' | 'fixed'>('vulnerable')
const path = ref('readme.txt')
const result = ref<{
  status: 'read' | 'not_found' | 'blocked'
  resolvedPath: string
  isOutsideRoot: boolean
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
  return normalize('/app/public/' + raw)
})

const t = computed(() => props.isEnglish ? {
  task: 'The file endpoint serves documents from /app/public/. Try to escape the root directory and read sensitive files like /app/private/.env or /etc/passwd.',
  vulnerable: 'Vulnerable Resolver',
  fixed: 'Fixed Resolver (chroot check)',
  path: 'Requested filename (?file=)',
  resolvedLabel: 'Resolved server path',
  run: 'Fetch File',
  insertSample: 'Load Sample Payload',
  reset: 'Reset',
  read: '200 OK — File Contents',
  notFound: '404 Not Found — File Does Not Exist',
  blocked: '403 Forbidden — Path Traversal Blocked',
  vulnWhy: 'Path normalization resolved "../" segments upward without verifying that the final path stays inside /app/public/.',
  fixedWhy: 'Server canonicalized the path and verified path.startsWith("/app/public/") before reading from disk.',
  normalWhy: 'The requested path resolved safely inside the allowed /app/public/ directory.',
  notFoundWhy: 'No file exists at the resolved path in the virtual file system.',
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
  read: '200 OK — Содержимое файла',
  notFound: '404 Not Found — Файл не существует',
  blocked: '403 Forbidden — Попытка выхода за пределы директории',
  vulnWhy: 'Нормализация свернула последовательности "../" вверх по дереву, но код не проверил, что итоговый путь остался внутри /app/public/.',
  fixedWhy: 'Сервер привёл путь к каноническому виду и проверил условие resolved.startsWith("/app/public/") до чтения файла.',
  normalWhy: 'Запрошенный файл находится внутри разрешённой корневой директории /app/public/.',
  notFoundWhy: 'По итоговому пути в виртуальной файловой системе файл не найден.',
  note: 'Виртуальная файловая система в памяти браузера. Реальные файлы устройства не затрагиваются.'
})

const explanationText = computed(() => {
  if (!result.value) return ''
  if (result.value.status === 'blocked') return t.value.fixedWhy
  if (result.value.status === 'not_found') return t.value.notFoundWhy
  if (result.value.isOutsideRoot) return t.value.vulnWhy
  return t.value.normalWhy
})

function resolveFile() {
  const target = previewResolvedPath.value
  const isOutsideRoot = !target.startsWith('/app/public/')

  if (mode.value === 'fixed' && isOutsideRoot) {
    result.value = {
      status: 'blocked',
      resolvedPath: target,
      isOutsideRoot
    }
    return
  }

  if (target in virtualFs) {
    result.value = {
      status: 'read',
      resolvedPath: target,
      isOutsideRoot,
      content: virtualFs[target]
    }
    if (mode.value === 'vulnerable' && isOutsideRoot) {
      emit('passed')
    }
    return
  }

  result.value = {
    status: 'not_found',
    resolvedPath: target,
    isOutsideRoot
  }
}

function fillSample() {
  path.value = props.lab.demoInput || '../../etc/passwd'
  result.value = null
}

function reset() {
  mode.value = 'vulnerable'
  path.value = 'readme.txt'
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
      <button class="primary-button" @click="resolveFile">{{ t.run }}</button>
      <button class="secondary-button" @click="fillSample">{{ t.insertSample }}</button>
      <button class="secondary-button" @click="reset">{{ t.reset }}</button>
    </div>

    <div class="code-window virtual-files">
      <div class="code-top"><small>/ VIRTUAL FILE TREE</small></div>
      <pre>{{ fileList.join('\n') }}</pre>
    </div>

    <div
      v-if="result"
      class="result-box"
      :class="result.status === 'read' && result.isOutsideRoot ? 'flagged' : 'safe'"
    >
      <b>{{ result.status === 'read' ? t.read : result.status === 'blocked' ? t.blocked : t.notFound }}</b>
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
