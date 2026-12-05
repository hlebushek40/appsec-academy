<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ArrowLeft, BookOpen, CheckCircle2, Code2, ShieldCheck } from 'lucide-vue-next'
import { labs } from '../data/labs'
import { useProgress } from '../composables/useProgress'
import XssSandbox from '../components/sandboxes/XssSandbox.vue'
import SqlSandbox from '../components/sandboxes/SqlSandbox.vue'
import CsrfSandbox from '../components/sandboxes/CsrfSandbox.vue'
import ApiSandbox from '../components/sandboxes/ApiSandbox.vue'
import FileSandbox from '../components/sandboxes/FileSandbox.vue'
import GenericSandbox from '../components/sandboxes/GenericSandbox.vue'

const props = defineProps<{ isEnglish: boolean }>()
const route = useRoute()
const router = useRouter()
const { load, markComplete, isCompleted } = useProgress()
const activeTab = ref<'task' | 'vulnerable' | 'fix'>('task')
const passed = ref(false)
const lab = computed(() => labs.find(item => item.id === Number(route.params.id)))
const sandboxComponent = computed(() => {
  switch (lab.value?.sandbox) {
    case 'xss': return XssSandbox
    case 'sqli': return SqlSandbox
    case 'csrf': return CsrfSandbox
    case 'api': return ApiSandbox
    case 'filesystem': return FileSandbox
    default: return GenericSandbox
  }
})
const t = computed(() => props.isEnglish ? {
  back: 'Back to catalog', theory: 'LAB', taskTab: 'Task / sandbox', vulnerableTab: 'Vulnerable code', fixTab: 'How to fix (Fix)',
  task: 'Task', impact: 'Why it matters', mitigation: 'Mitigation', passCondition: 'Completion condition',
  passed: 'Exercise condition demonstrated', notPassed: 'Run the exercise to demonstrate the condition. For theory-only labs, review both code samples.',
  mark: 'Mark as completed', done: 'Completed', notFound: 'Lab not found', close: 'Back to catalog',
  vulnerable: 'Vulnerable fragment', fixed: 'Fixed fragment', codeNote: 'Illustrative code. Names and APIs may differ in a real application.',
  simulation: 'Local training sandbox', level: 'DIFFICULTY', category: 'CATEGORY',
} : {
  back: 'Вернуться к каталогу', theory: 'ЛАБОРАТОРИЯ', taskTab: 'Задание / стенд', vulnerableTab: 'Уязвимый код', fixTab: 'Как исправить (Fix)',
  task: 'Задание', impact: 'Почему это важно', mitigation: 'Как защититься', passCondition: 'Условие прохождения',
  passed: 'Условие упражнения продемонстрировано', notPassed: 'Запусти упражнение, чтобы продемонстрировать условие. Для теоретических лабораторий изучи оба фрагмента кода.',
  mark: 'Отметить как изученную', done: 'Изучена', notFound: 'Лаборатория не найдена', close: 'Вернуться в каталог',
  vulnerable: 'Уязвимый фрагмент', fixed: 'Исправленный фрагмент', codeNote: 'Пример для обучения. В реальном приложении названия и API могут отличаться.',
  simulation: 'Локальный учебный стенд', level: 'СЛОЖНОСТЬ', category: 'КАТЕГОРИЯ',
})
const description = computed(() => lab.value ? (props.isEnglish
  ? `This lab covers ${lab.value.title}: the vulnerable pattern, its impact, and practical mitigations.`
  : lab.value.summary) : '')
const categoryLabel = computed(() => {
  if (!lab.value) return ''
  if (props.isEnglish) return lab.value.category
  const labels: Record<string, string> = {
    Injection: 'Инъекции', 'Access Control': 'Контроль доступа', Authentication: 'Аутентификация',
    'Browser Security': 'Безопасность браузера', 'Files & Requests': 'Файлы и запросы',
    'API & Protocols': 'API и протоколы', 'Business Logic': 'Бизнес-логика',
    'JavaScript & Data': 'JavaScript и данные', 'Configuration & Crypto': 'Конфигурация и криптография',
    'Infrastructure & Supply Chain': 'Инфраструктура и цепочка поставок',
  }
  return labels[lab.value.category] ?? lab.value.category
})
const taskText = computed(() => props.isEnglish ? lab.value?.taskEn ?? '' : lab.value?.task ?? '')
const impactText = computed(() => props.isEnglish ? `In a real application, ${lab.value?.title} may affect data or application behavior depending on implementation and permissions.` : lab.value?.impact ?? '')
const mitigationText = computed(() => props.isEnglish ? `Use the controls appropriate to this vulnerability: validate input, separate data from instructions, and enforce authorization where the operation is performed.` : lab.value?.mitigation ?? '')
const passText = computed(() => props.isEnglish ? lab.value?.passCondition.descriptionEn ?? '' : lab.value?.passCondition.description ?? '')
const vulnerableSummary = computed(() => props.isEnglish ? `This fragment illustrates a risky pattern associated with ${lab.value?.title}. Review how untrusted input reaches the operation.` : lab.value?.summary ?? '')
const difficultyLabel = computed(() => {
  if (!lab.value) return ''
  return props.isEnglish ? lab.value.difficulty : ({ Easy: 'Начальный', Medium: 'Средний', Hard: 'Продвинутый' }[lab.value.difficulty])
})
watch(() => route.params.id, () => { activeTab.value = 'task'; load(); passed.value = lab.value ? isCompleted(lab.value.id) : false }, { immediate: true })
function complete() {
  if (!lab.value) return
  passed.value = true
  markComplete(lab.value.id)
}
</script>

<template>
  <div v-if="lab" class="page-content lab-page">
    <button class="back-link" @click="router.push('/')"><ArrowLeft :size="16" /> {{ t.back }}</button>
    <div class="eyebrow"><span class="pulse"></span> LAB_{{ String(lab.id).padStart(2, '0') }} / {{ categoryLabel.toUpperCase() }}</div>
    <div class="lab-title-row">
      <div><h1>{{ lab.title }}</h1><p>{{ description }}</p></div>
      <span class="difficulty" :class="lab.difficulty.toLowerCase()">{{ difficultyLabel }}</span>
    </div>

    <div class="lab-tabs" role="tablist">
      <button role="tab" :aria-selected="activeTab === 'task'" :class="{ active: activeTab === 'task' }" @click="activeTab = 'task'"><BookOpen :size="15" /> {{ t.taskTab }}</button>
      <button role="tab" :aria-selected="activeTab === 'vulnerable'" :class="{ active: activeTab === 'vulnerable' }" @click="activeTab = 'vulnerable'"><Code2 :size="15" /> {{ t.vulnerableTab }}</button>
      <button role="tab" :aria-selected="activeTab === 'fix'" :class="{ active: activeTab === 'fix' }" @click="activeTab = 'fix'"><ShieldCheck :size="15" /> {{ t.fixTab }}</button>
    </div>

    <div v-if="activeTab === 'task'" class="lab-layout">
      <section class="content-panel">
        <div class="panel-heading"><BookOpen :size="17" /><span>{{ t.task }}</span></div>
        <h2>{{ lab.title }}</h2>
        <p>{{ taskText }}</p>
        <div class="info-box"><ShieldCheck :size="18" /><div><b>{{ t.impact }}</b><p>{{ impactText }}</p></div></div>
        <div class="panel-heading"><CheckCircle2 :size="17" /><span>{{ t.passCondition }}</span></div>
        <p>{{ passText }}</p>
        <div class="result-box" :class="passed ? 'safe' : 'notice-neutral'">
          <CheckCircle2 v-if="passed" :size="18" />
          <Code2 v-else :size="18" />
          <div><b>{{ passed ? t.passed : t.notPassed }}</b></div>
        </div>
      </section>
      <section class="content-panel simulator-panel">
  <div class="panel-heading"><Code2 :size="17" /><span>{{ t.simulation }}</span><span class="local-badge">LOCAL ONLY</span></div>
  <component :is="sandboxComponent" :lab="lab" :is-english="props.isEnglish" @passed="complete" />
  <button class="complete-button" :disabled="isCompleted(lab.id)" @click="complete">
    <CheckCircle2 :size="17" /> {{ isCompleted(lab.id) ? t.done : t.mark }}
  </button>
</section>

    </div>

    <section v-else class="content-panel code-tab-panel">
      <div class="panel-heading"><Code2 :size="17" /><span>{{ activeTab === 'vulnerable' ? t.vulnerable : t.fixed }}</span></div>
      <p>{{ activeTab === 'vulnerable' ? vulnerableSummary : mitigationText }}</p>
      <div class="code-window">
        <div class="code-top"><span><i></i><i></i><i></i></span><small>{{ activeTab === 'vulnerable' ? 'VULNERABLE / EXAMPLE' : 'FIX / EXAMPLE' }}</small></div>
        <pre><code>{{ activeTab === 'vulnerable' ? lab.vulnerableCode : lab.fixedCode }}</code></pre>
      </div>
      <p class="code-note">{{ t.codeNote }}</p>
      <div class="info-box"><ShieldCheck :size="18" /><div><b>{{ t.mitigation }}</b><p>{{ mitigationText }}</p></div></div>
      <button class="complete-button" :disabled="isCompleted(lab.id)" @click="complete"><CheckCircle2 :size="17" /> {{ isCompleted(lab.id) ? t.done : t.mark }}</button>
    </section>
  </div>
  <div v-else class="page-content not-found"><h1>{{ t.notFound }}</h1><button class="primary-button" @click="router.push('/')">{{ t.close }}</button></div>
</template>
