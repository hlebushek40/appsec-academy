<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Search, ArrowUpRight, Shield, Activity, BookOpenCheck, SlidersHorizontal, CheckCircle2, RotateCcw } from 'lucide-vue-next'
import { labs } from '../data/labs'
import { useProgress } from '../composables/useProgress'
import type { Difficulty } from '../types'

const props = defineProps<{ isEnglish: boolean }>()
const router = useRouter()
const search = ref('')
const category = ref('All')
const difficulty = ref<'all' | Difficulty>('all')
const { completedCount, load, reset, isCompleted } = useProgress()
const categoryMap: Record<string, string> = {
  Injection: 'Инъекции', 'Access Control': 'Контроль доступа', Authentication: 'Аутентификация',
  'Browser Security': 'Безопасность браузера', 'Files & Requests': 'Файлы и запросы',
  'API & Protocols': 'API и протоколы', 'Business Logic': 'Бизнес-логика',
  'JavaScript & Data': 'JavaScript и данные', 'Configuration & Crypto': 'Конфигурация и криптография',
  'Infrastructure & Supply Chain': 'Инфраструктура и цепочка поставок',
}
const categories = computed(() => ['All', ...new Set(labs.map(lab => lab.category))])
const tr = computed(() => props.isEnglish ? {
  eyebrow: 'WEB SECURITY TRAINING', intro: 'Study common web vulnerabilities, understand their impact, and explore safe local simulations.',
  open: 'Open labs', safe: 'Local training simulations', labs: 'LABS', progress: 'YOUR PROGRESS', mode: 'MODE',
  modules: 'thematic categories', safeMode: 'No backend or real targets required', catalog: 'Lab catalog',
  knowledge: 'KNOWLEDGE BASE / 50 LABS', count: 'LABS', search: 'Search vulnerabilities...', all: 'All categories',
  any: 'Any difficulty', easy: 'EASY', medium: 'MEDIUM', hard: 'HARD', openCard: 'OPEN', none: 'No results. Try changing your search or filters.',
  completed: 'Completed', reset: 'Reset progress', resetConfirm: 'Reset all completed labs?', studied: 'studied',
} : {
  eyebrow: 'ОБУЧЕНИЕ ВЕБ-БЕЗОПАСНОСТИ', intro: 'Изучай распространённые веб-уязвимости, их последствия и безопасные локальные симуляции.',
  open: 'Открыть лаборатории', safe: 'Локальные учебные симуляции', labs: 'ЛАБОРАТОРИИ', progress: 'ТВОЙ ПРОГРЕСС', mode: 'РЕЖИМ',
  modules: 'тематических категорий', safeMode: 'Без сервера и реальных целей', catalog: 'Каталог лабораторий',
  knowledge: 'БАЗА ЗНАНИЙ / 50 ЛАБОРАТОРИЙ', count: 'ЛАБОРАТОРИЙ', search: 'Поиск уязвимостей...', all: 'Все категории',
  any: 'Любая сложность', easy: 'НАЧАЛЬНЫЙ', medium: 'СРЕДНИЙ', hard: 'ПРОДВИНУТЫЙ', openCard: 'ОТКРЫТЬ', none: 'Ничего не найдено. Измени запрос или фильтры.',
  completed: 'Изучено', reset: 'Сбросить прогресс', resetConfirm: 'Сбросить весь прогресс лабораторий?', studied: 'изучено',
})
const difficultyLabel = (value: Difficulty) => ({ Easy: tr.value.easy, Medium: tr.value.medium, Hard: tr.value.hard })[value]
const categoryLabel = (value: string) => props.isEnglish ? value : categoryMap[value] || value
const description = (lab: typeof labs[number]) => props.isEnglish
  ? `Learn how ${lab.title} can affect an application and review practical ways to prevent it.`
  : lab.summary
const filteredLabs = computed(() => labs.filter(lab => {
  const query = search.value.trim().toLowerCase()
  const matchesQuery = !query || `${lab.title} ${lab.category} ${lab.summary} ${categoryLabel(lab.category)}`.toLowerCase().includes(query)
  return matchesQuery && (category.value === 'All' || category.value === lab.category) && (difficulty.value === 'all' || difficulty.value === lab.difficulty)
}))
const progress = computed(() => Math.round(completedCount.value / labs.length * 100))
function resetProgress() {
  const message = props.isEnglish ? 'Reset all completed labs?' : 'Сбросить весь прогресс лабораторий?'
  if (window.confirm(message)) reset()
}
function scrollToCatalog() {
  document.getElementById('catalog')?.scrollIntoView({ behavior: 'smooth' })
}
  
onMounted(load)
</script>

<template>
  <div class="page-content">
    <section class="hero-panel">
      <div class="hero-grid"></div>
      <div class="hero-copy">
        <div class="eyebrow"><span class="pulse"></span>{{ tr.eyebrow }}</div>
        <h1>{{ props.isEnglish ? 'Study attacks.' : 'Изучай атаки.' }}<br><span>{{ props.isEnglish ? 'Learn to defend.' : 'Учись защищать.' }}</span></h1>
        <p>{{ tr.intro }}</p>
        <div class="hero-buttons"><button type="button" class="primary-button" @click="scrollToCatalog">{{ tr.open }} <ArrowUpRight :size="17" /></button><span class="hero-note"><Shield :size="15" /> {{ tr.safe }}</span></div>
      </div>
      <div class="hero-art" aria-hidden="true"><div class="orbital orbital-one"></div><div class="orbital orbital-two"></div><div class="core-shield"><Shield :size="72" stroke-width="1.15" /></div><div class="float-chip chip-top">HTTP // SECURE</div><div class="float-chip chip-bottom">THREAT MODEL: ACTIVE</div><div class="scan-line"></div></div>
      <div class="hero-index">ACADEMY / 001</div>
    </section>

    <section class="stats-grid">
      <article class="stat-card"><div class="stat-icon"><BookOpenCheck :size="18" /></div><span class="stat-label">{{ tr.labs }}</span><strong>{{ labs.length }}</strong><small>{{ props.isEnglish ? 'interactive learning modules' : 'учебных лабораторий' }}</small></article>
      <article class="stat-card"><div class="stat-icon"><Activity :size="18" /></div><span class="stat-label">{{ tr.progress }}</span><strong>{{ progress }}<em>%</em></strong><small>{{ props.isEnglish ? `${completedCount} of ${labs.length} completed` : `Пройдено ${completedCount} из ${labs.length}` }}</small><div class="progress-track"><span :style="{ width: `${progress}%` }"></span></div></article>
      <article class="stat-card"><div class="stat-icon"><Shield :size="18" /></div><span class="stat-label">{{ tr.mode }}</span><strong class="safe-text">SAFE</strong><small>{{ tr.safeMode }}</small></article>
    </section>

    <section id="catalog" class="catalog-section">
      <div class="section-heading"><div><div class="eyebrow">{{ tr.knowledge }}</div><h2>{{ tr.catalog }}<span class="green-dot">.</span></h2></div><div class="catalog-count">{{ String(filteredLabs.length).padStart(2, '0') }} <span>/ {{ labs.length }} {{ tr.count }}</span></div></div>
      <div class="filter-bar">
        <label class="search-field"><Search :size="17" /><input v-model="search" :placeholder="tr.search" /><kbd>CTRL K</kbd></label>
        <label class="filter-select"><SlidersHorizontal :size="16" /><select v-model="category"><option value="All">{{ tr.all }}</option><option v-for="item in categories.filter(value => value !== 'All')" :key="item" :value="item">{{ categoryLabel(item) }}</option></select></label>
        <select v-model="difficulty" class="difficulty-select"><option value="all">{{ tr.any }}</option><option value="Easy">{{ tr.easy }}</option><option value="Medium">{{ tr.medium }}</option><option value="Hard">{{ tr.hard }}</option></select>
        <button class="secondary-button reset-progress" @click="resetProgress"><RotateCcw :size="14" /> {{ tr.reset }}</button>
      </div>
      <p class="progress-caption">{{ props.isEnglish ? 'Completed' : 'Пройдено' }} <strong>{{ completedCount }} {{ props.isEnglish ? 'of' : 'из' }} {{ labs.length }}</strong></p>
      <div class="labs-grid">
        <button v-for="lab in filteredLabs" :key="lab.id" class="lab-card" :class="{ 'is-completed': isCompleted(lab.id) }" @click="router.push(`/lab/${lab.id}`)">
          <div class="lab-card-top"><span class="lab-number">LAB_{{ String(lab.id).padStart(2, '0') }}</span><span class="difficulty" :class="lab.difficulty.toLowerCase()">{{ difficultyLabel(lab.difficulty) }}</span></div>
          <div class="lab-symbol"><span>{{ String(lab.id).padStart(2, '0') }}</span><div class="symbol-lines"></div><CheckCircle2 v-if="isCompleted(lab.id)" :size="17" class="completed-icon" /></div>
          <h3>{{ lab.title }}</h3><p>{{ description(lab) }}</p>
          <div class="lab-card-bottom"><span class="category-tag">{{ categoryLabel(lab.category) }}</span><span class="open-lab">{{ isCompleted(lab.id) ? tr.completed : tr.openCard }} <ArrowUpRight :size="15" /></span></div>
        </button>
        <div v-if="filteredLabs.length === 0" class="empty-state">{{ tr.none }}</div>
      </div>
    </section>
  </div>
</template>
