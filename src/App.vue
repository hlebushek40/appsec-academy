<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ShieldCheck, BookOpen, TerminalSquare, Github, Menu, X } from 'lucide-vue-next'
const route=useRoute(), router=useRouter(), menuOpen=ref(false), isEnglish=ref(false)
const isLab=computed(()=>route.path.startsWith('/lab/'))
const t=computed(()=>isEnglish.value?{environment:'LEARNING ENVIRONMENT',catalog:'Lab catalog',progress:'My progress',local:'Local learning environment',menu:'Open menu',lab:'LABORATORY',dashboard:'DASHBOARD',footer:'SAFE BY DESIGN',sim:'CLIENT-SIDE SIMULATIONS'}:{environment:'УЧЕБНАЯ СРЕДА',catalog:'Каталог лабораторий',progress:'Мой прогресс',local:'Локальная учебная среда',menu:'Открыть меню',lab:'ЛАБОРАТОРИЯ',dashboard:'ОБЗОР',footer:'БЕЗОПАСНО ПО УМОЛЧАНИЮ',sim:'ЛОКАЛЬНЫЕ СИМУЛЯЦИИ'})
function goHome(){menuOpen.value=false;router.push('/')}
watch(isEnglish,v=>{document.documentElement.lang=v?'en':'ru'})
</script>
<template><div class="app-shell">
<aside class="sidebar" :class="{'sidebar-open':menuOpen}"><button class="brand" @click="goHome" aria-label="AppSec Academy home"><span class="brand-mark"><ShieldCheck :size="23"/></span><span><b>APPSEC</b><small>ACADEMY // 1.0</small></span></button><div class="side-label">{{t.environment}}</div><button class="nav-item" :class="{active:!isLab}" @click="goHome"><BookOpen :size="17"/> {{t.catalog}}</button><button class="nav-item" @click="router.push('/?focus=progress')"><TerminalSquare :size="17"/> {{t.progress}}</button><div class="side-bottom"><div class="status-dot"></div><span>{{t.local}}</span><small>STATIC MODE</small></div></aside>
<div v-if="menuOpen" class="mobile-scrim" @click="menuOpen=false"></div><main class="main-area"><header class="topbar"><button class="mobile-menu icon-button" @click="menuOpen=!menuOpen" :aria-label="t.menu"><X v-if="menuOpen" :size="20"/><Menu v-else :size="20"/></button><div class="breadcrumbs"><span>ACADEMY</span><span class="crumb-sep">/</span><b>{{isLab?t.lab:t.dashboard}}</b></div><div class="top-actions"><button class="language-switch" @click="isEnglish=!isEnglish">{{isEnglish?'EN':'RU'}}</button><a class="icon-button github-link" href="https://github.com/" target="_blank" rel="noreferrer" aria-label="GitHub"><Github :size="18"/></a></div></header><RouterView v-slot="{Component}"><component :is="Component" :is-english="isEnglish"/></RouterView><footer class="footer"><span>APPSEC ACADEMY</span><span>{{t.footer}} <i>●</i> {{t.sim}}</span></footer></main></div></template>
