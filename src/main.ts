import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import HomeView from './views/HomeView.vue'
import LabView from './views/LabView.vue'
import './styles.css'

const router = createRouter({
  // Hash history works on GitHub Pages without server-side rewrite rules.
  history: createWebHashHistory(),
  routes: [
    { path: '/', component: HomeView },
    { path: '/lab/:id', component: LabView },
  ],
  scrollBehavior: () => ({ top: 0 }),
})

createApp(App).use(router).mount('#app')
