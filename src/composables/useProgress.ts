import { computed, ref } from 'vue'

const STORAGE_KEY = 'appsec-completed'
const completed = ref<number[]>([])

function readProgress(): number[] {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]')
    if (!Array.isArray(value)) return []
    return [...new Set(value.filter((id): id is number => Number.isInteger(id) && id > 0 && id <= 50))]
  } catch {
    return []
  }
}

function persist() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(completed.value))
}

export function useProgress() {
  function load() {
    completed.value = readProgress()
  }

  function markComplete(id: number) {
    if (!completed.value.includes(id)) {
      completed.value = [...completed.value, id].sort((a, b) => a - b)
      persist()
    }
  }

  function reset() {
    completed.value = []
    localStorage.removeItem(STORAGE_KEY)
  }

  return {
    completed,
    completedCount: computed(() => completed.value.length),
    isCompleted: (id: number) => completed.value.includes(id),
    load,
    markComplete,
    reset,
  }
}
