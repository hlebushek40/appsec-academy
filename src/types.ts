export type Difficulty = 'Easy' | 'Medium' | 'Hard'

export type SandboxType = 'xss' | 'sqli' | 'csrf' | 'api' | 'filesystem' | 'generic'

export type PassCondition =
  | { type: 'xss-executed'; description: string; descriptionEn: string }
  | { type: 'sqli-blocked'; description: string; descriptionEn: string }
  | { type: 'csrf-blocked'; description: string; descriptionEn: string }
  | { type: 'api-authorization'; description: string; descriptionEn: string }
  | { type: 'path-blocked'; description: string; descriptionEn: string }
  | { type: 'manual'; description: string; descriptionEn: string }

export interface VulnerabilityLab {
  id: number
  slug: string
  title: string
  category: string
  difficulty: Difficulty
  summary: string
  impact: string
  mitigation: string
  demoInput: string
  tags: string[]
  sandbox: SandboxType
  vulnerableCode: string
  fixedCode: string
  passCondition: PassCondition
  task: string
  taskEn: string
  resultExplanation: string
  resultExplanationEn: string
}
