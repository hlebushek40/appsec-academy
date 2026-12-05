import type { VulnerabilityLab } from '../../types'

export const infrastructuresupplychainLabs: VulnerabilityLab[] = [
  {
    id: 46,
    slug: 'lab-46',
    title: 'Missing Rate Limiting',
    category: 'Infrastructure & Supply Chain',
    difficulty: 'Hard',
    summary: 'Ресурсоёмкие эндпоинты (поиск, экспорт отчётов, отправка SMS/писем) не имеют ограничений на частоту вызовов.',
    impact: 'Злоумышленник может массово вызывать дорогие операции, исчерпать квоты внешних сервисов, заспамить пользователей или положить базу данных.',
    mitigation: 'Настроить rate limiting на уровне API-шлюза и приложения (по IP, userId и типу действия) с возвратом статуса 429 Too Many Requests.',
    demoInput: 'requests/minute: unlimited',
    tags: ['Infrastructure & Supply Chain', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: эндпоинт отправки кода или генерации отчёта вызывается без ограничений\napp.post(\'/api/reports/export\', requireAuth, async (req, res) => {\n  const report = await generateHeavyPdfReport(req.user.id)\n  res.send(report)\n})',
    fixedCode: '// Безопасно: ограничиваем частоту запросов по пользователю и возвращаем 429 при превышении\nconst exportLimiter = rateLimit({ windowMs: 60_000, max: 5, keyGenerator: (req) => req.user.id })\napp.post(\'/api/reports/export\', requireAuth, exportLimiter, async (req, res) => {\n  const report = await generateHeavyPdfReport(req.user.id)\n  res.send(report)\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь поведение эндпоинта при неограниченном потоке запросов и после установки квоты.',
      descriptionEn: 'Test endpoint behavior under unlimited request rate and after applying rate limits.'
    },
    task: 'Проверь параметр неограниченной частоты запросов (requests/minute: unlimited) в уязвимом и защищённом режимах.',
    taskEn: 'Test unlimited request rate behavior (requests/minute: unlimited) in vulnerable and fixed modes.',
    resultExplanation: 'Даже авторизованный пользователь может создать критическую нагрузку на сервер или платные внешние API, если на эндпоинте нет квот.',
    resultExplanationEn: 'Even authenticated users can overload servers or exhaust paid external API quotas when endpoints lack rate limits.'
  },
  {
    id: 47,
    slug: 'lab-47',
    title: 'Denial of Service (DoS)',
    category: 'Infrastructure & Supply Chain',
    difficulty: 'Hard',
    summary: 'Сервер принимает запросы неограниченного размера, запускает сложные регулярные выражения (ReDoS) или выполняет операции без таймаутов.',
    impact: 'Один специально сформированный запрос способен заблокировать event loop Node.js или исчерпать оперативную память, сделав сервис недоступным для всех.',
    mitigation: 'Ограничивать максимальный размер payload, задавать таймауты на запросы и БД, ограничивать пагинацию и избегать уязвимых регулярных выражений.',
    demoInput: 'unbounded workload (limit=10000000)',
    tags: ['Infrastructure & Supply Chain', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: клиент сам задаёт размер выборки и размер JSON без верхнего порога\napp.use(express.json())\napp.get(\'/api/items\', async (req, res) => {\n  const items = await db.items.findMany({ take: Number(req.query.limit) })\n  res.json(items)\n})',
    fixedCode: '// Безопасно: ограничиваем размер тела запроса и жёстко фиксируем максимум записей на страницу\napp.use(express.json({ limit: \'100kb\' }))\napp.get(\'/api/items\', async (req, res) => {\n  const safeLimit = Math.min(Math.max(Number(req.query.limit) || 20, 1), 100)\n  const items = await db.items.findMany({ take: safeLimit })\n  res.json(items)\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь передачу неконтролируемой нагрузки и убедись, что защищённый обработчик ограничивает ресурсы.',
      descriptionEn: 'Test submitting an unbounded workload and verify that the hardened handler caps resource usage.'
    },
    task: 'Симулируй запрос с неограниченным объёмом выборки (unbounded workload) в уязвимом и защищённом режимах.',
    taskEn: 'Simulate a request with an unbounded workload in vulnerable and fixed modes.',
    resultExplanation: 'Любой параметр, влияющий на потребление CPU, памяти или объём выборки из БД, должен иметь строгий верхний предел на сервере.',
    resultExplanationEn: 'Any input controlling CPU, memory, or database query size must be bounded by a strict server-side maximum.'
  },
  {
    id: 48,
    slug: 'lab-48',
    title: 'Vulnerable Dependencies',
    category: 'Infrastructure & Supply Chain',
    difficulty: 'Hard',
    summary: 'Проект использует сторонние пакеты с известными уязвимостями (CVE) или не фиксирует точные версии зависимостей в lock-файле.',
    impact: 'Уязвимость в транзитивной библиотеке (например, в парсере или шаблонном движке) может привести к RCE, Prototype Pollution или утечке данных в вашем приложении.',
    mitigation: 'Регулярно запускать SCA-аудит (npm audit, Trivy, Dependabot), фиксировать версии через package-lock.json и своевременно обновлять пакеты.',
    demoInput: 'dependency: outdated-demo@1.0.2 (CVE)',
    tags: ['Infrastructure & Supply Chain', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: используются устаревшие пакеты с известными CVE и плавающие версии\n{\n  "dependencies": {\n    "legacy-xml-parser": "^1.0.2",\n    "jwt-simple-utils": "*"\n  }\n}',
    fixedCode: '// Безопасно: версии зафиксированы в lock-файле, уязвимые пакеты обновлены после SCA-проверки\n{\n  "dependencies": {\n    "fast-xml-parser": "4.4.1",\n    "jose": "5.9.6"\n  }\n}',
    passCondition: {
      type: 'manual',
      description: 'Проверь обнаружение устаревшей зависимости с известной уязвимостью и сравни с обновлённой конфигурацией.',
      descriptionEn: 'Test detection of an outdated dependency with a known vulnerability and compare with pinned safe versions.'
    },
    task: 'Проверь манифест с устаревшей библиотекой (dependency: outdated-demo@1.0.2) в уязвимом и защищённом режимах.',
    taskEn: 'Test a manifest containing an outdated library (dependency: outdated-demo@1.0.2) in vulnerable and fixed modes.',
    resultExplanation: 'Современные веб-приложения на 80% состоят из сторонних пакетов, поэтому автоматический контроль CVE в CI/CD критически важен.',
    resultExplanationEn: 'Modern web apps rely heavily on third-party packages, making automated CVE scanning in CI/CD essential.'
  },
  {
    id: 49,
    slug: 'lab-49',
    title: 'Supply Chain / CI/CD Security',
    category: 'Infrastructure & Supply Chain',
    difficulty: 'Hard',
    summary: 'Конвейер сборки (CI/CD) запускается с избыточными правами write-all и подключает сторонние actions по изменяемым тегам вместо хеша коммита.',
    impact: 'При компрометации внешнего экшена или через вредоносный Pull Request злоумышленник может украсть секреты деплоя или внедрить бэкдор в релизную сборку.',
    mitigation: 'Выдавать workflow минимальные права (permissions: contents: read), закреплять сторонние actions по полному SHA-хешу коммита и изолировать секреты.',
    demoInput: 'workflow permissions: write-all',
    tags: ['Infrastructure & Supply Chain', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '# Небезопасно: полные права на репозиторий и подключение action по плавающему тегу @main\npermissions: write-all\nsteps:\n  - uses: third-party/deploy-action@main\n    with:\n      token: ${{ secrets.PROD_DEPLOY_KEY }}',
    fixedCode: '# Безопасно: минимальные права на чтение и привязка action к конкретному SHA-хешу коммита\npermissions:\n  contents: read\nsteps:\n  - uses: third-party/deploy-action@8f4b2c9e1a7d3b5f6c8e0a1b2c3d4e5f6a7b8c9d',
    passCondition: {
      type: 'manual',
      description: 'Проверь конфигурацию CI/CD с избыточными правами и сравни её с принципом минимальных привилегий.',
      descriptionEn: 'Test a CI/CD workflow with excessive permissions and compare it with least-privilege hardening.'
    },
    task: 'Проверь конфигурацию с избыточными правами конвейера (workflow permissions: write-all) в уязвимом и защищённом режимах.',
    taskEn: 'Test an over-privileged pipeline configuration (workflow permissions: write-all) in vulnerable and fixed modes.',
    resultExplanation: 'Закрепление зависимостей CI по SHA-хешу и урезание прав GITHUB_TOKEN предотвращают подмену артефактов и утечку секретов при атаке на цепочку поставок.',
    resultExplanationEn: 'Pinning CI actions to commit SHAs and restricting GITHUB_TOKEN permissions prevent artifact tampering and secret theft in supply chain attacks.'
  },
  {
    id: 50,
    slug: 'lab-50',
    title: 'Insecure Logging & Error Disclosure',
    category: 'Infrastructure & Supply Chain',
    difficulty: 'Hard',
    summary: 'Приложение записывает в логи чувствительные данные (пароли, токены, заголовки Authorization) и возвращает клиенту внутренние системные пути.',
    impact: 'При утечке логов или просмотре ошибок злоумышленник получает действующие сессии пользователей и точную структуру файловой системы сервера.',
    mitigation: 'Маскировать чувствительные поля перед записью в лог (redaction), ограничивать доступ к логам и отдавать пользователю только безопасный код ошибки.',
    demoInput: 'error: /srv/app/config (token leaked)',
    tags: ['Infrastructure & Supply Chain', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: логируем весь объект запроса с токенами и отдаём внутренний путь в ответе\nlogger.info(\'Request failed\', { headers: req.headers, body: req.body })\nres.status(500).json({ error: `Failed to read /srv/app/config/prod.json: ${err.message}` })',
    fixedCode: '// Безопасно: вырезаем секреты перед логированием и возвращаем клиенту нейтральный ответ\nlogger.info(\'Request failed\', { path: req.path, userId: req.user?.id, auth: \'[REDACTED]\' })\nres.status(500).json({ error: \'Internal server error\' })',
    passCondition: {
      type: 'manual',
description: 'Проверь утечку системного пути и токена в диагностическом выводе и сравни с маскированием логов.',
descriptionEn: 'Test disclosure of internal paths and tokens in error output and compare with log redaction.'
},
task: 'Проверь диагностический вывод с раскрытием внутреннего пути (/srv/app/config) в уязвимом и защищённом режимах.',
taskEn: 'Test diagnostic output disclosing an internal path (/srv/app/config) in vulnerable and fixed modes.',
resultExplanation: 'Логи часто агрегируются во внешних системах мониторинга, поэтому пароли, API-ключи и cookie должны редактироваться до записи.',
resultExplanationEn: 'Logs are often shipped to external monitoring tools, so passwords, API keys, and cookies must be redacted before writing.'
}
]
