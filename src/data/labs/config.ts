import type { VulnerabilityLab } from '../../types'

export const configurationcryptoLabs: VulnerabilityLab[] = [
  {
    id: 41,
    slug: 'lab-41',
    title: 'Secrets Exposure',
    category: 'Configuration & Crypto',
    difficulty: 'Hard',
    summary: 'API-ключи, токены или пароли базы данных захардкожены прямо в исходном коде или попали в клиентский бандл.',
    impact: 'Любой, кто получит доступ к репозиторию Git или откроет исходники фронтенда в DevTools, сможет использовать ключи от имени сервиса.',
    mitigation: 'Хранить секреты в переменных окружения или менеджере секретов (Vault, KMS), добавить .env в .gitignore и настроить secret scanning в CI.',
    demoInput: 'API_KEY=demo-secret',
    tags: ['Configuration & Crypto', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: секретный ключ зашит прямо в исходный код репозитория\nconst apiKey = \'sk_live_51N9xDemoSecretKey12345\'\nconst client = new PaymentClient(apiKey)',
    fixedCode: '// Безопасно: загружаем секрет из переменных окружения и проверяем его наличие при старте\nconst apiKey = process.env.PAYMENT_API_KEY\nif (!apiKey) throw new Error(\'PAYMENT_API_KEY is not configured\')\nconst client = new PaymentClient(apiKey)',
    passCondition: {
      type: 'manual',
      description: 'Проверь обнаружение захардкоженного секрета в симуляторе и сравни его с загрузкой из окружения.',
      descriptionEn: 'Test hardcoded secret detection in the simulator and compare it with environment-based configuration.'
    },
    task: 'Передай строку с захардкоженным ключом (API_KEY=demo-secret) в уязвимом и защищённом режимах, чтобы увидеть реакцию проверки.',
    taskEn: 'Pass a hardcoded key string (API_KEY=demo-secret) in vulnerable and fixed modes to observe the validation response.',
    resultExplanation: 'Секреты, попавшие в историю коммитов или сборку фронтенда, считаются скомпрометированными и требуют немедленной ротации.',
    resultExplanationEn: 'Secrets committed to version control or bundled into frontend assets must be treated as compromised and rotated immediately.'
  },
  {
    id: 42,
    slug: 'lab-42',
    title: 'Excessive Data Exposure',
    category: 'Configuration & Crypto',
    difficulty: 'Hard',
    summary: 'Эндпоинт API возвращает клиенту весь объект модели из базы данных, рассчитывая, что лишние поля скроет сам фронтенд.',
    impact: 'В сетевом ответе (JSON) утекают скрытые поля: внутренние заметки модераторов, хеши паролей, флаги ролей и чужие контактные данные.',
    mitigation: 'Формировать ответ сервера через явный DTO или список разрешённых полей (allowlist), возвращая только данные, нужные текущему экрану.',
    demoInput: 'response includes internalNotes',
    tags: ['Configuration & Crypto', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: возвращаем полную запись пользователя из БД со всеми служебными полями\napp.get(\'/api/users/:id\', async (req, res) => {\n  const user = await db.users.findById(req.params.id)\n  return res.json(user)\n})',
    fixedCode: '// Безопасно: отдаём только публичные поля через явный маппер ответа\napp.get(\'/api/users/:id\', async (req, res) => {\n  const user = await db.users.findById(req.params.id)\n  return res.json({ id: user.id, displayName: user.displayName, avatarUrl: user.avatarUrl })\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь ответ API с лишними внутренними полями и сравни его с фильтрацией по DTO.',
      descriptionEn: 'Test an API response containing internal fields and compare it with DTO-based field filtering.'
    },
    task: 'Проверь сценарий утечки внутренних полей в ответе API (response includes internalNotes) в уязвимом и защищённом режимах.',
    taskEn: 'Test an excessive data exposure scenario (response includes internalNotes) in vulnerable and fixed modes.',
    resultExplanation: 'Фильтрация полей на фронтенде не защищает данные: любой пользователь может открыть вкладку Network и увидеть полный JSON-ответ сервера.',
    resultExplanationEn: 'Hiding fields in the UI does not protect data: anyone can inspect the Network tab and read the full JSON payload.'
  },
  {
    id: 43,
    slug: 'lab-43',
    title: 'Cryptographic Errors',
    category: 'Configuration & Crypto',
    difficulty: 'Hard',
    summary: 'Приложение использует устаревшие криптографические алгоритмы (MD5/SHA-1) или небезопасные режимы шифрования вроде AES-ECB со статическим ключом.',
    impact: 'Злоумышленник может подделать контрольные суммы, выявить закономерности в зашифрованных блоках или расшифровать чувствительные данные.',
    mitigation: 'Использовать современные проверенные стандарты (AES-256-GCM для шифрования, SHA-256/SHA-3 для целостности) и криптостойкий генератор случайных чисел.',
    demoInput: 'MD5 for password (bad)',
    tags: ['Configuration & Crypto', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: устаревший MD5 и режим ECB не обеспечивают криптостойкость\nconst digest = crypto.createHash(\'md5\').update(secretData).digest(\'hex\')\nconst cipher = crypto.createCipheriv(\'aes-128-ecb\', key, null)',
    fixedCode: '// Безопасно: используем аутентифицированное шифрование AES-256-GCM со случайным IV\nconst iv = crypto.randomBytes(12)\nconst cipher = crypto.createCipheriv(\'aes-256-gcm\', key, iv)',
    passCondition: {
      type: 'manual',
      description: 'Проверь использование слабого криптоалгоритма в симуляторе и сравни с современным стандартом.',
      descriptionEn: 'Test weak cryptographic algorithm usage in the simulator and compare it with modern standards.'
    },
    task: 'Отправь конфигурацию с использованием слабого алгоритма (MD5 for password) в уязвимом и защищённом режимах.',
    taskEn: 'Submit a weak cryptographic algorithm configuration (MD5 for password) in vulnerable and fixed modes.',
    resultExplanation: 'Алгоритмы MD5, SHA-1 и режим шифрования ECB имеют известные криптоаналитические уязвимости и не должны применяться для защиты данных.',
    resultExplanationEn: 'MD5, SHA-1, and ECB block mode have known cryptographic weaknesses and must not be used to protect sensitive data.'
  },
  {
    id: 44,
    slug: 'lab-44',
    title: 'TLS Misconfiguration',
    category: 'Configuration & Crypto',
    difficulty: 'Hard',
    summary: 'Веб-сервер поддерживает устаревшие версии протокола (TLS 1.0 / 1.1) или слабые наборы шифров, а также отключает проверку сертификатов.',
    impact: 'Соединение становится уязвимым к атакам понижения версии (downgrade attacks) и перехвату трафика человеком посередине (MitM).',
    mitigation: 'Оставить только TLS 1.2 и TLS 1.3, настроить строгие наборы шифров (ECDHE + AES-GCM/ChaCha20), включить HSTS и проверять цепочку сертификатов.',
    demoInput: 'TLS 1.0 (legacy)',
    tags: ['Configuration & Crypto', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: разрешены устаревшие версии TLS 1.0 и отключена проверка сертификата\nconst server = https.createServer({\n  minVersion: \'TLSv1\',\n  rejectUnauthorized: false\n}, app)',
    fixedCode: '// Безопасно: требуем минимум TLS 1.2 и строгую проверку сертификатов\nconst server = https.createServer({\n  minVersion: \'TLSv1.2\',\n  rejectUnauthorized: true\n}, app)',
    passCondition: {
      type: 'manual',
      description: 'Проверь конфигурацию с устаревшим протоколом TLS 1.0 и сравни с безопасными настройками.',
      descriptionEn: 'Test a legacy TLS 1.0 configuration and compare it with hardened transport settings.'
    },
    task: 'Проверь параметр устаревшего протокола (TLS 1.0) в уязвимом и защищённом режимах стенда.',
    taskEn: 'Test a legacy protocol setting (TLS 1.0) in vulnerable and fixed sandbox modes.',
    resultExplanation: 'Протоколы TLS 1.0 и 1.1 официально признаны устаревшими и подвержены известным атакам на шифрование трафика.',
    resultExplanationEn: 'TLS 1.0 and 1.1 are deprecated protocols vulnerable to known cryptographic downgrade and interception attacks.'
  },
  {
    id: 45,
    slug: 'lab-45',
    title: 'Security Misconfiguration',
    category: 'Configuration & Crypto',
    difficulty: 'Hard',
    summary: 'В продакшен-окружении оставлен включённым режим отладки (debug=true), подробные стектрейсы ошибок или открытые служебные панели.',
    impact: 'При любой ошибке сервер выдаёт атакующему пути к файлам, версии библиотек, фрагменты кода и переменные окружения, упрощая дальнейшую атаку.',
    mitigation: 'Отключать debug-режим в продакшене, возвращать клиенту общие сообщения об ошибках, а подробные логи писать только во внутреннее хранилище.',
    demoInput: 'debug=true',
    tags: ['Configuration & Crypto', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: режим отладки включён, клиенту возвращается полный stack trace ошибки\napp.use((err, req, res, next) => {\n  res.status(500).json({ error: err.message, stack: err.stack, env: process.env })\n})',
    fixedCode: '// Безопасно: логируем детали на сервере, а клиенту отдаём нейтральный код ошибки\napp.use((err, req, res, next) => {\n  logger.error({ err, requestId: req.id })\n  res.status(500).json({ error: \'Internal Server Error\', requestId: req.id })\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь поведение сервера с включённым режимом отладки и после перехода на безопасную обработку ошибок.',
      descriptionEn: 'Test server behavior with debug mode enabled and after switching to safe error handling.'
    },
    task: 'Передай флаг включения отладочного режима (debug=true) в уязвимом и защищённом режимах, чтобы увидеть разницу в ответах сервера.',
    taskEn: 'Submit a debug mode flag (debug=true) in vulnerable and fixed modes to observe the difference in server responses.',
    resultExplanation: 'Подробные стектрейсы и открытые диагностические эндпоинты в продакшене раскрывают внутреннюю архитектуру приложения злоумышленнику.',
resultExplanationEn: 'Detailed stack traces and exposed diagnostic endpoints in production leak internal architecture details to attackers.'
}
]
