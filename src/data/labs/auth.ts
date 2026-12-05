import type { VulnerabilityLab } from '../../types'

export const authenticationLabs: VulnerabilityLab[] = [
  {
    id: 11,
    slug: 'lab-11',
    title: 'Weak Password Storage',
    category: 'Authentication',
    difficulty: 'Easy',
    summary: 'Пароли пользователей хешируются быстрым алгоритмом SHA-256 без криптографической соли.',
    impact: 'При утечке базы данных злоумышленник сможет за считанные минуты восстановить миллионы паролей по радужным таблицам и перебором на GPU.',
    mitigation: 'Использовать специализированные медленные алгоритмы хеширования паролей (Argon2id или bcrypt) с автоматической генерацией уникальной соли.',
    demoInput: 'sha256(password)',
    tags: ['Authentication', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: быстрый хеш без соли легко взламывается перебором\nconst passwordHash = crypto.createHash(\'sha256\').update(password).digest(\'hex\')',
    fixedCode: '// Безопасно: используем медленный алгоритм Argon2id со встроенной солью\nconst passwordHash = await argon2.hash(password, { type: argon2.argon2id })',
    passCondition: {
      type: 'manual',
      description: 'Запусти проверку уязвимого хеширования в симуляторе и сравни его с защищённым вариантом.',
      descriptionEn: 'Run the weak hashing check in the simulator and compare it with the hardened approach.'
    },
    task: 'Проверь, как система обрабатывает хранение пароля через быстрый хеш без соли (sha256) и почему требуется Argon2id.',
    taskEn: 'Test how the system handles password storage using fast unsalted hashing (sha256) and why Argon2id is required.',
    resultExplanation: 'SHA-256 создан для быстрого подсчёта контрольных сумм, а не для паролей: без соли и замедления он не защищает от массового перебора.',
    resultExplanationEn: 'SHA-256 is built for fast checksums rather than passwords: without salting and key stretching, it offers little protection against brute-force cracking.'
  },
  {
    id: 12,
    slug: 'lab-12',
    title: 'Brute Force и Credential Stuffing',
    category: 'Authentication',
    difficulty: 'Easy',
    summary: 'Эндпоинт входа в систему не ограничивает частоту неудачных попыток авторизации с одного IP или для одного аккаунта.',
    impact: 'Злоумышленник может автоматически перебирать популярные пароли или подставлять базы из сторонних утечек до полного захвата учётных записей.',
    mitigation: 'Внедрить rate limiting на попытки входа, прогрессивную задержку, MFA и проверку паролей по базам скомпрометированных учётных данных.',
    demoInput: 'login attempts: 120',
    tags: ['Authentication', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: эндпоинт /login принимает неограниченное число попыток входа\napp.post(\'/api/login\', async (req, res) => {\n  const user = await authenticate(req.body.email, req.body.password)\n  return user ? res.json({ ok: true }) : res.status(401).json({ error: \'Invalid\' })\n})',
    fixedCode: '// Безопасно: ограничиваем число попыток входа и блокируем перебор по IP/аккаунту\napp.post(\'/api/login\', loginRateLimiter, async (req, res) => {\n  if (await isAccountLocked(req.body.email)) return res.status(429).json({ error: \'Too many attempts\' })\n  const user = await authenticate(req.body.email, req.body.password)\n  if (!user) await recordFailedAttempt(req.body.email, req.ip)\n  return user ? res.json({ ok: true }) : res.status(401).json({ error: \'Invalid\' })\n})',
    passCondition: {
      type: 'manual',
      description: 'Имитируй серию из 120 попыток входа и убедись, что защищённый обработчик блокирует перебор.',
      descriptionEn: 'Simulate a burst of 120 login attempts and verify that the hardened handler blocks the brute-force attack.'
    },
    task: 'Отправь пакет множественных попыток авторизации (login attempts: 120) в уязвимом и защищённом режимах.',
    taskEn: 'Send a burst of authentication attempts (login attempts: 120) in vulnerable and fixed modes.',
    resultExplanation: 'Без ограничения частоты запросов сервер позволяет ботам проверять тысячи пар логин-пароль в минуту. Rate limiting останавливает автоматический перебор.',
    resultExplanationEn: 'Without rate limiting, bots can test thousands of credential pairs per minute. Throttling and lockouts stop automated attacks.'
  },
  {
    id: 13,
    slug: 'lab-13',
    title: 'MFA Bypass',
    category: 'Authentication',
    difficulty: 'Easy',
    summary: 'После ввода логина и пароля сервер сразу выдаёт полноценную сессию, не проверяя прохождение второго фактора на защищённых маршрутах.',
    impact: 'Зная только пароль пользователя, атакующий может пропустить шаг ввода одноразового кода (OTP) и напрямую перейти в личный кабинет.',
    mitigation: 'Хранить статус прохождения MFA внутри серверной сессии (mfaVerified: true) и блокировать доступ к API до завершения второго этапа.',
    demoInput: 'MFA state: missing',
    tags: ['Authentication', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сессия создаётся до подтверждения одноразового кода MFA\napp.post(\'/api/login\', async (req, res) => {\n  const user = await verifyPassword(req.body)\n  req.session.userId = user.id\n  res.json({ nextStep: \'/mfa\' })\n})',
    fixedCode: '// Безопасно: помечаем сессию как ожидающую MFA и не пускаем в API без второго фактора\napp.post(\'/api/login\', async (req, res) => {\n  const user = await verifyPassword(req.body)\n  req.session.pendingUserId = user.id\n  req.session.mfaVerified = false\n  res.json({ nextStep: \'/mfa\' })\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь попытку доступа без подтверждённого статуса MFA в уязвимом и защищённом режимах.',
      descriptionEn: 'Test accessing the session without a verified MFA state in vulnerable and fixed modes.'
    },
    task: 'Имитируй запрос с неподтверждённым статусом второго фактора (MFA state: missing) и сравни реакцию стенда.',
    taskEn: 'Simulate a request with an unverified second-factor state (MFA state: missing) and compare the sandbox behavior.',
    resultExplanation: 'Если проверка второго фактора реализована только редиректом на фронтенде, её легко обойти прямым запросом. Статус MFA должен проверяться на сервере.',
    resultExplanationEn: 'If MFA is enforced only via frontend redirects, attackers can skip the step directly. MFA completion must be tracked and enforced server-side.'
  },
  {
    id: 14,
    slug: 'lab-14',
    title: 'Session Fixation',
    category: 'Authentication',
    difficulty: 'Easy',
    summary: 'После успешной аутентификации приложение продолжает использовать тот же идентификатор сессии, который был выдан пользователю до входа.',
    impact: 'Атакующий может заранее навязать жертве известный session ID (например, через ссылку или поддомен) и после её входа перехватить авторизованную сессию.',
    mitigation: 'Обязательно уничтожать старую анонимную сессию и генерировать новый случайный session ID сразу после входа или смены пароля.',
    demoInput: 'sessionId: demo (fixed before login)',
    tags: ['Authentication', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: привязываем userId к существующей сессии без смены её идентификатора\napp.post(\'/api/login\', async (req, res) => {\n  const user = await authenticate(req.body)\n  req.session.userId = user.id\n  res.sendStatus(200)\n})',
    fixedCode: '// Безопасно: пересоздаём идентификатор сессии сразу после успешного входа\napp.post(\'/api/login\', async (req, res) => {\n  const user = await authenticate(req.body)\n  req.session.regenerate(() => {\n    req.session.userId = user.id\n    res.sendStatus(200)\n  })\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь сценарий фиксации заранее заданного sessionId и убедись, что защищённый код перевыпускает сессию.',
      descriptionEn: 'Test a pre-set sessionId fixation scenario and verify that the hardened code regenerates the session.'
    },
    task: 'Проверь, как система обращается с заранее заданным идентификатором сессии (sessionId: demo) при авторизации пользователя.',
    taskEn: 'Test how the system handles a pre-supplied session identifier (sessionId: demo) during user authentication.',
    resultExplanation: 'Использование одного и того же session ID до и после входа позволяет злоумышленнику войти в аккаунт жертвы по заранее известному ключу.',
    resultExplanationEn: 'Reusing the same session ID before and after authentication lets an attacker hijack the session using a pre-planted identifier.'
  },
  {
    id: 15,
    slug: 'lab-15',
    title: 'Insecure Cookies',
    category: 'Authentication',
    difficulty: 'Easy',
    summary: 'Сессионная cookie устанавливается без флагов HttpOnly, Secure и с ослабленным параметром SameSite=None.',
    impact: 'Куку можно прочитать через document.cookie при любой XSS-уязвимости, перехватить по незашифрованному HTTP или отправить в кросс-доменном CSRF-запросе.',
    mitigation: 'Устанавливать для сессионных cookie флаги HttpOnly, Secure и SameSite=Lax (или Strict), а также использовать префикс __Host-.',
    demoInput: 'Set-Cookie: session=demo; HttpOnly: false; SameSite=None',
    tags: ['Authentication', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: cookie доступна из JavaScript, передаётся по HTTP и ходит в кросс-сайт запросах\nres.cookie(\'session\', token, {\n  httpOnly: false,\n  secure: false,\n  sameSite: \'none\'\n})',
    fixedCode: '// Безопасно: запрещаем доступ из JS, требуем HTTPS и ограничиваем кросс-сайт отправку\nres.cookie(\'session\', token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: \'lax\'\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь конфигурацию cookie без флагов защиты и сравни её с безопасными заголовками.',
      descriptionEn: 'Test an unprotected cookie configuration and compare it with hardened cookie attributes.'
    },
task: 'Проверь небезопасные атрибуты сессионной cookie (HttpOnly: false; SameSite=None) в уязвимом и защищённом режимах.',
taskEn: 'Test insecure session cookie attributes (HttpOnly: false; SameSite=None) in vulnerable and fixed modes.',
resultExplanation: 'Отсутствие HttpOnly открывает сессию для кражи через XSS, а SameSite=None без Secure позволяет отправлять куку со сторонних сайтов.',
resultExplanationEn: 'Omitting HttpOnly exposes the session token to XSS theft, while SameSite=None without Secure allows cross-site cookie transmission.'
}
]
