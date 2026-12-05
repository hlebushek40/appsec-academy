import type { VulnerabilityLab } from '../../types'

export const businesslogicLabs: VulnerabilityLab[] = [
  {
    id: 31,
    slug: 'lab-31',
    title: 'Business Logic Flaws',
    category: 'Business Logic',
    difficulty: 'Medium',
    summary: 'Приложение проверяет существование промокода, но не отслеживает, был ли он уже применён к текущему заказу или аккаунту.',
    impact: 'Пользователь может применить один и тот же одноразовый купон несколько раз подряд и снизить стоимость заказа до нуля.',
    mitigation: 'Фиксировать факт использования промокода в рамках транзакции оформления заказа и проверять бизнес-инварианты на сервере.',
    demoInput: 'coupon used twice (SAVE50)',
    tags: ['Business Logic', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: проверяем только валидность купона, не учитывая повторное применение в корзине\napp.post(\'/api/cart/coupon\', async (req, res) => {\n  const coupon = await db.coupons.findByCode(req.body.code)\n  if (coupon) cart.total -= coupon.discount\n})',
    fixedCode: '// Безопасно: проверяем, не применён ли купон ранее, и пересчитываем итог от базовой цены\napp.post(\'/api/cart/coupon\', async (req, res) => {\n  if (cart.appliedCoupons.includes(req.body.code)) throw new BadRequestError(\'Coupon already applied\')\n  const coupon = await db.coupons.findActiveByCode(req.body.code)\n  cart.appliedCoupons.push(coupon.code)\n  cart.total = Math.max(0, cart.baseTotal - coupon.discount)\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь повторное применение промокода в симуляторе и сравни с защитой бизнес-правила.',
      descriptionEn: 'Test applying a single-use coupon twice in the simulator and compare with invariant enforcement.'
    },
    task: 'Симулируй повторную отправку одноразового промокода (coupon used twice) в уязвимом и защищённом режимах.',
    taskEn: 'Simulate submitting a single-use coupon twice (coupon used twice) in vulnerable and fixed modes.',
    resultExplanation: 'Ошибки бизнес-логики не выглядят как синтаксические инъекции: запрос технически валиден, но нарушает правила предметной области.',
    resultExplanationEn: 'Business logic flaws use valid requests that violate domain rules when state transitions are not enforced server-side.'
  },
  {
    id: 32,
    slug: 'lab-32',
    title: 'Price Manipulation',
    category: 'Business Logic',
    difficulty: 'Medium',
    summary: 'Сервер принимает итоговую цену товара или сумму заказа напрямую из тела POST-запроса от клиента.',
    impact: 'Злоумышленник может перехватить запрос при оформлении заказа, изменить price=10000 на price=1 (или отрицательное число) и оплатить покупку за копейки.',
    mitigation: 'Никогда не доверять ценам и скидкам с фронтенда; брать актуальную стоимость товаров только из базы данных на сервере.',
    demoInput: 'price=1 (negative/tampered)',
    tags: ['Business Logic', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сервер списывает сумму, переданную клиентом в теле запроса\napp.post(\'/api/checkout\', async (req, res) => {\n  const amount = Number(req.body.price)\n  await paymentGateway.charge(req.user.id, amount)\n})',
    fixedCode: '// Безопасно: сервер сам получает цены товаров из каталога БД и проверяет количество\napp.post(\'/api/checkout\', async (req, res) => {\n  const total = await calculateCartTotalFromDb(req.body.items)\n  if (total <= 0) throw new BadRequestError(\'Invalid order amount\')\n  await paymentGateway.charge(req.user.id, total)\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь подмену стоимости заказа в запросе и убедись, что защищённый код пересчитывает сумму на сервере.',
      descriptionEn: 'Test tampering with the order price in the request and verify that the hardened handler recalculates it server-side.'
    },
    task: 'Передай заниженную цену товара (price=1) в параметрах оформления заказа в уязвимом и защищённом режимах.',
    taskEn: 'Submit a tampered item price (price=1) during checkout in vulnerable and fixed modes.',
    resultExplanation: 'Любые финансовые расчёты должны выполняться исключительно на бэкенде на основе доверенных записей каталога.',
    resultExplanationEn: 'All financial calculations must happen strictly on the backend using trusted catalog records.'
  },
  {
    id: 33,
    slug: 'lab-33',
    title: 'Race Conditions',
    category: 'Business Logic',
    difficulty: 'Medium',
    summary: 'Проверка достаточности баланса и его списание выполняются двумя раздельными запросами без блокировки записи (TOCTOU).',
    impact: 'При отправке нескольких параллельных запросов (например, на вывод средств или активацию бонуса) все потоки успевают пройти проверку баланса до его уменьшения.',
    mitigation: 'Использовать транзакции базы данных с блокировкой строк (SELECT ... FOR UPDATE) или атомарные условные обновления (UPDATE ... WHERE balance >= amount).',
    demoInput: 'parallel balance check + update',
    tags: ['Business Logic', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: между проверкой баланса и списанием есть окно для параллельных запросов\nconst user = await db.users.findById(userId)\nif (user.balance >= amount) {\n  await db.users.updateBalance(userId, user.balance - amount)\n}',
    fixedCode: '// Безопасно: атомарное списание с проверкой условия прямо на уровне базы данных\nconst updated = await db.query(\n  \'UPDATE users SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance\',\n  [amount, userId]\n)\nif (updated.rowCount === 0) throw new ConflictError(\'Insufficient funds\')',
    passCondition: {
      type: 'manual',
      description: 'Проверь сценарий параллельного списания баланса и сравни его с атомарным обновлением в БД.',
      descriptionEn: 'Test a concurrent balance withdrawal scenario and compare it with atomic database updates.'
    },
    task: 'Симулируй гонку параллельных запросов при проверке и обновлении баланса (parallel balance check + update) в обоих режимах.',
    taskEn: 'Simulate concurrent requests during balance check and update (parallel balance check + update) in both modes.',
    resultExplanation: 'Уязвимость состояния гонки (Time-of-Check to Time-of-Use) устраняется только атомарными операциями или пессимистическими блокировками в БД.',
    resultExplanationEn: 'Time-of-Check to Time-of-Use race conditions require atomic database operations or row-level locks to prevent double spending.'
  },
  {
    id: 34,
    slug: 'lab-34',
    title: 'Replay Attacks',
    category: 'Business Logic',
    difficulty: 'Medium',
    summary: 'Запрос на перевод или подтверждение операции не содержит одноразового nonce и временной метки (timestamp).',
    impact: 'Перехваченный валидный запрос (например, через прокси или логи) может быть отправлен повторно, вызывая повторное выполнение действия.',
    mitigation: 'Включать в запрос временную метку с коротким окном жизни и уникальный одноразовый nonce, сохраняя использованные значения в кэше (Redis).',
    demoInput: 'requestId reused (replay)',
    tags: ['Business Logic', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сервер выполняет подписанный запрос без проверки повторного использования\napp.post(\'/api/transfer\', verifySignature, async (req, res) => {\n  await executeTransfer(req.body)\n  res.sendStatus(200)\n})',
    fixedCode: '// Безопасно: проверяем свежесть timestamp и отклоняем уже использованный nonce\napp.post(\'/api/transfer\', verifySignature, async (req, res) => {\n  if (Math.abs(Date.now() - req.body.timestamp) > 60_000) throw new BadRequestError(\'Expired\')\n  const isNew = await redis.set(`nonce:${req.body.nonce}`, \'1\', { NX: true, EX: 120 })\n  if (!isNew) throw new ConflictError(\'Replay detected\')\n  await executeTransfer(req.body)\n})',
    passCondition: {
      type: 'manual',
      description: 'Проверь повторную отправку ранее перехваченного запроса и убедись, что контроль nonce её блокирует.',
      descriptionEn: 'Test replaying a previously captured request and verify that nonce tracking blocks it.'
    },
    task: 'Отправь повторно запрос с уже использованным идентификатором (requestId reused) в уязвимом и защищённом режимах.',
    taskEn: 'Resubmit a request with a reused identifier (requestId reused) in vulnerable and fixed modes.',
    resultExplanation: 'Даже зашифрованный или подписанный запрос можно воспроизвести повторно, если сервер не отслеживает уникальность nonce и окно времени.',
    resultExplanationEn: 'Even signed requests can be replayed unless the server enforces timestamp windows and single-use nonces.'
  },
  {
    id: 35,
    slug: 'lab-35',
    title: 'Missing Idempotency',
    category: 'Business Logic',
    difficulty: 'Medium',
    summary: 'Платёжный или создающий ресурс POST-запрос не поддерживает заголовок Idempotency-Key при сетевых сбоях и ретраях.',
    impact: 'При повторной отправке запроса (из-за плохой связи или двойного клика) система создаёт дублирующие транзакции и списывает деньги дважды.',
    mitigation: 'Требовать уникальный заголовок Idempotency-Key для критичных операций и возвращать сохранённый результат при повторном запросе с тем же ключом.',
    demoInput: 'POST /payments repeated (no Idempotency-Key)',
    tags: ['Business Logic', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: каждый повтор POST /payments создаёт новое списание средств\napp.post(\'/api/payments\', async (req, res) => {\n  const tx = await billing.chargeUser(req.user.id, req.body.amount)\n  res.json(tx)\n})',
    fixedCode: "// Безопасно: проверяем Idempotency-Key и возвращаем кэшированный ответ при повторе\napp.post('/api/payments', async (req, res) => {\n  const key = req.headers['idempotency-key']\n  if (!key) throw new BadRequestError('Idempotency-Key required')\n  const cached = await idempotencyStore.get(key)\n  if (cached) return res.json(cached)\n  const tx = await billing.chargeUser(req.user.id, req.body.amount)\n  await idempotencyStore.save(key, tx)\n  res.json(tx)\n})",
passCondition: {
type: 'manual',
description: 'Проверь повторную отправку платёжного запроса без ключа идемпотентности и сравни с защищённым вариантом.',
descriptionEn: 'Test repeating a payment request without an idempotency key and compare with the guarded handler.'
},
task: 'Симулируй повторную отправку запроса оплаты (POST /payments repeated) в уязвимом и защищённом режимах.',
taskEn: 'Simulate repeating a payment request (POST /payments repeated) in vulnerable and fixed modes.',
resultExplanation: 'Ключ идемпотентности гарантирует, что при сетевых повторах критическая операция выполнится ровно один раз.',
resultExplanationEn: 'An idempotency key guarantees that retrying a network request executes the critical side effect at most once.'
}
]
