import type { VulnerabilityLab } from '../../types'

export const accesscontrolLabs: VulnerabilityLab[] = [
  {
    id: 6,
    slug: 'lab-06',
    title: 'IDOR / BOLA',
    category: 'Access Control',
    difficulty: 'Easy',
    summary: 'Приложение возвращает объект по переданному ID без проверки, принадлежит ли он текущему пользователю.',
    impact: 'Атакующий может перебрать идентификаторы в запросе и прочитать или изменить чужие документы, заказы и персональные данные.',
    mitigation: 'Проверять владельца объекта на сервере при каждом обращении к ресурсу, а не полагаться на скрытие ссылок в интерфейсе.',
    demoInput: 'documentId=1042',
    tags: ['Access Control', 'Основы'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: документ ищется только по ID из параметра запроса\nconst doc = await db.documents.findById(request.params.id)\nreturn doc',
    fixedCode: '// Безопасно: проверяем, что документ принадлежит текущему пользователю\nconst doc = await db.documents.findById(request.params.id)\nif (!doc || doc.ownerId !== session.userId) throw new ForbiddenError()\nreturn doc',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённый обработчик блокирует запрос к чужому объекту.',
      descriptionEn: 'Verify that the hardened handler blocks access to another user’s object.'
    },
    task: 'Попробуй запросить документ с чужим идентификатором в уязвимом и защищённом режимах, чтобы увидеть разницу в проверке прав.',
    taskEn: 'Try requesting a document with another user’s ID in vulnerable and fixed modes to observe the access check difference.',
    resultExplanation: 'Без сверки ownerId с ID текущей сессии сервер отдаёт чужую запись. Проверка владельца перед возвратом данных устраняет уязвимость.',
    resultExplanationEn: 'Without comparing ownerId against the active session ID, the server returns another user’s record. Verifying ownership blocks the leak.'
  },
  {
    id: 7,
    slug: 'lab-07',
    title: 'Broken Access Control',
    category: 'Access Control',
    difficulty: 'Easy',
    summary: 'Административные маршруты или действия закрыты только на уровне интерфейса, но не проверяются на сервере.',
    impact: 'Обычный авторизованный пользователь может напрямую обратиться к закрытому эндпоинту и получить доступ к функциям управления системой.',
    mitigation: 'Применять принцип deny-by-default и проверять роль пользователя через централизованный middleware на каждом защищённом маршруте.',
    demoInput: 'role=user; path=/admin',
    tags: ['Access Control', 'Основы'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: маршрут /admin доступен любому вошедшему пользователю\napp.get(\'/admin/users\', requireAuth, async (req, res) => {\n  return res.json(await db.users.findAll())\n})',
    fixedCode: '// Безопасно: явно проверяем роль администратора на уровне middleware\napp.get(\'/admin/users\', requireAuth, requireRole(\'admin\'), async (req, res) => {\n  return res.json(await db.users.findAll())\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что симулятор отклоняет переход на закрытый маршрут без роли администратора.',
      descriptionEn: 'Verify that the simulator rejects access to a restricted route without an admin role.'
    },
    task: 'Имитируй обращение обычного пользователя (role=user) к административному разделу и сравни поведение до и после добавления проверки роли.',
    taskEn: 'Simulate a regular user (role=user) accessing an admin route and compare behavior before and after adding a role check.',
    resultExplanation: 'Одной проверки факта входа в систему недостаточно: критичные разделы должны проверять уровень привилегий на бэкенде.',
    resultExplanationEn: 'Checking only whether a user is logged in is not enough: sensitive routes must enforce role checks on the backend.'
  },
  {
    id: 8,
    slug: 'lab-08',
    title: 'Privilege Escalation',
    category: 'Access Control',
    difficulty: 'Easy',
    summary: 'Сценарий смены роли или повышения прав не проверяет полномочия инициатора операции.',
    impact: 'Злоумышленник может повысить свою учётную запись с обычного пользователя до администратора и получить полный контроль над приложением.',
    mitigation: 'Запретить изменение ролей через пользовательские эндпоинты и контролировать переходы привилегий на сервере с ведением аудита.',
    demoInput: 'role=user → admin',
    tags: ['Access Control', 'Основы'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: сервер меняет роль пользователя без проверки прав инициатора\napp.post(\'/api/users/:id/role\', requireAuth, async (req, res) => {\n  await db.users.updateRole(req.params.id, req.body.role)\n  res.sendStatus(200)\n})',
    fixedCode: '// Безопасно: менять роли может только администратор и только на допустимые значения\napp.post(\'/api/users/:id/role\', requireAuth, requireRole(\'admin\'), async (req, res) => {\n  if (![\'user\', \'moderator\'].includes(req.body.role)) throw new BadRequestError()\n  await db.users.updateRole(req.params.id, req.body.role)\n  res.sendStatus(200)\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что попытка самовольно повысить роль блокируется в защищённом режиме.',
      descriptionEn: 'Verify that an unauthorized role elevation attempt is blocked in fixed mode.'
    },
    task: 'Проверь сценарий вертикального повышения привилегий (user → admin) и посмотри, как сервер пресекает несанкционированную смену роли.',
    taskEn: 'Test a vertical privilege escalation scenario (user → admin) and observe how the server blocks unauthorized role changes.',
    resultExplanation: 'Если эндпоинт управления правами не проверяет полномочия вызывающего, любой пользователь может выдать себе права администратора.',
    resultExplanationEn: 'If a role-management endpoint fails to verify caller permissions, any user can grant themselves admin privileges.'
  },
  {
    id: 9,
    slug: 'lab-09',
    title: 'Mass Assignment',
    category: 'Access Control',
    difficulty: 'Easy',
    summary: 'Данные из тела запроса напрямую передаются в модель базы данных без фильтрации разрешённых полей.',
    impact: 'Пользователь может добавить в JSON-запрос скрытые поля (например, isAdmin или balance) и перезаписать системные атрибуты профиля.',
    mitigation: 'Явно извлекать только разрешённые поля через DTO или allowlist перед сохранением изменений в базу данных.',
    demoInput: '{"displayName":"Alex","isAdmin":true}',
    tags: ['Access Control', 'Основы'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: весь объект request.body передаётся напрямую в обновление профиля\nawait db.users.update(session.userId, request.body)',
    fixedCode: '// Безопасно: извлекаем только те поля, которые пользователю разрешено менять\nconst { displayName, bio } = validateProfileInput(request.body)\nawait db.users.update(session.userId, { displayName, bio })',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённый обработчик игнорирует или блокирует передачу системного поля isAdmin.',
      descriptionEn: 'Verify that the hardened handler rejects or strips the privileged isAdmin field.'
    },
    task: 'Отправь JSON с дополнительным полем isAdmin: true при обновлении профиля и сравни реакцию уязвимого и исправленного кода.',
    taskEn: 'Send a JSON payload containing an extra isAdmin: true field during profile update and compare vulnerable vs fixed behavior.',
    resultExplanation: 'Автоматический маппинг входного JSON на модель БД позволяет менять служебные флаги. Явный список полей полностью решает проблему.',
    resultExplanationEn: 'Binding raw request JSON directly to a database model lets attackers overwrite internal flags. Explicit field allowlists prevent this.'
  },
  {
    id: 10,
    slug: 'lab-10',
    title: 'API Authorization Flaws',
    category: 'Access Control',
    difficulty: 'Easy',
    summary: 'REST/GraphQL API проверяет авторизацию на чтение, но забывает проверить права на изменение или удаление ресурсов.',
    impact: 'Злоумышленник может вызывать административные или чужие методы API (DELETE, PATCH) и изменять данные других аккаунтов.',
    mitigation: 'Применять единую политику авторизации ко всем HTTP-методам и проверять права на уровне каждого действия в API.',
    demoInput: 'DELETE /api/users/1042',
    tags: ['Access Control', 'Основы'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: метод DELETE проверяет только токен, но не права на удаление\napp.delete(\'/api/users/:id\', verifyJwt, async (req, res) => {\n  await db.users.deleteById(req.params.id)\n  res.sendStatus(204)\n})',
    fixedCode: '// Безопасно: проверяем, что удаляется свой аккаунт или запрос идёт от админа\napp.delete(\'/api/users/:id\', verifyJwt, async (req, res) => {\n  if (req.user.id !== req.params.id && req.user.role !== \'admin\') throw new ForbiddenError()\n  await db.users.deleteById(req.params.id)\n  res.sendStatus(204)\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что API отклоняет вызов привилегированного метода без соответствующих прав.',
      descriptionEn: 'Verify that the API rejects calling a privileged method without proper permissions.'
    },
    task: 'Проверь обращение к чувствительному методу API без прав администратора или владельца ресурса и убедись, что сервер возвращает отказ.',
    taskEn: 'Test calling a sensitive API method without admin or owner permissions and confirm the server denies the request.',
    resultExplanation: 'Проверка прав должна выполняться для каждого HTTP-метода отдельно, иначе защита GET-запросов не спасёт от несанкционированных DELETE/PATCH.',
    resultExplanationEn: 'Authorization must be enforced per HTTP method; protecting GET endpoints does not stop unauthorized DELETE or PATCH calls.'
  }
]

