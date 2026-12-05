
import type { VulnerabilityLab } from '../../types'

export const apiprotocolsLabs: VulnerabilityLab[] = [
  {
    id: 26,
    slug: 'lab-26',
    title: 'JWT Validation Flaws',
    category: 'API & Protocols',
    difficulty: 'Medium',
    summary: 'Сервер декодирует полезную нагрузку JWT без проверки криптографической подписи и разрешённых алгоритмов.',
    impact: 'Злоумышленник может изменить поля в токене (например, подменить role на admin или указать alg: none) и войти от имени другого пользователя.',
    mitigation: 'Всегда проверять подпись на сервере с помощью секрета или публичного ключа, явно ограничивать список алгоритмов (RS256/ES256) и валидировать exp, iss и aud.',
    demoInput: 'alg=none (concept)',
    tags: ['API & Protocols', 'Практика'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: токен только декодируется, подпись и алгоритм не проверяются\nconst claims = jwt.decode(token)\nif (claims.role === \'admin\') allowAdminPanel()',
    fixedCode: '// Безопасно: проверяем подпись, белый список алгоритмов, издателя и срок действия\nconst claims = jwt.verify(token, publicKey, {\n  algorithms: [\'RS256\'],\n  issuer: \'auth.app.local\',\n  audience: \'api.app.local\'\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённый обработчик отклоняет токен с неподтверждённой подписью или недопустимым алгоритмом.',
      descriptionEn: 'Verify that the hardened handler rejects a token with an invalid signature or disallowed algorithm.'
    },
    task: 'Проверь, как система реагирует на поддельный JWT с отключённой подписью (alg=none) в уязвимом и исправленном режимах.',
    taskEn: 'Test how the system handles a forged JWT with no signature (alg=none) in vulnerable and fixed modes.',
    resultExplanation: 'Метод decode() просто читает Base64 без проверки целостности. Только строгая верификация подписи и алгоритма защищает от подмены данных в токене.',
    resultExplanationEn: 'Calling decode() merely parses Base64 without verifying integrity. Strict signature and algorithm validation prevents token tampering.'
  },
  {
    id: 27,
    slug: 'lab-27',
    title: 'OAuth2 / OIDC Flaws',
    category: 'API & Protocols',
    difficulty: 'Medium',
    summary: 'Провайдер авторизации не сверяет redirect_uri со строгим белым списком и не проверяет параметр state.',
    impact: 'Атакующий может перехватить код авторизации (authorization code) через подставной домен или привязать свой аккаунт к сессии жертвы через Login CSRF.',
    mitigation: 'Сверять redirect_uri по точному совпадению строки, обязательно использовать криптостойкий параметр state и применять PKCE для публичных клиентов.',
    demoInput: 'redirect_uri=https://evil.example',
    tags: ['API & Protocols', 'Практика'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: принимаем любой redirect_uri без точной сверки и проверки state\napp.get(\'/oauth/callback\', async (req, res) => {\n  const token = await exchangeCode(req.query.code, req.query.redirect_uri)\n  createSession(res, token)\n})',
    fixedCode: '// Безопасно: проверяем state из сессии и сверяем redirect_uri со строгим списком\napp.get(\'/oauth/callback\', async (req, res) => {\n  if (req.query.state !== req.session.oauthState) throw new ForbiddenError()\n  if (!ALLOWED_REDIRECT_URIS.includes(req.query.redirect_uri)) throw new BadRequestError()\n  const token = await exchangeCode(req.query.code, req.query.redirect_uri)\n  createSession(res, token)\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённый обработчик блокирует запрос при несовпадении redirect_uri или отсутствии state.',
      descriptionEn: 'Verify that the hardened handler blocks the request on redirect_uri mismatch or missing state.'
    },
    task: 'Симулируй передачу стороннего redirect_uri в потоке OAuth2 и сравни поведение до и после добавления строгой валидации.',
    taskEn: 'Simulate passing an untrusted redirect_uri in an OAuth2 flow and compare behavior before and after strict validation.',
    resultExplanation: 'Нестрогая проверка redirect_uri позволяет украсть код авторизации, а отсутствие state открывает путь к CSRF при входе через OAuth.',
    resultExplanationEn: 'Loose redirect_uri checks allow authorization code theft, while missing state validation enables OAuth login CSRF.'
  },
  {
    id: 28,
    slug: 'lab-28',
    title: 'GraphQL Security Issues',
    category: 'API & Protocols',
    difficulty: 'Medium',
    summary: 'GraphQL-эндпоинт позволяет выполнять глубоко вложенные запросы без лимитов стоимости и раскрывает внутренние поля схемы.',
    impact: 'Злоумышленник может выгрузить закрытые поля пользователей или вызвать отказ в обслуживании (DoS) одним циклическим запросом большой глубины.',
    mitigation: 'Ограничивать максимальную глубину и сложность (cost) запросов, отключать introspection в продакшене и проверять права на уровне каждого резолвера.',
    demoInput: '{ user { id email role passwordHash } }',
    tags: ['API & Protocols', 'Практика'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: отсутствуют лимиты глубины, интроспекция открыта, поля не защищены\nconst server = new ApolloServer({\n  typeDefs,\n  resolvers,\n  introspection: true\n})',
    fixedCode: '// Безопасно: ограничиваем глубину запроса, отключаем интроспекцию и проверяем права в резолвере\nconst server = new ApolloServer({\n  typeDefs,\n  resolvers,\n  introspection: false,\n  validationRules: [depthLimit(5)]\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённая конфигурация отклоняет запрос к закрытым полям или с превышением глубины.',
      descriptionEn: 'Verify that the hardened configuration rejects queries for restricted fields or excessive depth.'
    },
    task: 'Проверь обращение к чувствительным полям через GraphQL-запрос и посмотри, как работают ограничения схемы и авторизации.',
    taskEn: 'Test querying sensitive fields via GraphQL and observe how schema restrictions and authorization controls respond.',
    resultExplanation: 'В GraphQL один эндпоинт обслуживает всю схему данных, поэтому без лимитов глубины и проверки прав на поля API легко перегрузить или скомпрометировать.',
    resultExplanationEn: 'Because a single GraphQL endpoint exposes the entire data graph, missing depth limits and field-level auth allow data leaks and DoS.'
  },
  {
    id: 29,
    slug: 'lab-29',
    title: 'WebSocket Security Issues',
    category: 'API & Protocols',
    difficulty: 'Medium',
    summary: 'WebSocket-сервер не проверяет заголовок Origin при рукопожатии и не валидирует права пользователя на входящие события.',
    impact: 'Сторонний сайт может открыть WebSocket-соединение от имени жертвы (CSWSH) или отправить привилегированное событие вроде удаления записей.',
    mitigation: 'Проверять заголовок Origin при установке соединения, аутентифицировать сессию и валидировать права доступа для каждого входящего сообщения.',
    demoInput: 'event: deleteRecord; origin: https://evil.example',
    tags: ['API & Protocols', 'Практика'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: сервер принимает подключение с любого Origin и выполняет события без проверки прав\nwss.on(\'connection\', (ws) => {\n  ws.on(\'message\', (raw) => {\n    const msg = JSON.parse(raw)\n    if (msg.event === \'deleteRecord\') db.records.delete(msg.id)\n  })\n})',
    fixedCode: '// Безопасно: сверяем Origin при handshake и проверяем права сессии на каждое событие\nwss.on(\'connection\', (ws, req) => {\n  if (req.headers.origin !== \'https://app.local\') return ws.close(1008)\n  ws.on(\'message\', async (raw) => {\n    const msg = JSON.parse(raw)\n    if (msg.event === \'deleteRecord\' && req.user.role === \'admin\') {\n      await db.records.delete(msg.id)\n    }\n  })\n})',
    passCondition: {
      type: 'api-authorization',
      description: 'Проверь, что защищённый сокет отклоняет неавторизованное событие или запрос со стороннего Origin.',
      descriptionEn: 'Verify that the hardened socket rejects an unauthorized event or a cross-origin handshake.'
    },
    task: 'Отправь привилегированное WebSocket-событие без прав администратора или со стороннего Origin и сравни реакцию стенда.',
    taskEn: 'Send a privileged WebSocket event without admin rights or from an untrusted Origin and compare the sandbox response.',
    resultExplanation: 'Механизм SOP браузера не блокирует кросс-доменные WebSocket-рукопожатия автоматически, поэтому сервер обязан сам проверять Origin и права на каждое сообщение.',
    resultExplanationEn: 'Browsers do not enforce Same-Origin Policy on WebSocket handshakes, so servers must explicitly validate Origin and per-message permissions.'
  },
  {
    id: 30,
    slug: 'lab-30',
    title: 'HTTP Request Smuggling',
    category: 'API & Protocols',
    difficulty: 'Medium',
    summary: 'Фронтенд-прокси и бэкенд по-разному определяют конец HTTP-запроса при одновременной передаче Content-Length и Transfer-Encoding.',
    impact: 'Злоумышленник может «протащить» скрытый второй запрос в очередь бэкенда, обойти правила доступа прокси или перехватить запросы других пользователей.',
    mitigation: 'Использовать HTTP/2 до бэкенда, отклонять запросы с конфликтующими заголовками framing и поддерживать единую нормализацию парсинга на всех прокси.',
    demoInput: 'Content-Length: 44 + Transfer-Encoding: chunked',
    tags: ['API & Protocols', 'Практика'],
    sandbox: 'api',
    vulnerableCode: '// Небезопасно: сервер принимает неоднозначный запрос с обоими заголовками длины\nif (req.headers[\'transfer-encoding\'] || req.headers[\'content-length\']) {\n  forwardToBackend(req.rawSocket)\n}',
fixedCode: "// Безопасно: отклоняем запросы с одновременным Content-Length и Transfer-Encoding (RFC 9112)\nif (req.headers['transfer-encoding'] && req.headers['content-length']) {\n  return res.status(400).send('Ambiguous framing headers rejected')\n}",
passCondition: {
type: 'api-authorization',
description: 'Проверь, что защищённый парсер отклоняет запрос с конфликтующими заголовками границ тела.',
descriptionEn: 'Verify that the hardened parser rejects a request with conflicting body framing headers.'
},
task: 'Проверь обработку запроса, содержащего одновременно Content-Length и Transfer-Encoding, в уязвимом и исправленном режимах.',
taskEn: 'Test handling of a request containing both Content-Length and Transfer-Encoding in vulnerable and fixed modes.',
resultExplanation: 'Рассинхронизация границ запроса (CL.TE / TE.CL) позволяет внедрить скрытый префикс к следующему HTTP-запросу в общем TCP-соединении.',
resultExplanationEn: 'Request boundary desynchronization (CL.TE / TE.CL) lets an attacker prepend hidden requests to subsequent traffic over shared connections.'
}
]