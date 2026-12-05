import type { VulnerabilityLab } from '../../types'

export const browsersecurityLabs: VulnerabilityLab[] = [
  {
    id: 16,
    slug: 'lab-16',
    title: 'CSRF',
    category: 'Browser Security',
    difficulty: 'Medium',
    summary: 'Браузер автоматически прикрепляет сессионные cookie к кросс-доменному запросу, позволяя стороннему сайту выполнить действие от имени жертвы.',
    impact: 'Если пользователь авторизован на целевом сайте и откроет вредоносную страницу, злоумышленник сможет сменить его почту, пароль или перевести средства без его ведома.',
    mitigation: 'Использовать уникальные CSRF-токены для всех изменяющих состояние запросов, выставлять SameSite=Lax/Strict для cookie и проверять заголовки Origin/Referer.',
    demoInput: 'POST /profile/email',
    tags: ['Browser Security', 'Практика'],
    sandbox: 'csrf',
    vulnerableCode: '// Небезопасно: запрос на смену почты принимается только по сессионной cookie без CSRF-токена\nfetch(\'/profile/email\', { method: \'POST\', credentials: \'include\', body: formData })',
    fixedCode: '// Безопасно: требуем валидный CSRF-токен в заголовке запроса и проверяем его на сервере\nfetch(\'/profile/email\', {\n  method: \'POST\',\n  credentials: \'include\',\n  headers: { \'X-CSRF-Token\': csrfToken },\n  body: formData\n})',
    passCondition: {
      type: 'csrf-blocked',
      description: 'В уязвимом режиме действие отправляется без проверки намерения пользователя; в исправленном режиме защита отклоняет запрос без токена.',
      descriptionEn: 'In vulnerable mode the action is accepted without verifying user intent; fixed mode rejects a request without a CSRF token.'
    },
    task: 'Отправь запрос на изменение данных профиля от имени авторизованного пользователя без CSRF-токена и сравни поведение уязвимого и защищённого стендов.',
    taskEn: 'Send a profile update request on behalf of an authenticated user without a CSRF token and compare vulnerable vs fixed sandbox behavior.',
    resultExplanation: 'Браузер сам подставляет куки при отправке формы со стороннего домена, поэтому сервер обязан проверять наличие секретного CSRF-токена.',
    resultExplanationEn: 'Browsers automatically attach cookies to cross-site requests, so the server must verify a secret CSRF token before changing state.'
  },
  {
    id: 17,
    slug: 'lab-17',
    title: 'CORS Misconfiguration',
    category: 'Browser Security',
    difficulty: 'Medium',
    summary: 'Сервер возвращает заголовок Access-Control-Allow-Origin: * или слепо отражает любой заголовок Origin с разрешением передачи учётных данных.',
    impact: 'Вредоносный сайт может с помощью fetch/XHR отправлять запросы к API от имени жертвы и считывать конфиденциальные ответы сервера.',
    mitigation: 'Сверять заголовок Origin со строгим белым списком доверенных доменов и никогда не сочетать динамический Origin с Access-Control-Allow-Credentials: true без проверки.',
    demoInput: 'Access-Control-Allow-Origin: *',
    tags: ['Browser Security', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сервер разрешает любому стороннему источнику читать ответы API\nresponse.setHeader(\'Access-Control-Allow-Origin\', \'*\')',
    fixedCode: '// Безопасно: разрешаем доступ только доменам из явного белого списка\nif (allowedOrigins.has(request.headers.origin)) {\n  response.setHeader(\'Access-Control-Allow-Origin\', request.headers.origin)\n}',
    passCondition: {
      type: 'manual',
      description: 'Проверь работу открытой политики CORS в симуляторе и сравни её со строгим белым списком источников.',
      descriptionEn: 'Test the permissive CORS policy in the simulator and compare it with a strict origin allowlist.'
    },
    task: 'Проверь заголовок Access-Control-Allow-Origin: * в уязвимом и защищённом режимах, чтобы увидеть, как ограничивается кросс-доменное чтение данных.',
    taskEn: 'Test the Access-Control-Allow-Origin: * header in vulnerable and fixed modes to see how cross-origin data reads are restricted.',
    resultExplanation: 'Заголовок Access-Control-Allow-Origin: * или отражение произвольного Origin снимает защиту Same-Origin Policy для чтения ответов API.',
    resultExplanationEn: 'Returning Access-Control-Allow-Origin: * or reflecting arbitrary origins bypasses Same-Origin Policy protections for API responses.'
  },
  {
    id: 18,
    slug: 'lab-18',
    title: 'Clickjacking',
    category: 'Browser Security',
    difficulty: 'Medium',
    summary: 'Приложение не запрещает встраивание своих страниц в тег <iframe> на сторонних доменах.',
    impact: 'Злоумышленник может наложить прозрачный фрейм с критичной кнопкой (удаление аккаунта, подтверждение перевода) поверх безобидной страницы и обманом заставить пользователя кликнуть по ней.',
    mitigation: 'Передавать в ответах сервера заголовок Content-Security-Policy: frame-ancestors \'none\' (или \'self\') и дублировать его заголовком X-Frame-Options: DENY.',
    demoInput: 'iframe overlay',
    tags: ['Browser Security', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: отсутствуют заголовки запрета встраивания страницы во фрейм\n// Любой внешний сайт может загрузить эту страницу внутри <iframe>',
    fixedCode: '// Безопасно: запрещаем встраивание страницы во фреймы на уровне CSP и X-Frame-Options\nresponse.setHeader(\'Content-Security-Policy\', "frame-ancestors \'none\'")\nresponse.setHeader(\'X-Frame-Options\', \'DENY\')',
    passCondition: {
      type: 'manual',
      description: 'Проверь поведение страницы без защиты от встраивания во фрейм и после добавления директивы frame-ancestors.',
      descriptionEn: 'Test page behavior without framing protection and after adding the frame-ancestors directive.'
    },
    task: 'Симулируй попытку встраивания чувствительной страницы в сторонний iframe (iframe overlay) в уязвимом и защищённом режимах.',
    taskEn: 'Simulate embedding a sensitive page inside a third-party iframe (iframe overlay) in vulnerable and fixed modes.',
    resultExplanation: 'Без директивы CSP frame-ancestors браузер позволяет сторонним сайтам скрыто встраивать интерфейс приложения и перехватывать клики пользователя.',
    resultExplanationEn: 'Without the CSP frame-ancestors directive, browsers allow untrusted sites to embed your UI invisibly and hijack user clicks.'
  },
  {
    id: 19,
    slug: 'lab-19',
    title: 'CSP Misconfiguration',
    category: 'Browser Security',
    difficulty: 'Medium',
    summary: 'Политика Content Security Policy содержит небезопасные директивы вроде \'unsafe-inline\' или слишком широкие источники скриптов.',
    impact: 'Даже при наличии базовой CSP злоумышленник сможет выполнить внедрённый JavaScript-код при обнаружении XSS-уязвимости.',
    mitigation: 'Исключить \'unsafe-inline\' и \'unsafe-eval\', использовать криптографический nonce или хеши для легитимных скриптов и явно ограничивать домены загрузки ресурсов.',
    demoInput: "script-src 'unsafe-inline'",
    tags: ['Browser Security', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: директива unsafe-inline разрешает выполнение любых встроенных скриптов\nresponse.setHeader(\'Content-Security-Policy\', "script-src \'unsafe-inline\'")',
    fixedCode: '// Безопасно: запрещаем inline-скрипты без уникального одноразового nonce\nresponse.setHeader(\'Content-Security-Policy\', "default-src \'self\'; script-src \'self\' \'nonce-<random>\'")',
    passCondition: {
      type: 'manual',
      description: 'Проверь слабую политику с unsafe-inline и убедись, что строгая политика с nonce блокирует посторонние скрипты.',
      descriptionEn: 'Test the weak unsafe-inline policy and verify that a strict nonce-based CSP blocks unauthorized scripts.'
    },
    task: 'Проверь конфигурацию заголовка CSP с директивой script-src \'unsafe-inline\' и сравни её со строгой политикой на основе nonce.',
    taskEn: 'Test a CSP header configuration containing script-src \'unsafe-inline\' and compare it with a strict nonce-based policy.',
    resultExplanation: 'Наличие \'unsafe-inline\' в script-src сводит на нет защиту CSP от XSS, так как браузер разрешает запуск любого встроенного в HTML кода.',
    resultExplanationEn: 'Including \'unsafe-inline\' in script-src neutralizes XSS protection because the browser executes any inline script injected into HTML.'
  },
  {
    id: 20,
    slug: 'lab-20',
    title: 'Open Redirect',
    category: 'Browser Security',
    difficulty: 'Medium',
    summary: 'Приложение выполняет HTTP-редирект на адрес из пользовательского параметра (например, ?next=...) без проверки домена.',
    impact: 'Злоумышленник может распространять ссылки на легитимном домене, которые автоматически перенаправляют жертву на фишинговый сайт для кражи паролей.',
    mitigation: 'Разрешать перенаправление только по относительным путям внутри приложения (начинающимся с одиночного /) либо сверять URL со строгим белым списком.',
    demoInput: 'next=https://evil.example',
    tags: ['Browser Security', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сервер перенаправляет пользователя на любой адрес из параметра next\nreturn response.redirect(request.query.next)',
    fixedCode: '// Безопасно: разрешаем только локальные относительные пути внутри текущего сайта\nconst next = String(request.query.next || \'/\')\nif (!next.startsWith(\'/\') || next.startsWith(\'//\')) throw new BadRequestError()\nreturn response.redirect(next)',
    passCondition: {
      type: 'manual',
      description: 'Проверь передачу внешнего URL в параметре редиректа и убедись, что защищённый обработчик его отклоняет.',
      descriptionEn: 'Test passing an external URL in the redirect parameter and verify that the hardened handler rejects it.'
    },
    task: 'Передай внешний домен в параметр переадресации (next=https://evil.example) в уязвимом и защищённом режимах.',
taskEn: 'Pass an external domain into the redirect parameter (next=https://evil.example) in vulnerable and fixed modes.',
resultExplanation: 'Проверка пути должна запрещать не только http/https, но и протокол-относительные ссылки вида //evil.com, которые браузер трактует как внешний переход.',
resultExplanationEn: 'Redirect validation must block not only http/https URLs, but also protocol-relative paths like //evil.com that browsers treat as external hosts.'
}
]
