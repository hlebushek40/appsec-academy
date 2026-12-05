import type { VulnerabilityLab } from '../../types'

export const filesrequestsLabs: VulnerabilityLab[] = [
  {
    id: 21,
    slug: 'lab-21',
    title: 'Path Traversal',
    category: 'Files & Requests',
    difficulty: 'Medium',
    summary: 'Имя файла из пользовательского запроса напрямую конкатенируется с базовым путём без нормализации последовательностей ../.',
    impact: 'Злоумышленник может выйти за пределы публичной папки и прочитать конфигурационные файлы, исходный код или ключи сервера.',
    mitigation: 'Нормализовать итоговый путь через path.resolve и проверять, что он начинается с разрешённой корневой директории.',
    demoInput: '../../private.txt',
    tags: ['Files & Requests', 'Практика'],
    sandbox: 'filesystem',
    vulnerableCode: '// Небезопасно: пользовательский ввод склеивается с путём без проверки выхода за пределы папки\nreturn fs.readFile(path.join(baseDir, request.query.file))',
    fixedCode: '// Безопасно: нормализуем путь и проверяем, что он остаётся внутри разрешённой директории\nconst file = path.resolve(baseDir, String(request.query.file))\nif (!file.startsWith(baseDir + path.sep)) throw new ForbiddenError()\nreturn fs.readFile(file)',
    passCondition: {
      type: 'path-blocked',
      description: 'Проверь, что попытка выйти за пределы корневой директории блокируется в защищённом режиме.',
      descriptionEn: 'Verify that an attempt to traverse outside the root directory is blocked in fixed mode.'
    },
    task: 'Попробуй запросить файл за пределами рабочей папки с помощью последовательности ../../ и сравни реакцию уязвимого и защищённого обработчиков.',
    taskEn: 'Try requesting a file outside the working folder using ../../ sequences and compare vulnerable vs fixed behavior.',
    resultExplanation: 'Без проверки итогового пути после разрешения ../ сервер открывает произвольные файлы на диске, доступные процессу приложения.',
    resultExplanationEn: 'Without verifying the resolved path, ../ sequences allow reading arbitrary files accessible to the application process.'
  },
  {
    id: 22,
    slug: 'lab-22',
    title: 'Unrestricted File Upload',
    category: 'Files & Requests',
    difficulty: 'Medium',
    summary: 'Форма загрузки сохраняет файлы на диск с оригинальным именем и расширением без проверки содержимого и типа файла.',
    impact: 'Атакующий может загрузить исполняемый скрипт (например, .php или .html с JS) в публичную директорию и выполнить код на сервере или в браузере.',
    mitigation: 'Проверять реальный тип файла по сигнатуре (magic bytes), ограничивать допустимые расширения, генерировать случайное имя (UUID) и хранить файлы вне web root.',
    demoInput: 'shell.php (image/jpeg)',
    tags: ['Files & Requests', 'Практика'],
    sandbox: 'filesystem',
    vulnerableCode: '// Небезопасно: сохраняем файл с оригинальным именем клиента прямо в публичную папку\nconst dest = path.join(\'public/uploads\', req.file.originalname)\nawait fs.writeFile(dest, req.file.buffer)',
    fixedCode: '// Безопасно: проверяем расширение и сигнатуру, задаём случайное имя и сохраняем вне web root\nif (![\'.png\', \'.jpg\'].includes(ext) || !isValidImageMagicBytes(req.file.buffer)) throw new BadRequestError()\nconst safePath = path.join(PRIVATE_STORAGE_DIR, `${crypto.randomUUID()}${ext}`)\nawait fs.writeFile(safePath, req.file.buffer)',
    passCondition: {
      type: 'path-blocked',
      description: 'Проверь, что загрузка файла с опасным расширением или путём отклоняется защищённым обработчиком.',
      descriptionEn: 'Verify that uploading a file with a dangerous extension or path is rejected by the hardened handler.'
    },
    task: 'Проверь загрузку файла с поддельным типом или опасным расширением в уязвимом и защищённом режимах.',
    taskEn: 'Test uploading a file with a spoofed type or dangerous extension in vulnerable and fixed modes.',
    resultExplanation: 'Заголовок Content-Type легко подделать, поэтому сервер обязан проверять содержимое файла, менять его имя и не отдавать загрузки напрямую как исполняемый код.',
    resultExplanationEn: 'Content-Type headers are trivially spoofed, so servers must inspect file contents, randomize filenames, and store uploads outside web root.'
  },
  {
    id: 23,
    slug: 'lab-23',
    title: 'SSRF',
    category: 'Files & Requests',
    difficulty: 'Medium',
    summary: 'Сервер выполняет HTTP-запрос по URL, переданному пользователем, без фильтрации внутренних сетевых адресов и схем протоколов.',
    impact: 'Злоумышленник может обращаться от имени сервера к внутренним сервисам (127.0.0.1, локальной сети) или облачным метаданным (169.254.169.254).',
    mitigation: 'Использовать белый список разрешённых доменов, разрешать только HTTP/HTTPS, резолвить DNS и блокировать все приватные и loopback IP-диапазоны.',
    demoInput: 'http://127.0.0',
    tags: ['Files & Requests', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: сервер загружает произвольный URL без проверки адреса назначения\napp.post(\'/api/fetch-preview\', async (req, res) => {\n  const response = await fetch(req.body.url)\n  res.send(await response.text())\n})',
    fixedCode: '// Безопасно: разрешаем только HTTPS и проверяем, что IP-адрес не относится к внутренней сети\nconst parsed = new URL(req.body.url)\nif (parsed.protocol !== \'https:\' || await isPrivateOrLoopbackHost(parsed.hostname)) {\n  throw new ForbiddenError(\'Target host is not allowed\')\n}\nconst response = await fetch(parsed.toString(), { redirect: \'error\' })',
    passCondition: {
      type: 'manual',
      description: 'Проверь обращение к внутреннему loopback-адресу в симуляторе и сравни с фильтрацией IP-диапазонов.',
      descriptionEn: 'Test a request to an internal loopback address in the simulator and compare it with IP range filtering.'
    },
    task: 'Передай внутренний адрес (http://127.0.0) в параметре запроса и сравни поведение уязвимого и защищённого режимов.',
    taskEn: 'Pass an internal address (http://127.0.0) in the request parameter and compare vulnerable vs fixed behavior.',
    resultExplanation: 'При SSRF сервер выступает прокси для атакующего внутри защищённого периметра, поэтому защита должна блокировать приватные сети и небезопасные редиректы.',
    resultExplanationEn: 'SSRF turns the server into an internal proxy for the attacker, requiring strict blocking of private IP ranges and untrusted redirects.'
  },
  {
    id: 24,
    slug: 'lab-24',
    title: 'XXE',
    category: 'Files & Requests',
    difficulty: 'Medium',
    summary: 'XML-парсер настроен с поддержкой внешних сущностей (External Entities) и обработки DTD-определений.',
    impact: 'Злоумышленник может внедрить в XML конструкцию DOCTYPE/ENTITY и прочитать локальные файлы сервера или инициировать SSRF-запросы.',
    mitigation: 'Полностью отключать обработку DTD и внешних сущностей (disallow-doctype-decl / noent: false) в конфигурации XML-парсера.',
    demoInput: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><user>&xxe;</user>',
    tags: ['Files & Requests', 'Практика'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: парсер разрешает раскрытие внешних XML-сущностей (noent: true)\nconst doc = libxmljs.parseXml(request.body.xml, { noent: true, dtdload: true })',
    fixedCode: '// Безопасно: отключаем загрузку DTD и раскрытие внешних сущностей в XML-парсере\nconst doc = libxmljs.parseXml(request.body.xml, { noent: false, dtdload: false, nonet: true })',
    passCondition: {
      type: 'manual',
      description: 'Проверь обработку XML с объявлением внешней сущности ENTITY и сравни с безопасной настройкой парсера.',
      descriptionEn: 'Test parsing XML with an external ENTITY declaration and compare it with hardened parser settings.'
    },
    task: 'Отправь XML-документ с внешней сущностью SYSTEM "file://..." в уязвимом и защищённом режимах.',
    taskEn: 'Submit an XML payload containing an external SYSTEM "file://..." entity in vulnerable and fixed modes.',
    resultExplanation: 'Многие XML-парсеры по умолчанию разрешают DTD, что позволяет подставлять содержимое локальных файлов прямо в тело разобранного документа.',
    resultExplanationEn: 'Many XML parsers enable DTD processing by default, letting attackers inject local file contents directly into parsed XML nodes.'
  },
  {
    id: 25,
    slug: 'lab-25',
    title: 'LFI / RFI',
    category: 'Files & Requests',
    difficulty: 'Medium',
    summary: 'Сервер динамически подключает шаблон или модуль на основе имени файла, переданного в параметре запроса.',
    impact: 'Атакующий может подключить локальный файл с чувствительными данными (LFI) или удалённый вредоносный скрипт (RFI), что ведёт к утечке данных или RCE.',
    mitigation: 'Никогда не передавать пользовательский ввод в функции подключения файлов; использовать строгий словарь (map/allowlist) разрешённых шаблонов по ключу.',
    demoInput: 'page=../../config/secrets',
    tags: ['Files & Requests', 'Практика'],
    sandbox: 'filesystem',
    vulnerableCode: '// Небезопасно: имя подключаемого шаблона берётся напрямую из query-параметра\nconst templatePath = `./views/${req.query.page}.ejs`\nres.render(templatePath)',
    fixedCode: '// Безопасно: выбираем шаблон только из фиксированного словаря разрешённых страниц\nconst VIEWS: Record<string, string> = { home: \'views/home.ejs\', about: \'views/about.ejs\' }\nconst safeView = VIEWS[String(req.query.page)]\nif (!safeView) throw new NotFoundError()\nres.render(safeView)',
    passCondition: {
      type: 'path-blocked',
      description: 'Проверь, что попытка подставить произвольный путь к шаблону отклоняется защищённым обработчиком.',
      descriptionEn: 'Verify that attempting to pass an arbitrary template path is rejected by the hardened handler.'
    },
    task: 'Проверь подстановку относительного пути в параметр выбора страницы (page=../../config/secrets) в уязвимом и защищённом режимах.',
taskEn: 'Test supplying a relative path in the page selection parameter (page=../../config/secrets) in vulnerable and fixed modes.',
resultExplanation: 'Динамическое подключение файлов по строке из запроса легко обходится через ../; единственный надёжный способ защиты — белый список идентификаторов.',
resultExplanationEn: 'Dynamic file inclusion from user strings is easily bypassed with ../ sequences; mapping fixed keys to approved files prevents inclusion flaws.'
}
]
