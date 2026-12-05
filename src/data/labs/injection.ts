import type { VulnerabilityLab } from '../../types'

export const injectionLabs: VulnerabilityLab[] = [
  {
    id: 1,
    slug: 'lab-01',
    title: 'XSS (Reflected, Stored, DOM-based)',
    category: 'Injection',
    difficulty: 'Easy',
    summary: 'Пользовательский ввод вставляется в HTML-страницу или DOM без экранирования и выполняется браузером как JavaScript.',
    impact: 'Злоумышленник может выполнить произвольный JS-код в сессии жертвы: украсть токены из хранилища, подменить интерфейс или отправить запросы от имени пользователя.',
    mitigation: 'Выводить данные через безопасные DOM API (textContent вместо innerHTML), применять контекстное экранирование и настраивать строгую CSP.',
    demoInput: 'hello <script>alert(1)</script>',
    tags: ['Injection', 'Основы'],
    sandbox: 'xss',
    vulnerableCode: '// Небезопасно: пользовательская строка интерпретируется браузером как HTML-разметка\npreview.innerHTML = userInput',
    fixedCode: '// Безопасно: ввод вставляется как обычный текст без парсинга тегов\npreview.textContent = userInput',
    passCondition: {
      type: 'xss-executed',
      description: 'Выполни тест в изолированном iframe и сравни уязвимый и исправленный режимы.',
      descriptionEn: 'Run the test in the isolated iframe and compare vulnerable and fixed modes.'
    },
    task: 'Вставь HTML-тег с обработчиком события или скриптом в поле предпросмотра и сравни поведение уязвимого и защищённого режимов.',
    taskEn: 'Inject an HTML tag with an event handler or script into the preview field and compare vulnerable vs fixed modes.',
    resultExplanation: 'При записи в innerHTML браузер парсит HTML-теги и запускает встроенный код. Использование textContent экранирует спецсимволы автоматически.',
    resultExplanationEn: 'Assigning to innerHTML parses HTML tags and executes inline code. Using textContent automatically escapes special characters.'
  },
  {
    id: 2,
    slug: 'lab-02',
    title: 'SQL Injection',
    category: 'Injection',
    difficulty: 'Easy',
    summary: 'Пользовательские данные склеиваются со строкой SQL-запроса напрямую, позволяя изменить структуру самой команды БД.',
    impact: 'Атакующий может обойти проверку авторизации, выгрузить содержимое всей базы данных, изменить записи или удалить таблицы.',
    mitigation: 'Использовать параметризованные запросы (prepared statements) или ORM с привязкой параметров и ограничивать права учётной записи БД.',
    demoInput: "' OR '1'='1",
    tags: ['Injection', 'Основы'],
    sandbox: 'sqli',
    vulnerableCode: '// Небезопасно: конкатенация строки позволяет изменить логику условия WHERE\nconst sql = "SELECT * FROM users WHERE name = \'" + username + "\'"\nconst result = await db.query(sql)',
    fixedCode: '// Безопасно: параметр передаётся отдельно от структуры SQL-запроса\nconst result = await db.query(\'SELECT * FROM users WHERE name = ?\', [username])',
    passCondition: {
      type: 'sqli-blocked',
      description: 'Покажи, что тестовый обход проходит только в уязвимом режиме и отклоняется в исправленном.',
      descriptionEn: 'Show that the test bypass works only in vulnerable mode and is rejected in fixed mode.'
    },
    task: 'Передай SQL-пейлоад для изменения условия выборки и сравни результат выполнения в уязвимом и защищённом режимах.',
    taskEn: 'Submit an SQL payload to alter the query condition and compare execution in vulnerable vs fixed modes.',
    resultExplanation: 'Параметризованный запрос компилирует SQL-шаблон заранее, поэтому кавычки и операторы внутри параметра воспринимаются только как данные.',
    resultExplanationEn: 'Parameterized queries pre-compile the SQL structure so quotes and operators inside parameters are treated strictly as literal values.'
  },
  {
    id: 3,
    slug: 'lab-03',
    title: 'NoSQL Injection',
    category: 'Injection',
    difficulty: 'Easy',
    summary: 'JSON-тело запроса передаётся в фильтр NoSQL-базы (например, MongoDB) без проверки типов, позволяя подставить объекты с операторами вроде $ne или $gt.',
    impact: 'Злоумышленник может обойти вход по паролю, передав {"password": {"$ne": null}}, или извлечь чувствительные поля посимвольным перебором через $regex.',
    mitigation: 'Валидировать схему и примитивные типы входных данных (проверять, что пароль и логин — строки, а не объекты) и санитизировать ключи с символом $.',
    demoInput: '{"$ne": null}',
    tags: ['Injection', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: req.body.password может оказаться объектом { "$ne": null } вместо строки\nconst user = await db.users.findOne({\n  email: req.body.email,\n  password: req.body.password\n})',
    fixedCode: '// Безопасно: явно приводим значения к строке и валидируем схему запроса до обращения к БД\nif (typeof req.body.email !== \'string\' || typeof req.body.password !== \'string\') throw new BadRequestError()\nconst user = await db.users.findOne({ email: req.body.email })',
    passCondition: {
      type: 'manual',
      description: 'Проверь подстановку оператора NoSQL-запроса в уязвимом и защищённом режимах.',
      descriptionEn: 'Test injecting a NoSQL query operator in vulnerable and fixed modes.'
    },
    task: 'Передай объект с оператором сравнения ({"$ne": null}) вместо строкового значения и сравни реакцию уязвимого и исправленного кода.',
    taskEn: 'Pass a comparison operator object ({"$ne": null}) instead of a string value and compare vulnerable vs fixed behavior.',
    resultExplanation: 'Когда парсер JSON принимает вложенный объект вместо строки, драйвер MongoDB воспринимает ключи вида $ne как операторы фильтрации.',
    resultExplanationEn: 'When a JSON body supplies a nested object instead of a string, MongoDB drivers interpret keys like $ne as query operators.'
  },
  {
    id: 4,
    slug: 'lab-04',
    title: 'Command Injection',
    category: 'Injection',
    difficulty: 'Easy',
    summary: 'Пользовательский ввод подставляется в строку системной оболочки (sh/bash/cmd) через exec без экранирования разделителей команд.',
    impact: 'С помощью символов ;, &&, | или $() атакующий может выполнить произвольные команды операционной системы с правами веб-сервера (RCE).',
    mitigation: 'Не использовать вызовы через shell (exec); передавать аргументы массивом через execFile/spawn и проверять ввод по строгому белому списку.',
    demoInput: 'report.txt; id',
    tags: ['Injection', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: строка передаётся в системный shell, где ; или && запускают вторую команду\nexec(`cat /var/reports/${req.query.file}`, (err, stdout) => res.send(stdout))',
    fixedCode: '// Безопасно: валидируем имя файла по regex и вызываем execFile без запуска shell\nif (!/^[a-zA-Z0-9_.-]+$/.test(file)) throw new BadRequestError()\nexecFile(\'/bin/cat\', [path.join(\'/var/reports\', file)], { shell: false }, cb)',
    passCondition: {
      type: 'manual',
      description: 'Проверь передачу разделителя команд операционной системы в уязвимом и защищённом режимах.',
      descriptionEn: 'Test passing an OS command separator in vulnerable and fixed modes.'
    },
    task: 'Передай имя файла с разделителем команд (report.txt; id) в уязвимом и защищённом режимах, чтобы увидеть блокировку shell-инъекции.',
    taskEn: 'Submit a filename containing a command separator (report.txt; id) in vulnerable and fixed modes to observe shell injection blocking.',
    resultExplanation: 'Функция execFile с отключённым shell передаёт аргументы напрямую в системный вызов процесса, поэтому метасимволы вроде ; не интерпретируются.',
    resultExplanationEn: 'Using execFile without a shell passes arguments directly to the process syscall, preventing metacharacters like ; from chaining commands.'
  },
  {
    id: 5,
    slug: 'lab-05',
    title: 'Server-Side Template Injection (SSTI)',
    category: 'Injection',
    difficulty: 'Easy',
    summary: 'Пользовательская строка динамически подставляется прямо в текст серверного шаблона перед его компиляцией.',
    impact: 'Шаблонизатор вычисляет выражения внутри {{ ... }} или <%= ... %> на сервере, что позволяет читать конфигурацию и выполнять произвольный код (RCE).',
    mitigation: 'Никогда не склеивать пользовательский ввод с кодом шаблона; передавать данные исключительно через безопасный контекст переменных.',
    demoInput: '{{ 7 * 7 }}',
    tags: ['Injection', 'Основы'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: ввод пользователя вклеивается в сам шаблон до его рендеринга\nconst html = ejs.render(`<h1>Привет, ${req.query.name}!</h1>`)',
    fixedCode: '// Безопасно: шаблон фиксирован, а пользовательский ввод передаётся как переменная контекста\nconst html = ejs.render(\'<h1>Привет, <%= name %>!</h1>\', { name: req.query.name })',
    passCondition: {
      type: 'manual',
      description: 'Проверь вычисление выражения шаблонизатора {{ 7 * 7 }} в уязвимом и защищённом режимах.',
      descriptionEn: 'Test template expression evaluation {{ 7 * 7 }} in vulnerable and fixed modes.'
    },
    task: 'Передай выражение шаблонизатора ({{ 7 * 7 }}) в пользовательское поле и сравни поведение уязвимого и исправленного обработчиков.',
    taskEn: 'Pass a template expression ({{ 7 * 7 }}) into a user field and compare vulnerable vs fixed handler behavior.',
    resultExplanation: 'Если ввод попадает в исходник шаблона до компиляции, движок воспринимает управляющие конструкции как исполняемый код шаблона.',
    resultExplanationEn: 'When untrusted input is concatenated into the template source before compilation, the engine evaluates directives as executable template code.'
  }
]

