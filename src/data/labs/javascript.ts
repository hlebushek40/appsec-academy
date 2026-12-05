import type { VulnerabilityLab } from '../../types'

export const javascriptdataLabs: VulnerabilityLab[] = [
  {
    id: 36,
    slug: 'lab-36',
    title: 'Prototype Pollution',
    category: 'JavaScript & Data',
    difficulty: 'Hard',
    summary: 'Рекурсивное слияние пользовательского JSON с целевым объектом позволяет перезаписать свойства глобального Object.prototype через ключи __proto__ или constructor.',
    impact: 'Внедрённое свойство (например, isAdmin: true) наследуется всеми объектами в приложении, что приводит к обходу проверок доступа, логическим ошибкам или RCE.',
    mitigation: 'Фильтровать служебные ключи (__proto__, constructor, prototype), использовать Object.create(null) для словарей и обновлять библиотеки слияния объектов.',
    demoInput: '{"__proto__":{"isAdmin":true}}',
    tags: ['JavaScript & Data', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: рекурсивное копирование ключей без фильтрации __proto__\nfunction merge(target, source) {\n  for (const key in source) {\n    if (typeof source[key] === \'object\') merge(target[key], source[key])\n    else target[key] = source[key]\n  }\n}',
    fixedCode: '// Безопасно: блокируем опасные ключи прототипа и проверяем hasOwn\nconst FORBIDDEN_KEYS = new Set([\'__proto__\', \'constructor\', \'prototype\'])\nfunction safeMerge(target, source) {\n  for (const key of Object.keys(source)) {\n    if (FORBIDDEN_KEYS.has(key)) continue\n    target[key] = source[key]\n  }\n}',
    passCondition: {
      type: 'manual',
      description: 'Проверь передачу объекта с ключом __proto__ в уязвимом и защищённом режимах.',
      descriptionEn: 'Test submitting a payload containing __proto__ in vulnerable and fixed modes.'
    },
    task: 'Передай JSON с полезной нагрузкой {"__proto__":{"isAdmin":true}} в функцию слияния и сравни реакцию уязвимого и защищённого обработчиков.',
    taskEn: 'Submit a JSON payload with {"__proto__":{"isAdmin":true}} to the merge function and compare vulnerable vs fixed behavior.',
    resultExplanation: 'Без фильтрации служебных ключей запись в target["__proto__"] изменяет базовый прототип всех объектов в процессе Node.js.',
    resultExplanationEn: 'Without blocking prototype keys, writing to target["__proto__"] mutates the shared prototype of all objects in the Node.js process.'
  },
  {
    id: 37,
    slug: 'lab-37',
    title: 'ReDoS',
    category: 'JavaScript & Data',
    difficulty: 'Hard',
    summary: 'Регулярное выражение с вложенными квантификаторами вызывает экспоненциальный рост перебора вариантов (catastrophic backtracking) на специально подобранной строке.',
    impact: 'Один короткий запрос способен надолго заблокировать однопоточный event loop в Node.js, вызвав отказ в обслуживании для всех пользователей.',
    mitigation: 'Избегать вложенных квантификаторов вроде (a+)+, ограничивать максимальную длину входной строки до проверки regex или использовать движок RE2.',
    demoInput: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
    tags: ['JavaScript & Data', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: вложенные квантификаторы (a+)+ вызывают зависание на длинной строке без !\nconst emailRegex = /^([a-zA-Z0-9]+)+@example\\.com$/\nconst isValid = emailRegex.test(request.body.input)',
    fixedCode: '// Безопасно: ограничиваем длину строки и используем линейное выражение без backtracking\nif (request.body.input.length > 254) throw new BadRequestError()\nconst safeRegex = /^[a-zA-Z0-9._-]+@example\\.com$/\nconst isValid = safeRegex.test(request.body.input)',
    passCondition: {
      type: 'manual',
      description: 'Проверь обработку длинной повторяющейся строки и убедись, что безопасная проверка ограничивает нагрузку.',
      descriptionEn: 'Test processing a long repeated input string and verify that hardened validation prevents backtracking.'
    },
    task: 'Отправь повторяющуюся строку (aaaaaaaaaaaaaaaaaaaaaaaaaaaa!) в уязвимом и защищённом режимах, чтобы увидеть защиту от ReDoS.',
    taskEn: 'Submit a repeated input string (aaaaaaaaaaaaaaaaaaaaaaaaaaaa!) in vulnerable and fixed modes to observe ReDoS mitigation.',
    resultExplanation: 'Движок регулярных выражений с возвратами тратит экспоненциальное время при несовпадении конца длинной строки, блокируя поток выполнения.',
    resultExplanationEn: 'Backtracking regex engines take exponential time when a long repeated string fails at the end, freezing the event loop.'
  },
  {
    id: 38,
    slug: 'lab-38',
    title: 'Insecure Deserialization',
    category: 'JavaScript & Data',
    difficulty: 'Hard',
    summary: 'Приложение десериализует данные из недоверенного источника с помощью библиотек, восстанавливающих функции и исполняемые конструкции.',
    impact: 'Злоумышленник может передать сериализованный объект с IIFE-функцией или гаджетом, что приведёт к удалённому выполнению кода (RCE) при распаковке.',
    mitigation: 'Не использовать небезопасные сериализаторы для внешних данных; применять чистый JSON.parse со строгой валидацией схемы (Zod / AJV).',
    demoInput: '{"rce":"_$$ND_FUNC$$_function(){return 1}()"}',
    tags: ['JavaScript & Data', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: библиотека node-serialize восстанавливает и выполняет функции из строки\nconst serialize = require(\'node-serialize\')\nconst sessionObj = serialize.unserialize(req.cookies.profile)',
    fixedCode: '// Безопасно: используем стандартный JSON.parse и валидируем структуру через схему\nconst raw = JSON.parse(req.cookies.profile)\nconst sessionObj = profileSchema.parse(raw)',
    passCondition: {
      type: 'manual',
      description: 'Проверь распаковку сериализованного объекта с исполняемой конструкцией в уязвимом и защищённом режимах.',
      descriptionEn: 'Test unpacking a serialized object containing an executable gadget in vulnerable and fixed modes.'
    },
    task: 'Передай сериализованный объект с исполняемым тегом (_$$ND_FUNC$$_) в уязвимом и защищённом режимах.',
    taskEn: 'Submit a serialized object containing an executable tag (_$$ND_FUNC$$_) in vulnerable and fixed modes.',
    resultExplanation: 'Форматы сериализации, поддерживающие восстановление классов и функций, позволяют выполнить произвольный код прямо в момент парсинга.',
    resultExplanationEn: 'Serialization formats that restore classes or functions allow arbitrary code execution at the moment data is parsed.'
  },
  {
    id: 39,
    slug: 'lab-39',
    title: 'LDAP / XPath Injection',
    category: 'JavaScript & Data',
    difficulty: 'Hard',
    summary: 'Пользовательский ввод без экранирования спецсимволов подставляется в строку поискового фильтра LDAP или XPath-запроса.',
    impact: 'Атакующий может изменить логику фильтра (например, через *)(uid=*)) и обойти аутентификацию или выгрузить закрытые атрибуты каталога.',
    mitigation: 'Экранировать управляющие символы LDAP/XPath согласно стандарту RFC 4515, использовать параметризованные XPath-переменные и белые списки символов.',
    demoInput: '*)(uid=*))(|(uid=*',
    tags: ['JavaScript & Data', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: логин пользователя склеивается со строкой LDAP-фильтра без экранирования\nconst filter = `(&(uid=${req.body.username})(objectClass=person))`\nconst results = await ldapClient.search(baseDn, { filter })',
    fixedCode: '// Безопасно: экранируем спецсимволы LDAP и ограничиваем допустимые символы логина\nconst safeUser = escapeLdapFilter(req.body.username)\nconst filter = `(&(uid=${safeUser})(objectClass=person))`\nconst results = await ldapClient.search(baseDn, { filter })',
    passCondition: {
      type: 'manual',
      description: 'Проверь подстановку управляющих символов LDAP/XPath в уязвимом и защищённом режимах.',
      descriptionEn: 'Test injecting LDAP/XPath filter metacharacters in vulnerable and fixed modes.'
    },
    task: 'Передай пейлоад с управляющими скобками и подстановкой (*)(uid=*)) в уязвимом и защищённом режимах.',
    taskEn: 'Submit a filter injection payload (*)(uid=*)) in vulnerable and fixed modes.',
    resultExplanation: 'Символы скобок и звёздочки в LDAP позволяют закрыть текущее условие поиска и добавить произвольный логический блок ИЛИ.',
    resultExplanationEn: 'Parentheses and wildcards in LDAP filters allow closing the intended condition and injecting arbitrary OR clauses.'
  },
  {
    id: 40,
    slug: 'lab-40',
    title: 'Unsafe YAML Processing',
    category: 'JavaScript & Data',
    difficulty: 'Hard',
    summary: 'YAML-парсер загружает документ со стандартной схемой, поддерживающей небезопасные теги создания объектов и функций (!!js/function, !!python/object).',
    impact: 'При загрузке пользовательского YAML-конфига злоумышленник может инстанцировать произвольные типы или выполнить код на сервере.',
    mitigation: 'Использовать безопасный режим парсинга (например, JSON_SCHEMA в js-yaml или yaml.safe_load в Python), запрещающий любые кастомные теги.',
    demoInput: '!!js/function "function(){ return process.env }"',
    tags: ['JavaScript & Data', 'Продвинутый'],
    sandbox: 'generic',
    vulnerableCode: '// Небезопасно: парсер разрешает исполняемые теги YAML (DEFAULT_SCHEMA)\nconst config = yaml.load(request.body.yamlConfig, { schema: yaml.DEFAULT_SCHEMA })',
    fixedCode: '// Безопасно: ограничиваем парсер только базовыми типами JSON_SCHEMA\nconst config = yaml.load(request.body.yamlConfig, { schema: yaml.JSON_SCHEMA })',
    passCondition: {
      type: 'manual',
      description: 'Проверь обработку YAML с опасным тегом !!js/function и убедись, что безопасная схема его отклоняет.',
      descriptionEn: 'Test parsing YAML with a !!js/function tag and verify that JSON_SCHEMA rejects it.'
    },
    task: 'Передай YAML-документ с тегом !!js/function в уязвимом и защищённом режимах, чтобы увидеть блокировку небезопасных типов.',
taskEn: 'Submit a YAML document containing a !!js/function tag in vulnerable and fixed modes to observe unsafe tag rejection.',
resultExplanation: 'Спецификация YAML позволяет описывать сложные типы через !!-теги; использование JSON_SCHEMA оставляет только строки, числа, массивы и объекты.',
resultExplanationEn: 'YAML supports custom object tags via !! directives; enforcing JSON_SCHEMA restricts parsing strictly to primitive data types.'
}
]
