/* Два языка с самого начала.
 *
 * Исходные строки - русские, английские лежат в словаре. Так проще править
 * интерфейс (в коде виден нормальный текст, а не ключи вида `login.title`), а
 * пропущенный перевод деградирует в русскую строку, а не в пустоту.
 *
 * Словарь заводится сразу, хотя строк пока десятки: добавить его к готовой
 * панели - это переписать каждый файл разметки, и в прошлых проектах это уже
 * обошлось дороже, чем стоило бы сделать сразу.
 */

import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react'

export type Lang = 'ru' | 'en'

const LANG_KEY = 'sekvyr_lang'

const EN: Record<string, string> = {
  'Вход в панель': 'Sign in',
  Логин: 'Login',
  Пароль: 'Password',
  Войти: 'Sign in',
  'Проверка…': 'Checking…',
  'Неверный логин или пароль': 'Wrong login or password',
  'Слишком много попыток входа — повторите позже':
    'Too many sign-in attempts — try again later',
  'Не удалось войти': 'Could not sign in',
  Обзор: 'Overview',
  'Учётные записи': 'Accounts',
  Журнал: 'Audit log',
  Выйти: 'Sign out',
  'Сменить пароль': 'Change password',
  'Текущий пароль': 'Current password',
  'Новый пароль': 'New password',
  Сохранить: 'Save',
  Отмена: 'Cancel',
  Добавить: 'Add',
  Роль: 'Role',
  Состояние: 'State',
  Активна: 'Active',
  Отключена: 'Disabled',
  Отключить: 'Disable',
  Включить: 'Enable',
  'Сбросить пароль': 'Reset password',
  'Новая учётная запись': 'New account',
  Владелец: 'Owner',
  Админ: 'Admin',
  'Задано в .env: {fields}': 'Configured in .env: {fields}',
  'Каналы оповещений и копию журнала меняет только владелец.':
    'Only the owner can change alert channels and the audit log copy.',
  Ответственный: 'Maintainer',
  Разработчик: 'Developer',
  Наблюдатель: 'Viewer',
  Когда: 'When',
  Кто: 'Who',
  Действие: 'Action',
  'Над чем': 'Target',
  Подробности: 'Details',
  Адрес: 'Address',
  'Проверить целостность': 'Verify integrity',
  'Цепочка нарушена: первое расхождение — запись {id}, всего расхождений {count}':
    'The chain is broken: first mismatch at entry {id}, {count} mismatches in total',
  'Цепочка журнала цела': 'The log chain is intact',
  'Записей пока нет': 'No entries yet',
  'Пароль не короче {n} символов': 'Password of at least {n} characters',
  'латинские буквы, цифры, точка, дефис и подчеркивание':
    'Latin letters, digits, dot, hyphen and underscore',
  'от 1 до 1440 минут': 'from 1 to 1440 minutes',
  'не длиннее 72 байт: это 72 латинские буквы или 36 русских':
    'at most 72 bytes: that is 72 Latin letters',
  'Ошибка HTTP {code}': 'HTTP error {code}',
  'Нет связи с панелью': 'No connection to the panel',
  'Нет связи с панелью: проверьте сеть и повторите':
    'No connection to the panel: check the network and try again',
  'Ответ панели не дошел целиком. Обновите страницу и проверьте, записалось ли':
    'The panel response was cut off. Reload the page and check whether the change was saved',
  'Поле {field}: не длиннее {n} символов': 'Field {field}: at most {n} characters',
  'Поле {field}: не короче {n} символов': 'Field {field}: at least {n} characters',
  'Сначала закройте открытое окно': 'Close the open window first',
  'Панель не отвечает (HTTP {code}): повторите чуть позже':
    'The panel is not answering (HTTP {code}): try again a little later',
  'Слишком много данных за один раз: разделите их на части':
    'Too much data at once: split it into parts',
  'Файл больше миллиона символов: разделите его и импортируйте по частям.':
    'The file is longer than a million characters: split it and import it in parts.',
  'Подтвердить правку?': 'Approve this change?',
  'Перенос еще идет': 'The migration is still running',
  'Уйти можно: панель допишет ключи сама. Итог останется только в журнале.':
    'You can leave: the panel will finish writing the keys on its own. The result will only be in the audit log.',
  'Сессия при этом не закончилась: когда панель ответит, работа продолжится с того же места.':
    'Your session has not ended: once the panel answers, you continue where you left off.',
  Повторить: 'Try again',
  'Переход по панели': 'Quick navigation',
  'Панель отказала во входе': 'The panel refused to let you in',
  'Можно выйти и войти под другой учётной записью или с разрешённого адреса.':
    'You can sign out and sign in with another account or from an allowed address.',
  Тема: 'Theme',
  'Запомнить ключ на сервере': 'Remember the key on the server',
  'Забыть ключ': 'Forget the key',
  'Строка разворачивается: видно, что именно поменялось.':
    'Rows expand to show exactly what changed.',
  'Значения читать нельзя, видно только события.':
    'You cannot read values here, only the events.',
  'Значение не менялось': 'The value did not change',
  'Значение пустое': 'The value is empty',
  'Ключ изменили, пока вы его правили: ваша правка не записана':
    'The key was changed while you were editing it: your edit was not saved',
  'Текущее значение не загрузилось. Введенное заменит его целиком.':
    'The current value did not load. What you enter will replace it completely.',
  'Текущее значение не показывается: читать его вам нельзя. Введенное заменит его целиком.':
    'The current value is not shown: you are not allowed to read it. What you enter will replace it completely.',
  'Сохранить все равно значит завести ключ заново.':
    'Saving anyway creates the key again.',
  'Действующая версия теперь {version}. Перезаписать значит поставить ваше значение поверх нее, она останется в истории.':
    'The current version is now {version}. Overwriting puts your value on top of it, and it stays in the history.',
  'Показать разницу': 'Show the difference',
  'Скрыть разницу': 'Hide the difference',
  'Взять новое значение': 'Take the new value',
  'Чем ваше значение отличается от действующего:': 'How your value differs from the current one:',
  'Сохранить все равно': 'Save anyway',
  Перезаписать: 'Overwrite',
  'Загружаем…': 'Loading…',
  Серверы: 'Servers',
  'Пароль проекта': 'Project password',
  'Шифрование в браузере': 'Browser-side encryption',
  'Включить шифрование в браузере': 'Turn on browser-side encryption',
  'Пароль проекта короче двенадцати символов': 'The project password is shorter than twelve characters',
  'его придётся сказать каждому, кто будет читать значения':
    'you will have to tell it to everyone who reads the values',
  'Машина': 'Machine',
  'Ключ ноды': 'Node key',
  'Ключ проекта': 'Project key',
  'агент ещё не прислал': 'the agent has not sent it yet',
  выдан: 'granted',
  'не выдан': 'not granted',
  'Выдать ключ': 'Grant the key',
  'Выдать заново': 'Grant again',
  есть: 'present',
  'Машин с доступом в проект пока нет.': 'No machines have access to this project yet.',
  'У машины ещё нет ключа: агент присылает его при первом обращении':
    'The machine has no key yet: the agent sends it on its first request',
  'Значения такого проекта шифруются здесь, в браузере: сервер их не увидит и не восстановит. Забытый пароль проекта означает потерю значений без вариантов. Включить можно только у пустого проекта.':
    'Values of such a project are encrypted here, in the browser: the server will not see them and cannot recover them. A forgotten project password means losing the values with no way back. It can only be turned on for an empty project.',
  'Включено: сервер хранит значения этого проекта запечатанными и прочитать их не может. Машинам ключ проекта выдаётся отсюда — панель сделать это за вас не в состоянии.':
    'On: the server keeps the values of this project sealed and cannot read them. Machines are granted the project key from here — the panel cannot do it for you.',
  'Обычный проект панель шифрует сама, и распечатанная панель видит значения. В этом режиме их шифрует браузер: сервер хранит непрозрачные блобы. Плата — забытый пароль проекта означает потерю значений без вариантов.':
    'An ordinary project is encrypted by the panel itself, and an unsealed panel sees the values. In this mode the browser encrypts them: the server keeps opaque blobs. The price is that a forgotten project password means losing the values with no way back.',
  'Пароль не подошёл': 'The password did not match',
  Открыть: 'Open',
  Запереть: 'Lock',
  'Ввести пароль проекта': 'Enter the project password',
  'Значения этого проекта шифруются в браузере. Ключ открыт в этой вкладке.':
    'This project encrypts values in the browser. The key is open in this tab.',
  'Значения этого проекта шифруются в браузере: без пароля проекта их не прочитать.':
    'This project encrypts values in the browser: without the project password they cannot be read.',
  Перенос: 'Migration',
  'Перенос из другого хранилища': 'Migration from another vault',
  Откуда: 'From',
  Куда: 'To',
  Источник: 'Source',
  Папка: 'Folder',
  Ключ: 'Key',
  Длина: 'Length',
  Посмотреть: 'Preview',
  Перенести: 'Migrate',
  'Найти проекты': 'Find projects',
  Проект: 'Project',
  'Окружение источника': 'Source environment',
  'Путь в источнике': 'Path in the source',
  'Раздел KV': 'KV mount',
  'Токен Vault': 'Vault token',
  'Идентификатор машинной личности': 'Machine identity id',
  'Секрет машинной личности': 'Machine identity secret',
  'Перезаписывать существующие значения': 'Overwrite existing values',
  создать: 'create',
  обновить: 'update',
  совпадает: 'identical',
  записать: 'write',
  пропустить: 'skip',
  'Ключей этой папки вам не видно, поэтому есть ли там такой, панель не говорит':
    'You cannot see the keys of this folder, so the panel does not say whether this one exists',
  'Перенесено: создано {created}, обновлено {updated}, пропущено {skipped}':
    'Migrated: created {created}, updated {updated}, skipped {skipped}',
  'Существующие значения останутся как есть: включите перезапись, если нужно иначе.':
    'Existing values stay as they are: turn on overwrite if you need otherwise.',
  Понятно: 'Got it',
  'Действует до': 'Valid until',
  действует: 'active',
  Отозвать: 'Revoke',
  Кому: 'To whom',
  Срок: 'Term',
  мин: 'min',
  Название: 'Name',
  Обслуживание: 'Maintenance',
  Оповещения: 'Alerts',
  Настроить: 'Configure',
  Проверить: 'Check',
  Сохранено: 'Saved',
  Бэкап: 'Backup',
  'Аварийный доступ': 'Emergency access',
  'Аварийный архив': 'Emergency archive',
  'Собрать архив': 'Build the archive',
  Собрать: 'Build',
  'Архив собран': 'The archive is ready',
  'Токен бота Telegram': 'Telegram bot token',
  'Чат или канал': 'Chat or channel',
  'Зеркало Bot API': 'Bot API mirror',
  Вебхук: 'Webhook',
  'Приёмник журнала': 'Audit log receiver',
  'не задан': 'not set',
  'не настроен': 'not configured',
  'Пароль архива': 'Archive password',
  'Пароль ещё раз': 'Repeat the password',
  'Ваш пароль от панели': 'Your panel password',
  'Код второго фактора': 'Two-factor code',
  Пометка: 'Note',
  'например: перед переездом': 'for example: before the migration',
  'Пароли не совпали': 'The passwords do not match',
  'Сообщение отправлено — проверьте канал': 'Message sent — check the channel',
  'Панель не следит за бэкапом': 'The panel does not watch the backup',
  'Отметки о бэкапе ещё не было': 'No backup mark yet',
  'Последний бэкап: {when}': 'Last backup: {when}',
  'Последний бэкап не удался: {when}': 'The last backup failed: {when}',
  КБ: 'KB',
  'Пустое поле оставит прежнее значение, «-» выключит канал.':
    'An empty field keeps the current value, "-" turns the channel off.',
  'для сетей, где api.telegram.org недоступен':
    'for networks where api.telegram.org is unreachable',
  'только https и только внешний адрес': 'https only, and an external address only',
  'копия записей журнала уезжает туда пачками — её не срезать вместе с базой':
    'a copy of the log entries goes there in batches — it cannot be trimmed together with the database',
  'от 12 символов; храните его отдельно от самого архива':
    'at least 12 characters; keep it apart from the archive itself',
  'Задано в .env и потому не стирается отсюда: {fields}':
    'Set in .env and therefore not erasable here: {fields}',
  'копии записей вне этой базы нет': 'there is no copy of the entries outside this database',
  'Панель сообщает о том, о чём нельзя узнать позже: сейф заперли или открыли, вход заблокирован после серии попыток, собран аварийный архив, журнал перестал сходиться. Раз в несколько часов она обходит значения и сообщает о новых замечаниях — заготовка вместо пароля в проде найдётся сама.':
    'The panel reports what cannot be found out later: the vault was locked or unlocked, sign-in was blocked after a burst of attempts, an emergency archive was built, the audit chain stopped matching. Every few hours it goes through the values and reports new findings, so a placeholder left where a production password should be gets noticed without anyone looking for it.',
  'В файл попадут ВСЕ значения всех окружений открытым текстом, защищённые только вашим паролем. Проекты с шифрованием в браузере войдут без значений: панель их не знает. Сборка попадёт в журнал и в оповещения. Продолжать?':
    'The file will hold ALL values of all environments in plain text, protected only by your password. Projects with browser-side encryption go in without values: the panel does not know them. Building it goes into the audit log and the alerts. Continue?',
  'Открыть его без панели: python3 ops/breakglass.py env <файл> группа/проект/окружение':
    'Open it without the panel: python3 ops/breakglass.py env <file> group/project/environment',
  'Архив отвечает на вопрос «панели нет, корневого ключа нет, а прод надо поднять сейчас». Все значения одним файлом под вашим паролем; открывает его ops/breakglass.py без панели и без сети.':
    'The archive answers the question "no panel, no root key, and production has to come up now". Every value in one file under your password; ops/breakglass.py opens it without the panel and without the network.',
  'Это единственное место, где секреты выходят из панели все сразу. Храните архив там же, где доли ключа, и пересобирайте после заметных изменений.':
    'This is the only place where secrets leave the panel all at once. Keep the archive where you keep the key shares, and rebuild it after notable changes.',
  Кластеры: 'Clusters',
  Кластер: 'Cluster',
  'Добавить кластер': 'Add a cluster',
  'Удалить кластер?': 'Delete the cluster?',
  'Введите имя кластера': 'Type the cluster name',
  'Личность в кластере': 'Identity in a cluster',
  Личностей: 'Identities',
  'Сначала добавьте кластер.': 'Add a cluster first.',
  'Обновить ключи': 'Update keys',
  'Готово. Выдайте ей окружение в разделе «Доступ» — секрет здесь не нужен.':
    'Done. Grant it an environment in the Access section — no secret is needed here.',
  'поле iss из токена ServiceAccount': 'the iss field from a ServiceAccount token',
  'для кого под просит токен; «для kubernetes» панели не подойдёт':
    'who the pod asks the token for; a token for kubernetes will not fit the panel',
  'Вместе с ним исчезнут личности его подов: проверять их токены станет нечем.':
    'Its pod identities go with it: there would be nothing left to verify their tokens with.',
  'ещё не забирал': 'has not pulled yet',
  'поиск по имени, адресу, системе и окружениям': 'search by name, address, system and environments',
  'Поиск идёт по имени, адресу, системе и выданным окружениям.':
    'The search covers the name, addresses, system and granted environments.',
  'все': 'all',
  '«Подключить сервер» покажет команду установки агента с одноразовым токеном.':
    '"Connect a server" shows the agent install command with a one-time token.',
  'давние': 'stale',
  'оставить только давние значения': 'show only stale values',
  'Давним считать значение старше': 'Consider a value stale after',
  'трёх месяцев': 'three months',
  'полугода': 'six months',
  'года': 'a year',
  'двух лет': 'two years',
  'для токена оплаты год — много, для внутреннего ключа мало; отсюда и настройка':
    'a year is long for a payment token and short for an internal key, hence the setting',
  'Все окружения одним файлом': 'Every environment in one file',
  'Скачать проект': 'Download the project',
  'каждое окружение своим блоком; попадёт только то, что вам разрешено читать':
    'each environment as its own block; only what you may read gets in',
  'не попали в файл': 'left out of the file',
  'Файл неполный': 'The file is incomplete',
  'поиск одинаковых значений': 'search for identical values',
  'выгрузка проекта': 'project export',
  'на весь проект': 'whole project',
  'Выход при бездействии': 'Sign out when idle',
  'Закреплённые': 'Pinned',
  'закрепить на главной': 'pin to the home page',
  'убрать из закреплённых': 'unpin',
  'значение изменено': 'value changed',
  'значение прочитано': 'value read',
  'ключ удалён': 'key deleted',
  'ключ переименован': 'key renamed',
  'значение возвращено': 'value rolled back',
  'подпись и срок': 'note and expiry',
  'импорт файла': 'file import',
  'копия окружения': 'environment copy',
  'смена ключа шифрования': 'encryption key rotated',
  'Скопировать значения из': 'Copy values from',
  'ниоткуда: окружение будет пустым': 'from nowhere: the environment starts empty',
  'скопировано значений': 'values copied',
  'Обязательные ключи': 'Required keys',
  'имена через пробел; панель покажет их нехватку в каждом окружении, включая новое':
    'names separated by spaces; the panel shows what is missing in every environment, new ones included',
  'например: токен бота для оповещений': 'e.g. bot token for alerts',
  'заменить до': 'replace before',
  'подпись и срок ключа': 'key note and expiry',
  'перейти куда угодно': 'jump anywhere',
  'проект, окружение, сервер или ключ': 'project, environment, server or key',
  'Откуда пускать': 'Where to allow from',
  'Адреса и подсети через пробел. Пусто — откуда угодно. Проверяется на каждом запросе, поэтому смена адреса закрывает и уже выданный токен.':
    'Addresses and subnets separated by spaces. Empty means from anywhere. Checked on every request, so a change also cuts off a token already issued.',
  'журнал с': 'log starts',
  'последняя правка': 'last changed',
  'Выбрать все': 'Select all',
  'Записать': 'Write',
  'ничего не выбрано': 'nothing selected',
  'записано': 'written',
  'нет права писать': 'no write permission',
  'уже такое же': 'already the same',
  'Отозвать все доступы?': 'Revoke every grant?',
  'Отозвать все доступы': 'Revoke every grant',
  'Отозвать все права': 'Revoke every grant',
  'Снять запрет': 'Lift the ban',
  'Снять запрет для {name}?': 'Lift the ban for {name}?',
  'Отозвать право у {name}?': 'Revoke the permission from {name}?',
  '{where}: доступ откроется в той мере, в какой его дают остальные права. Запрет больше не будет их перекрывать.':
    '{where}: access opens as far as the other permissions grant it. The ban will no longer override them.',
  '{where}: доступ пропадет сразу, вернуть его можно только выдав право заново.':
    '{where}: access is gone at once, and only granting the permission again brings it back.',
  'Убрать {user} из группы {group}?': 'Remove {user} from the group {group}?',
  'Права, выданные группе, перестанут действовать на {user} сразу.':
    'The permissions granted to the group stop applying to {user} at once.',
  Убрать: 'Remove',
  'Отозвать всё': 'Revoke all',
  'Прав будет снято': 'Grants to be revoked',
  'Сервер перестанет получать эти окружения при следующем обращении. Файлы, которые уже лежат на нём, останутся.':
    'The server stops receiving these environments on its next request. Files already on it stay where they are.',
  'Сравнить': 'Compare',
  'сравнение окружений': 'environments compared',
  'поиск': 'search',
  'поиск по кому выдано, проекту и окружению': 'search by subject, project and environment',
  'молчат': 'silent',
  'ничего не забирают': 'pulling nothing',
  'агент устарел': 'agent is behind',
  'панель раздаёт': 'the panel serves',
  'агент обновится сам': 'the agent will update itself',
  'и ещё': 'and',
  'начните вводить имя': 'start typing a name',
  'ничего не нашлось': 'nothing found',
  'уточните поиск': 'narrow the search',
  'открыть сервер': 'open the server',
  'показать, кто забирает это окружение': 'show who pulls this environment',
  'внешний адрес: с него приходит агент': 'public address: the agent connects from it',
  'локальный адрес во внутренней сети': 'local address on the internal network',
  Сервер: 'Server',
  'Машина без агента': 'Machine without an agent',
  'Удалить сервер?': 'Delete the server?',
  'Введите имя сервера': 'Type the server name',
  'Секрет сервера': 'Server secret',
  выключен: 'disabled',
  сервер: 'server',
  сервера: 'servers',
  серверов: 'servers',
  'Подключить сервер': 'Connect a server',
  'Создать токен': 'Create token',
  Дальше: 'Next',
  'Срок действия токена, минут': 'Token lifetime, minutes',
  'действует на одно подключение': 'valid for one connection',
  'Выполните на сервере': 'Run this on the server',
  'Подключить приложение': 'Connect an application',
  Подключить: 'Connect',
  'Доступ выдан.': 'Access granted.',
  'Доступ уже был выдан раньше.': 'Access had already been granted.',
  'Доступ действует до': 'Access is valid until',
  'Сначала заведите проект с окружением.': 'Create a project with an environment first.',
  'Где используется': 'Used by',
  'Открыть сервер': 'Open server',
  'Скопировать значение': 'Copy the value',
  'выдано, но не забирается': 'granted but not pulled',
  'Такого сервера нет': 'No such server',
  'К списку серверов': 'Back to servers',
  'Ничего не подключено': 'Nothing connected yet',
  '«Подключить приложение» выдаст серверу окружение и покажет команду, которой оно добавляется агенту.':
    '"Connect an application" grants the server an environment and shows the command that adds it to the agent.',
  'Удалить сервер': 'Delete server',
  'Отозвать доступ': 'Revoke access',
  'Отозвать доступ?': 'Revoke access?',
  '{where}: панель удалит это разрешение. Другие правила и файл на сервере сохранятся.':
    '{where}: this grant will be removed. Other rules and the file on the server will remain.',
  'Запреты и файлы на сервере сохранятся.': 'Denials and files on the server will remain.',
  'Сервер перестанет получать это окружение при следующем обращении. Файл, который уже лежит на нём, останется.':
    'The server stops receiving this environment on its next request. The file already on it stays.',
  'права нет — файл больше не обновляется': 'no permission — the file is no longer updated',
  'по праву на весь проект': 'through a right to the whole project',
  'Название, группу и требования к ключам меняет администратор панели.':
    'Panel administrators can change the name, group and key requirements.',
  'не используется': 'not in use',
  'агент забирает': 'the agent pulls it',
  агент: 'agent',
  обновлено: 'updated',
  'Под в кластере может доказать себя подписью кластера, без секрета вовсе: для этого добавьте кластер в меню сверху.':
    'A pod can prove itself with its cluster signature and no secret at all: add a cluster from the menu above.',
  'выдано': 'granted',
  'Серверов пока нет': 'No servers yet',
  'Прав пока нет': 'No permissions yet',
  'Никого нет': 'Nobody here yet',
  'Скопировать не вышло': 'Copying did not work',
  'Пароль принят. Осталось подтвердить вход шестизначным кодом.':
    'Password accepted. One more step: confirm the sign-in with a six-digit code.',
  Назад: 'Back',
  Код: 'Code',
  'Проекта нет': 'No such project',
  'Либо его удалили, либо доступ к нему вам не выдавали: панель не показывает даже имена чужих проектов.':
    'Either it was deleted or you were never granted access: the panel does not even show the names of other projects.',
  'Окружений пока нет': 'No environments yet',
  'Ключи живут в окружениях: заведите prod, а рядом dev или stage — они умеют наследовать значения друг от друга.':
    'Keys live in environments: create prod, then dev or stage next to it — they can inherit values from one another.',
  'Проектов пока нет': 'No projects yet',
  'Доступа пока нет': 'No access yet',
  'Проект — это приложение или сервис. Внутри у него окружения, а в окружении лежат ключи.':
    'A project is an app or a service. It holds environments, and an environment holds keys.',
  'Поиск идёт по имени проекта, группе и окружениям.':
    'Search covers project names, groups and environments.',
  'нет окружений': 'no environments',
  'Шаг 1. Откуда': 'Step 1. From',
  'Шаг 2. Куда': 'Step 2. To',
  'Шаг 3. Что изменится': 'Step 3. What will change',
  'Посмотреть, что будет': 'Show what will happen',
  'только изменения': 'changes only',
  'Менять нечего': 'Nothing to change',
  'Всё, что нашлось в источнике, уже лежит здесь с теми же значениями.':
    'Everything found in the source is already here with the same values.',
  'Реквизиты уходят только в этот запрос: панель их не сохраняет и вторым местом хранения доступа к старому хранилищу не становится.':
    'Credentials go into this one request: the panel does not store them and does not become a second home for access to the old vault.',
  'симв.': 'chars',
  'заперта: значения не выдаются': 'locked: values are not served',
  'Забыть ключ на сервере': 'Forget the key on the server',
  'Ключ на сервере': 'Key on the server',
  'панель поднимается сама, но root на хосте открывает все значения':
    'the panel unlocks itself, but root on the host opens every value',
  'Файл не подходит к текущему поколению ключа.':
    'The file does not match the current key generation.',
  'не сохранён: после перезапуска панель ждёт ключ':
    'not stored: after a restart the panel waits for the key',
  'это вы': 'you',
  отключена: 'disabled',
  заведена: 'created',
  'поиск по логину и роли': 'search by login and role',
  'Сменить роль': 'Change role',
  'вход подтверждается кодом': 'sign-in is confirmed with a code',
  'Роль определяет доступные разделы и порядок управления учётными записями.':
    'The role determines which sections and account management actions are available.',
  'поиск по журналу: кто, что, над чем, адрес': 'search the log: who, what, on what, address',
  'Журнал пишется сам: вход, чтение значений, правки, выданные права.':
    'The log writes itself: sign-ins, value reads, edits, granted permissions.',
  'включены': 'on',
  'не настроены': 'not set up',
  'отказ': 'denied',
  'Групп пока нет': 'No groups yet',
  'Свернуть': 'Collapse',
  видеть: 'list',
  читать: 'read',
  менять: 'write',
  удалять: 'delete',
  'ключ окружения': 'env key',
  подтверждать: 'approve',
  'Сервер только читает выданные ему окружения: в машинном контуре нет маршрутов, которые пишут в секреты.':
    'A server only reads the environments granted to it: the machine API has no routes that write secrets.',
  'ещё': 'more',
  'многострочное значение': 'a multi-line value',
  'Поиск идёт по имени ключа и по папке.': 'The search covers key names and folders.',
  'Сбросить поиск': 'Clear the search',
  'Добавьте первый или залейте готовый .env через импорт.':
    'Add the first one, or import a ready .env file.',
  'Добавьте первый ключ: значение запечатает браузер.':
    'Add the first key: the browser will seal its value.',
  'скопирован': 'copied',
  'поиск по ключам — /': 'search keys — /',
  'из родителя': 'inherited',
  'Панель выдаст серверу это окружение и покажет команду, которой оно добавляется агенту.':
    'The panel will grant the server this environment and show the command that adds it to the agent.',
  '1. Новый сервер — подключение, агент и приложение одной командой:':
    '1. A new server — enrolment, agent and application in one command:',
  '2. Сервер уже подключён — добавить ему это приложение:':
    '2. The server is already connected — add this application to it:',
  'Вторая команда не расходует токен и ничего не перезапускает.':
    'The second command does not use up the token and restarts nothing.',
  'Каталог приложения должен совпадать с именем проекта: /app/<проект>/compose.yml':
    'The application directory must match the project name: /app/<project>/compose.yml',
  'Токен действителен до': 'Token valid until',
  'У проекта нет окружений.': 'The project has no environments.',
  Завести: 'Create',
  Зачем: 'What for',
  'например: сборки биллинга': 'e.g. billing CI builds',
  Адреса: 'Addresses',
  'через пробел; пусто — откуда угодно': 'space separated; empty means from anywhere',
  'пусто — бессрочно': 'empty means no end date',
  'Секрет машины': 'Machine secret',
  Идентификатор: 'Identifier',
  Секрет: 'Secret',
  'Секрет показывается один раз — сохраните его сейчас.':
    'The secret is shown once — save it now.',
  'Сменить секрет?': 'Rotate the secret?',
  'Сменить секрет': 'Rotate the secret',
  'Забрать на себя': 'Take over',
  'Забрать кластер на себя': 'Take over the cluster',
  'Забрать сервер на себя?': 'Take over the server?',
  'Забрать кластер на себя?': 'Take over the cluster?',
  'Сервер и выданные ему права будут держаться на вас. Можно, только если вы сами читаете все, что он получает.':
    'The server and the rights granted to it will rest on you. Allowed only if you read everything it receives yourself.',
  'Кластер, личности его подов и выданные им права будут держаться на вас. Можно, только если вы сами читаете все, что они получают.':
    'The cluster, its pod identities and their rights will rest on you. Allowed only if you read everything they receive yourself.',
  'Забрать': 'Take over',
  'Часть выданного не действует: тот, кто завел сервер, его кластер или выдал доступ, отключен, понижен или сам больше этого не читает.':
    'Part of what was granted does not work: whoever created the server, its cluster or granted the access is disabled, demoted or no longer reads it.',
  'Заберите сервер на себя, чтобы он снова получал значения.':
    'Take the server over so it receives values again.',
  'Прежний секрет и все выданные по нему токены перестанут работать сразу.':
    'The old secret and every token issued with it stop working at once.',
  'Вместе с ней исчезнут её права. Записи в журнале останутся.':
    'Its permissions go with it. The audit log stays.',
  'ничего не выдано': 'nothing granted',
  Выключить: 'Disable',
  'Не получилось': 'Did not work',
  'Редактировать все': 'Edit all',
  'Все значения': 'All values',
  'Конфиг целиком': 'Whole config',
  'Ключи с __ в имени собраны в дерево, значения-JSON раскрыты. Значения не меняются.': 'Keys with __ in the name are nested into a tree and JSON values are expanded. Values are not changed.',
  'Значения скрыты: окно долго стояло без дела.': 'Values are hidden: the window was idle for a long time.',
  Раздел: 'Section',
  Всё: 'All',
  'все папки': 'all folders',
  Вид: 'View',
  Дерево: 'Tree',
  'Те же ключи массивом PHP. Свой файл приложение собирает своим кодом: сверяйте значения, а не структуру.':
    'The same keys as a PHP array. The application builds its own file with its own code: compare the values, not the layout.',
  'фильтр по ключам': 'filter keys',
  'из родительского окружения': 'from the parent environment',
  'JSON с ошибкой': 'Invalid JSON',
  'Как текст': 'As text',
  'Как JSON': 'As JSON',
  'показать как сохранено, одной строкой': 'show as stored, on one line',
  'разложить JSON по строкам': 'lay out the JSON on several lines',
  'Сохранено ключей': 'Keys saved',
  'изменили без вас': 'changed meanwhile',
  'Эти ключи изменили, пока вы правили, и ваши правки в них не записаны:':
    'These keys were changed while you were editing, and your edits to them were not saved:',
  'Взять новые значения': 'Take the new values',
  'Перезаписать своими': 'Overwrite with mine',
  'Значения скрыты: окно долго стояло без правок.':
    'The values are hidden: the window sat without edits for a while.',
  'Показать снова': 'Show again',
  'Значение скрыто: окно долго стояло без правок.':
    'The value is hidden: the window stood without edits for a long time.',
  'В значении разные переводы строк (CRLF и LF). После сохранения все станут LF.':
    'The value mixes line endings (CRLF and LF). After saving all of them become LF.',
  'Файл не в UTF-8: значения из него записались бы испорченными. Сохраните его в UTF-8 и выберите снова.':
    'The file is not in UTF-8: its values would be saved corrupted. Save it as UTF-8 and pick it again.',
  'Ключ уже завели заново, его значение не тронуто':
    'The key has already been created again, its value was left as is',
  'Одно имя в разных папках, ниже значение только одной из них. Выберите папку, чтобы увидеть остальные:':
    'The same name exists in several folders, only one of the values is shown below. Pick a folder to see the others:',
  'Страница не отрисовалась': 'The page could not be displayed',
  'Это ошибка интерфейса, данные на сервере она не затронула. Несохраненное пропало.':
    'This is an interface error and it did not affect the data on the server. Unsaved text is lost.',
  'Обновить страницу': 'Reload the page',
  'отправлено на подтверждение': 'sent for approval',
  'не записано': 'not written',
  'Скопировано в буфер': 'Copied to the clipboard',
  изменено: 'changed',

  'имя проекта должно быть уникальным внутри группы, а не во всей панели':
    'the project name must be unique inside its group, not across the whole panel',
  'Скачать файл': 'Download file',
  'Выбрать файл': 'Pick a file',
  'показать и править': 'reveal and edit',
  'показать значение': 'reveal the value',
  Скрыть: 'Hide',
  сохранено: 'saved',
  'ждёт подтверждения': 'waiting for approval',
  отклонена: 'rejected',
  'у родителя': 'from the parent',
  Окружения: 'Environments',
  Ключей: 'Keys',
  'Сменить ключ': 'Rotate key',
  'Сменить ключ окружения?': 'Rotate the environment key?',
  'Сменить ключ окружения': 'Rotate the environment key',
  'Все значения этого окружения будут перешифрованы новым ключом. Читаться они будут как раньше.':
    'Every value in this environment will be re-encrypted with a new key. They will read the same as before.',
  'перешифровано версий': 'versions re-encrypted',
  'или оставьте своё — будет новая группа': 'or keep yours — it becomes a new group',
  'Настройки проекта': 'Project settings',
  'правка от роли ниже порога не вступит в силу, пока её не подтвердит кто-то выше':
    'a change from a role below the threshold does not take effect until someone senior approves it',
  'Удалить проект': 'Delete the project',
  'Удалить проект?': 'Delete the project?',
  'Вместе с ним исчезнут все окружения, ключи и их история. Восстановить можно только из бэкапа базы.':
    'All its environments, keys and their history go with it. Recovery is only possible from a database backup.',
  'Введите имя проекта': 'Type the project name',
  'вместе со всеми ключами и историей': 'together with every key and its history',
  'Ссылка скопирована': 'Link copied',
  Готово: 'Done',
  Создать: 'Create',
  Сменить: 'Rotate',
  'строчные латинские буквы, цифры и дефис': 'lowercase latin letters, digits and hyphen',
  'напр. Биллинг': 'e.g. Billing',
  'напр. Бэкенд': 'e.g. Backend',
  'Наследовать от': 'Inherit from',
  'ни от какого': 'from nothing',
  'своё значение перекрывает родительское, остальное берётся оттуда':
    'a local value overrides the parent, everything else comes from there',
  'Отклонить правку': 'Reject the change',
  Причина: 'Reason',
  'её увидит автор, и она останется в истории':
    'the author will see it, and it stays in the history',
  'Переименовать ключ': 'Rename the key',
  'Новое имя': 'New name',
  'Удалить ключ?': 'Delete the key?',
  '{name}: ключ удален': '{name}: key deleted',
  'Удалено ключей: {n}': 'Keys deleted: {n}',
  'история остается. Сразу после удаления ключ возвращается кнопкой "Вернуть", позже - если завести его заново с тем же именем в той же папке: прежние версии будут в его истории.':
    'the history stays. Right after deleting, the key comes back with the "Restore" button; later, by creating it again with the same name in the same folder: the earlier versions will be in its history.',
  'Вернуть прежнее значение?': 'Restore the previous value?',
  'Удалить группу?': 'Delete the group?',
  'Вместе с ней уйдут и выданные ей права.': 'The rights granted to it go away with it.',
  'Учётная запись': 'Account',
  'Отключить учётную запись?': 'Disable the account?',
  'вход закроется сразу, а имя останется в журнале':
    'sign-in stops immediately, the name stays in the audit log',
  'Прежние сессии этой учётки закроются, а событие попадёт в журнал.':
    'Existing sessions of this account will end, and the event goes into the audit log.',
  'Перестанут получать значения: серверов {m}, кластеров {c}.':
    'Will stop receiving values: servers {m}, clusters {c}.',
  'Не удалось проверить, какие серверы, кластеры и ожидающие правки затронет действие.':
    'Could not check which servers, clusters, and pending changes this action will affect.',
  'Учётную запись отключила роль выше вашей.': 'The account was disabled by a role above yours.',
  'Назначить админа?': 'Assign the admin role?',
  Назначить: 'Assign',
  'Задайте новый пароль для назначения админа. Прежние сессии закроются, а включённый второй фактор сохранится.':
    'Set a new password to assign the admin role. Existing sessions will end. If two-factor authentication is enabled, it will stay enabled.',
  'Правки, ожидающие подтверждения, будут сняты: {n}.':
    'Changes awaiting approval will be withdrawn: {n}.',
  'Сменить роль?': 'Change the role?',
  'Снять второй фактор': 'Reset two-factor',
  'Снять второй фактор?': 'Reset two-factor authentication?',
  'войдет одним паролем и включит второй фактор заново. Прежние сессии закроются, а событие попадет в журнал и в оповещения.':
    'will sign in with the password alone and turn two-factor on again. Existing sessions will end, and the event goes into the audit log and the alerts.',
  'право, выданное группе, действует на всех её участников':
    'a right granted to a group applies to all of its members',
  Проекты: 'Projects',
  окружение: 'environment',
  проект: 'project',
  проекта: 'projects',
  проектов: 'projects',
  ключ: 'key',
  ключа: 'keys',
  окружения: 'environments',
  'своё': 'own',
  свои: 'own',
  окружений: 'environments',
  'ждут подтверждения': 'waiting for approval',
  'поиск по ключам': 'search keys',
  'на подтверждении': 'awaiting approval',
  'Вам пока не выдали доступ ни к одному проекту.':
    'You have not been granted access to any project yet.',
  Наследование: 'Inheritance',
  'наследует от': 'inherits from',
  'Показать ещё': 'Show more',
  Ключи: 'Keys',
  Выбрать: 'Select',
  'с замечаниями': 'with notes',
  'Принятые замечания': 'Accepted notes',
  'Взять значение из {env}?': 'Take the value from {env}?',
  Взять: 'Take',
  'так и надо': 'this is fine',
  'панель перестанет показывать это замечание': 'the panel will stop showing this note',
  'замечание принято': 'note accepted',
  'замечание возвращено': 'note brought back',
  'оставить только ключи с замечаниями': 'show only keys with notes',
  'показать все ключи': 'show all keys',
  'значение начинается или кончается пробелом': 'the value starts or ends with a space',
  'пусто, хотя имя обещает секрет': 'empty, though the name promises a secret',
  'это заготовка, а не значение': 'this is a placeholder, not a value',
  'слишком короткое для секрета': 'too short for a secret',
  'отладка включена на боевом окружении': 'debug is on in a production environment',
  'локальный адрес на боевом окружении': 'a local address in a production environment',
  'тестовый ключ на боевом окружении': 'a test key in a production environment',
  'адрес без шифрования: http вместо https': 'address without encryption: http instead of https',

  // Названия действий журнала: в базе лежат коды, а это их человеческие
  // подписи - те же строки, что показывает список.
  'аварийный сброс пароля владельца': 'owner password emergency reset',
  'база убрана из панели': 'database removed from the panel',
  'включено шифрование в браузере': 'browser encryption enabled',
  'включён второй фактор': 'second factor enabled',
  'восстановлен снимок': 'snapshot restored',
  'временный доступ отозван': 'temporary access revoked',
  вход: 'sign-in',
  'выгружено окружение': 'environment exported',
  'выдан временный доступ к базе': 'temporary database access issued',
  'выдано право': 'permission granted',
  'изменен срок права': 'permission expiry changed',
  'выключен второй фактор': 'second factor disabled',
  'создан токен подключения сервера': 'server enrollment token created',
  'добавлен в группу': 'added to a group',
  'добавлен кластер': 'cluster added',
  'обновлены ключи кластера': 'cluster keys updated',
  'добавлена база': 'database added',
  доступ: 'access',
  журнал: 'audit log',
  'заведена машина': 'machine created',
  'заведена учётная запись': 'account created',
  'загружен .env': '.env imported',
  'записано значение': 'value written',
  'изменена учётная запись': 'account changed',
  'изменено окружение': 'environment changed',
  'изменены оповещения': 'alerts changed',
  'изменён проект': 'project changed',
  'ключ сохранён на сервере': 'key stored on the server',
  'машина включена': 'machine enabled',
  'изменена машина': 'machine changed',
  'неверный пароль при подтверждении': 'wrong password on confirmation',
  'машина выключена': 'machine disabled',
  'машина забрала значения': 'machine pulled values',
  'машина отозвала свои токены': 'machine revoked its tokens',
  'машина отчиталась': 'machine reported in',
  'машина получила токен': 'machine got a token',
  'машине выдан ключ проекта': 'project key issued to a machine',
  'машине отказано': 'machine denied',
  'неудачная попытка отпереть': 'failed unseal attempt',
  'неудачный вход': 'failed sign-in',
  обслуживание: 'maintenance',
  'отказ в подключении': 'enrolment denied',
  'откат значения': 'value rolled back',
  'панель заперта': 'panel sealed',
  'панель отперта': 'panel unsealed',
  'переименован ключ': 'key renamed',
  перенос: 'migration',
  'перенос из другого хранилища': 'migration from another vault',
  'правка ждёт подтверждения': 'edit waits for approval',
  'правка отклонена': 'edit rejected',
  'правка подтверждена': 'edit approved',
  'право отозвано': 'permission revoked',
  'проверка оповещений': 'alerts test',
  'прочитана старая версия': 'old version read',
  'прочитано значение': 'value read',
  'прочитаны все значения': 'all values read',
  'сброшен пароль учётной записи': 'account password reset',
  'сервер подключён': 'server enrolled',
  серверы: 'servers',
  'смена своего пароля': 'own password change',
  'сменён ключ окружения': 'environment key rotated',
  'сменён корневой ключ': 'root key rotated',
  'сменён секрет машины': 'machine secret rotated',
  'снят снимок': 'snapshot taken',
  'снято переопределение': 'override removed',
  'собран аварийный архив': 'emergency archive built',
  'создан владелец панели': 'panel owner created',
  'создан проект': 'project created',
  'создан сейф': 'vault created',
  'создана группа': 'group created',
  'создано окружение': 'environment created',
  'сохранённый ключ удалён': 'stored key deleted',
  'убран из группы': 'removed from a group',
  'удалена группа': 'group deleted',
  'удалена машина': 'machine deleted',
  'удалён кластер': 'cluster deleted',
  'удалён ключ': 'key deleted',
  'удалён проект': 'project deleted',
  'удалён снимок': 'snapshot deleted',
  'учётные записи': 'accounts',
  до: 'until',
  человека: 'people',
  Скопировано: 'Copied',
  'Скопировать ссылку': 'Copy link',
  'Сначала введите пароль проекта': 'Enter the project password first',
  'Такое значение нельзя сохранить в проекте с шифрованием в браузере':
    'This value cannot be saved in a project encrypted in the browser',
  'Вместо значения пришла проверочная строка проекта':
    'The check string of the project arrived instead of the value',
  Продолжить: 'Continue',
  'Снимает ops/backup.sh по расписанию: дамп шифруется своим паролем, отметка попадает сюда. Корневого ключа в дампе нет и быть не должно — иначе дамп и ключ ездят вместе.':
    'Taken by ops/backup.sh on a schedule: the dump is encrypted with its own password and the mark lands here. The root key is not in the dump and must not be — otherwise the dump and the key travel together.',
  Группа: 'Group',
  'Наследование и смена ключа — то, что трогают редко, поэтому живут здесь. Правки применяются сразу, без кнопки «Сохранить».':
    'Inheritance and key rotation are rarely touched, so they live here. Edits apply immediately, with no Save button.',
  'Без группы': 'No group',
  'Сочетания клавиш': 'Keyboard shortcuts',
  'Работают, пока курсор не стоит в поле ввода. Буквы можно набирать в любой раскладке.':
    'They work while the cursor is not in a text field. Letters work in any keyboard layout.',
  'поиск на странице': 'search on the page',
  проекты: 'projects',
  сейф: 'vault',
  'по списку ключей': 'move through the key list',
  'открыть строку': 'open the row',
  'сохранить значение': 'save the value',
  'закрыть окно или меню': 'close a dialog or menu',
  'Собираем…': 'Collecting…',
  'В файл попали последние записи: {n} из {total}. Сузьте поиск или период':
    'The file has the latest entries: {n} of {total}. Narrow the search or the period',
  выбрано: 'selected',
  'Снять выбор': 'Clear selection',
  'Перенести в папку': 'Move to folder',
  'Удалить выбранные ключи?': 'Delete the selected keys?',
  'значения останутся в истории, но выдаваться перестанут':
    'values stay in history but stop being served',
  время: 'time in',
  'панель показывает время в своей зоне, а не в зоне вашего компьютера':
    'the panel shows time in its own zone, not your computer’s',
  'все события': 'everything',
  'только отказы': 'denied only',
  'над самой защитой': 'security itself',
  сутки: 'day',
  неделя: 'week',
  месяц: 'month',
  'всё время': 'all time',
  'поиск по проектам, группам, окружениям и ключам':
    'search projects, groups, environments and keys',
  Разделы: 'Sections',
  'без приложений': 'no applications',
  'Меняет секреты в пределах выданного доступа. Правки ждут подтверждения, если проект этого требует.':
    'Changes secrets within granted access. Edits wait for approval if the project requires it.',
  'Только видит ключи и читает значения в пределах выданного доступа.':
    'Only sees keys and reads values within granted access.',
  'правки разработчиков':
    'edits by developers',
  'правки разработчиков и ответственных': 'edits by developers and maintainers',
  'правки наблюдателей: они не пишут, на деле никто': 'edits by viewers: they cannot write, so nobody in practice',
  'ниже наблюдателя: таких ролей нет, на деле никто': 'below viewer: no such roles, so nobody in practice',
  'уровень {level}': 'level {level}',
  'Без проекта': 'Without a project',
  'Приложения добавляются на странице сервера кнопкой «Подключить приложение».':
    'Applications are added on the server page with "Connect an application".',
  'Все проекты без выданного доступа, назначение админов, права, сейф, оповещения и бэкапы.':
    'All projects without grants, admin accounts, permissions, the vault, alerts and backups.',
  'Все проекты и настройки без выданного доступа. Управляет младшими ролями.':
    'All projects and settings without grants. Manages users with lower roles.',
  'Серверы, учётные записи и журнал; окружения - в проектах, выданных целиком. Секреты - по выданному доступу, правки без подтверждения.':
    'Servers, accounts and the audit log; environments in projects granted as a whole. Secrets by granted access, edits without approval.',
  'У владельца и админа есть доступ ко всем проектам. Для остальных права выдаются в разделе «Доступ».':
    'Owners and admins can access every project. Other roles need permissions from Access.',
  'Выдать доступ': 'Grant access',
  'Запереть панель?': 'Lock the panel?',
  'Значения перестанут читаться и отдаваться серверам. Ключ сохранён на сервере, поэтому после перезапуска панель отопрётся сама. Чтобы она осталась запертой, владелец убирает сохранённый ключ.':
    'Values will no longer be read or served to servers. The key is saved on the server, so the panel unseals itself after a restart. To keep it sealed, the owner removes the saved key.',
  'Ключи окружений при этом не меняются. Если прежний ключ мог утечь, смените ещё ключ каждого окружения: иначе старый бэкап с прежним ключом открывает и новые.':
    'Environment keys stay the same. If the old key may have leaked, also rotate the key of every environment: otherwise an old backup with the old key opens the new ones too.',
  'Значения перестанут читаться и отдаваться серверам, пока панель не отопрут снова.':
    'Values will not be readable or served to servers until the panel is unlocked again.',
  'Забыть ключ на сервере?': 'Forget the key on the server?',
  'Панель заперта, и файл ключа на сервере - его единственная копия здесь. Без своей копии ключа или долей значения будут потеряны.':
    'The panel is locked, and the key file on the server is its only copy here. Without your own copy of the key or the shares, the values will be lost.',
  'Панель перестанет отпираться сама после перезапуска: ключ придется вводить или собирать из долей.':
    'The panel will no longer unlock itself after a restart: the key will have to be entered or assembled from shares.',
  Забыть: 'Forget',
  'Уйти, не записав?': 'Leave without writing it down?',
  'Закрыть без сохранения?': 'Close without saving?',
  'Уйти, не сохранив?': 'Leave without saving?',
  'Набранное не сохранено и пропадет.': 'What you typed is not saved and will be lost.',
  'Права в этой папке не загрузились: значения не показаны.':
    'The rights in this folder did not load: values are not shown.',
  'Значение этой версии лежало в папке, где у вас нет права читать.':
    'The value of this version was in a folder where you have no right to read.',
  'Доли и ключ показываются один раз: после ухода со страницы их не увидеть, а сейф уже работает с ними.':
    'The shares and the key are shown once: after you leave the page they cannot be seen again, and the vault already uses them.',
  Уйти: 'Leave',
  'значение с пробелами': 'value with spaces',
  'Сменить родителя?': 'Change the parent?',
  'Сменить родителя': 'Change the parent',
  'Окружение начнет брать недостающие ключи из {name}, а унаследованное от прежнего родителя пропадет. Серверы получат новые значения на следующем круге.':
    'The environment will take missing keys from {name}, and what it inherited from the previous parent will disappear. Servers get the new values on their next round.',
  'Унаследованные ключи пропадут из окружения, останутся только свои. Серверы получат это на следующем круге.':
    'Inherited keys will disappear from the environment, only its own keys stay. Servers get this on their next round.',
  'Люди и группы': 'People and groups',
  'сервер удалён': 'server deleted',
  'Добавить участника': 'Add member',
  'учётной записи': 'an account',
  'серверу': 'a server',
  'Тип': 'Type',
  'разрешение': 'allow',
  'Права': 'Permissions',
  'Значения сравниваются на сервере и в ответе не передаются.':
    'Values are compared on the server and are not included in the response.',
  'Окружение для сравнения':
    'Environment to compare with',
  'Меняется только путь ключей, значения и история сохраняются.':
    'Only the key path changes; values and history are kept.',
  'Значение {name} будет скопировано из {env} новой версией. Исходное окружение не изменится.':
    'The value of {name} will be copied from {env} as a new version. The source environment stays unchanged.',
  'создаётся новая версия с перешифрованием':
    'a new re-encrypted version is created',
  'Значения проекта шифруются в браузере. Сервер пароль не хранит и восстановить не может.':
    'The project\'s values are encrypted in the browser. The server does not store the password and cannot recover it.',
  'Значение записывается в выбранные окружения новой версией. Где оно уже совпадает, запись не создаётся.':
    'The value is written to the selected environments as a new version. Where it already matches, nothing is written.',
  'через пробел или запятую': 'separated by spaces or commas',
  'Импорт из .env': 'Import from .env',
  'Сравнить с другим окружением': 'Compare with another environment',
  'Неиспользуемые ключи': 'Unused keys',
  'Журнал окружения': 'Environment log',
  'Права доступа': 'Access rights',
  'Отсутствуют в этом окружении': 'Missing in this environment',
  'найден в': 'found in',
  'Скопировать значение из этого окружения': 'Copy the value from this environment',
  'Нет права на запись': 'No write permission',
  'Совпадения значения': 'Matching values',
  'Совпадений нет': 'No matches',
  'Владелец и админы имеют доступ к окружению по роли.': 'The owner and admins can access the environment through their role.',
  'Выданных политик нет.': 'No access policies have been assigned.',
  'Событий нет': 'No events',
  'Без чтений за год': 'Not read for a year',
  'Все ключи читались за последний год': 'Every key was read within the last year',
  'изменён': 'changed',
  'Расхождения с': 'Differences from',
  'Расхождений нет': 'No differences',
  'значения различаются': 'values differ',
  'нет в текущем': 'missing in the current one',
  'нет права на чтение': 'no read permission',
  'Отсутствуют обязательные ключи': 'Required keys missing',
  'Найти совпадения значения': 'Find matching values',
  'Скопировать в другие окружения': 'Copy to other environments',
  'Описание и срок действия': 'Description and expiry',
  'Восстановить наследование': 'Restore inheritance',
  'во всех окружениях проекта': 'in all environments of the project',
  'переименовано также в': 'also renamed in',
  'Значения копируются однократно, без связи с исходным окружением': 'Values are copied once, with no link to the source environment',
  'для ключей без указанной папки': 'for keys without a folder',
  'По умолчанию существующие ключи не перезаписываются.': 'Existing keys are not overwritten by default.',
  'Описание показывается в списке ключей. Срок действия — дата плановой замены значения, уведомление приходит заранее.': 'The description is shown in the key list. The expiry is the planned replacement date of the value; a reminder comes in advance.',
  'Описание': 'Description',
  'Срок действия до': 'Expires on',
  'совпадений': 'matching',
  'нет в': 'missing in',
  'Переопределить': 'Override',
  'свой логотип': 'custom logo',
  'стандартный логотип': 'standard logo',
  'изменено название компании': 'company name changed',
  'Файл логотипа': 'Logo file',
  'Поставить свой логотип': 'Set a custom logo',
  'Исходный код на GitHub': 'Source code on GitHub',
  'Сообщить о проблеме': 'Report a problem',
  'Вариант для тёмной темы': 'Variant for the dark theme',
  'Убрать вариант для тёмной темы': 'Remove the dark theme variant',
  Оформление: 'Appearance',
  'авто: подстроить цвета под тему': 'auto: adapt colours to the theme',
  'всегда на плашке': 'always on a plate',
  'как есть': 'as is',
  'PNG, SVG, WebP или JPEG до {n} КБ': 'PNG, SVG, WebP or JPEG up to {n} KB',
  'Файл больше {n} КБ — уменьшите логотип': 'The file is larger than {n} KB — make the logo smaller',
  'Не удалось прочитать файл': 'Could not read the file',
  'тёмная тема': 'dark theme',
  'светлая тема': 'light theme',
  'Подпись на экране входа': 'Caption on the sign-in screen',
  'например, название компании': 'e.g. company name',
  'Название компании': 'Company name',
  'Не удалось загрузить оформление': 'Could not load branding',
  'Загружаем оформление…': 'Loading branding…',
  'Показывается во вкладке браузера еще до входа. Пустое поле вернет стандартный заголовок.':
    'Shown in the browser tab before sign-in. Leave blank to restore the default title.',
  'Сохранить название': 'Save company name',
  'Сохранить логотип': 'Save logo',
  'Вернуть стандартный': 'Back to standard',
  Порядок: 'Order',
  'по имени': 'by name',
  'по изменению': 'by last change',
  'по ключам': 'by key count',
  Избранное: 'Favourites',
  Архив: 'Archive',
  'Свернуть все': 'Collapse all',
  'Развернуть все': 'Expand all',
  'В избранное': 'Add to favourites',
  'Убрать из избранного': 'Remove from favourites',
  'Скрыть у себя': 'Hide for me',
  'Вернуть в список': 'Show again',
  'В архив': 'Move to archive',
  'Вернуть из архива': 'Restore from archive',
  скрыт: 'hidden',
  Скрыто: 'Hidden',
  показать: 'show',
  спрятать: 'hide',
  осталось: 'left',
  'поиск по журналу: кто, что, над чем, адрес — по всем записям':
    'search the whole log: who, what, on what, address',
  'ключ проекта выдан': 'project key issued',
  'ключ проекта не выдан': 'project key not issued',
  'агент ещё не прислал свой ключ': 'the agent has not sent its own key yet',
  свой: 'own',
  своих: 'own',
  'значение из другого окружения': 'value comes from another environment',
  Доступ: 'Access',
  Где: 'Where',
  Что: 'What',
  До: 'Until',
  человек: 'person',
  группа: 'group',
  машина: 'machine',
  группе: 'a group',
  'все проекты': 'all projects',
  'все окружения': 'all environments',
  Окружение: 'Environment',
  'Папка и ниже': 'Folder and below',
  запрет: 'deny',
  бессрочно: 'no end date',
  истекло: 'expired',
  выберите: 'choose',
  'только со включённым вторым фактором': 'only with two-factor enabled',
  Группы: 'Groups',
  'Новая группа': 'New group',
  'Название группы': 'Group name',
  'Кого добавить в группу': 'Who joins the group',
  'убрать из группы': 'remove from the group',
  пусто: 'empty',
  'видеть ключи': 'see keys',
  'читать значения': 'read values',
  'менять значения': 'change values',
  'удалять ключи': 'delete keys',
  'менять ключ окружения': 'rotate the environment key',
  'подтверждать изменения': 'approve changes',
  'Ждут подтверждения': 'Waiting for approval',
  Подтвердить: 'Approve',
  Отклонить: 'Reject',
  'ждёт того, кто выше': 'waiting for someone senior',
  'правка ждёт': 'change pending',
  'Подтверждение изменений': 'Change approval',
  'не требуется': 'not required',
  'Двухфакторная аутентификация': 'Two-factor authentication',
  вкл: 'on',
  'Код из приложения': 'Code from the app',
  'Код не подошёл': 'The code did not match',
  'Отсканируйте код приложением-аутентификатором и введите шесть цифр, чтобы включить.':
    'Scan the code with an authenticator app and enter six digits to enable it.',
  'Если камера недоступна, введите ключ вручную:':
    'If the camera is unavailable, enter the key by hand:',
  'Второй фактор включен. Чтобы выключить, подтвердите пароль и код из приложения: иначе его снял бы любой, кто дотянется до открытой вкладки.':
    'Two-factor is on. To turn it off, confirm your password and a code from the app: otherwise anyone who reaches an open tab could remove it.',
  Секреты: 'Secrets',
  'Новый проект': 'New project',
  'Новое окружение': 'New environment',
  'Добавить ключ': 'Add a key',
  Значение: 'Value',
  'Ключей пока нет': 'No keys yet',
  'Ничего не нашлось': 'Nothing found',
  Показать: 'Reveal',
  Копировать: 'Copy',
  Изменить: 'Edit',
  История: 'History',
  Переименовать: 'Rename',
  Удалить: 'Delete',
  'Новый ключ': 'New key',
  Имя: 'Name',
  версия: 'version',
  'Комментарий к изменению': 'Comment for this change',
  'зачем меняем — это останется в истории': 'why it changes — this stays in the history',
  Комментарий: 'Comment',
  текущая: 'current',
  удаление: 'deletion',
  Вернуть: 'Restore',
  'Вернуть значение версии {n}? Появится новая версия.':
    'Restore the value of version {n}? A new version will be created.',
  'Значение версии': 'Value of version',
  'Импорт .env': 'Import .env',
  'Содержимое файла': 'File contents',
  'перезаписывать существующие': 'overwrite existing keys',
  Импортировать: 'Import',
  'Создано {c}, обновлено {u}, пропущено {s}': 'Created {c}, updated {u}, skipped {s}',
  Скопировать: 'Copy',
  Снять: 'Take',
  ключей: 'keys',
  'Что изменится': 'What will change',
  Восстановить: 'Restore',
  Меню: 'Menu',
  'На главную': 'Home',
  'О панели Sekvyr': 'About Sekvyr',
  Закрыть: 'Close',
  Лицензия: 'License',
  'Панель хранения секретов и переменных окружения. Значения шифруются, ключ живёт только в памяти панели.':
    'A panel for secrets and environment variables. Values are encrypted; the key lives only in the panel memory.',
  Сейф: 'Vault',
  'сейф ещё не создан': 'no vault yet',
  отперта: 'unlocked',
  'Режим ключа': 'Key mode',
  доли: 'shares',
  из: 'of',
  'переменная окружения': 'environment variable',
  'Поколение ключа': 'Key generation',
  'Создать сейф': 'Create the vault',
  'Доли: ключ разложен по нескольким местам или людям':
    'Shares: the key is split across places or people',
  'Один ключ: ввожу сам после каждого перезапуска':
    'A single key: I enter it myself after every restart',
  'Один ключ: лежит на сервере, панель поднимается сама':
    'A single key: kept on the server, the panel unseals itself',
  'один ключ, вводится вручную': 'a single key, entered by hand',
  'один ключ, панель поднимается сама': 'a single key, the panel unseals itself',
  'На сервере ключа нет: дамп базы, бэкап и украденный диск без него бесполезны. Плата — панель после каждого перезапуска ждёт, пока вы вставите ключ.':
    'The key is not on the server: a database dump, a backup and a stolen disk are useless without it. The price is that the panel waits for the key after every restart.',
  'Панель поднимается сама после перезагрузки. Плата — ключ лежит рядом с ней, поэтому root на хосте означает доступ ко всем значениям.':
    'The panel comes up on its own after a reboot. The price is that the key sits next to it, so root on the host means access to every value.',
  'Ключ показывается один раз. Положите его в менеджер паролей: после каждого перезапуска панели вы будете вставлять его здесь. На сервере он не хранится, поэтому дамп базы и бэкап без него бесполезны.':
    'The key is shown once. Put it in your password manager: you will paste it here after every restart. It is not stored on the server, so a database dump and a backup are useless without it.',
  'Ключ показывается один раз. Положите его файлом на сервер и укажите путь в SEKVYR_ROOT_KEY_FILE, иначе после перезапуска панель окажется запертой. Копию храните отдельно от бэкапов.':
    'The key is shown once. Put it in a file on the server and point SEKVYR_ROOT_KEY_FILE at it, otherwise the panel comes up sealed after a restart. Keep a copy away from your backups.',
  'Для автоматического отпирания нужен действующий ключ. После перезапуска панель будет заперта. Сохраните действующий ключ в файле и укажите путь в SEKVYR_ROOT_KEY_FILE.':
    'Automatic unsealing needs the current key. The panel will come up sealed after a restart. Save the current key to a file and point SEKVYR_ROOT_KEY_FILE at it.',
  'Корневой ключ задан в окружении панели, хотя при заведении выбирался ручной ввод. Панель поднимется сама, и ключ лежит на сервере.':
    'A root key is configured for the panel even though manual entry was chosen. The panel will unseal itself, and the key sits on the server.',
  'Администратор один? Берите один ключ и держите его в менеджере паролей — или доли, разложенные по разным местам, чтобы потеря одного хранилища не была фатальной.':
    'Working alone? Take a single key and keep it in your password manager — or take shares and spread them across places, so losing one of them is not fatal.',
  'Всего долей': 'Shares in total',
  'Нужно для отпирания': 'Needed to unlock',
  'Ключа целиком не будет ни у кого. Порог 3 из 5 переживает потерю двух долей; потеря большего числа — потеря всех значений.':
    'Nobody holds the whole key. A 3-of-5 threshold survives losing two shares; losing more means losing every value.',
  Отпереть: 'Unlock',
  Ввести: 'Submit',

  'Доля или корневой ключ': 'Share or root key',
  'Введено долей': 'Shares entered',
  'Запишите это сейчас': 'Write this down now',
  'Оставайтесь на странице до ответа панели.': 'Stay on this page until the panel responds.',
  'Сохраните новый ключ или доли': 'Save the new key or shares',
  'Сохраните новый ключ в защищённом хранилище или разложите новые доли по разным местам. После смены прежний ключ и прежние доли перестанут подходить.':
    'Store the new key securely or keep the new shares in separate places. The old key and shares will stop working after rotation.',
  'Скопировать долю {n}': 'Copy share {n}',
  'Панель не вернула состояние сейфа.': 'The panel did not return the vault status.',
  'Панель не вернула новый ключ или доли.': 'The panel did not return a new key or shares.',
  'Панель не подтвердила смену корневого ключа.': 'The panel did not confirm the root key rotation.',
  'Результат смены неизвестен. Сохраните эти материалы и оставьте панель открытой. Повторное подтверждение проверит или завершит смену с этим же ключом.':
    'The rotation outcome is unknown. Keep these materials and leave the panel unlocked. Confirm again to verify or finish rotation with the same key.',
  'Панель сообщает поколение ключа {n}.': 'The panel reports key generation {n}.',
  'Я сохранил новый ключ или все новые доли': 'I saved the new key or all the new shares',
  'Повторить подтверждение': 'Confirm again',
  'Отменить подготовку': 'Discard preparation',
  'Закрыть материалы': 'Close materials',
  'Уйти до подтверждения смены?': 'Leave before confirming rotation?',
  'Уйти до подтверждения создания?': 'Leave before confirming vault creation?',
  'Уйти до создания сейфа?': 'Leave before creating the vault?',
  'Сохраните этот комплект: сейф уже мог быть создан с этим ключом.':
    'Keep these materials: the vault may already have been created with this key.',
  'Подготовленный комплект исчезнет с экрана. Без подтверждения он не вступит в силу.':
    'The prepared materials will disappear from the screen. They only take effect after confirmation.',
  'Панель не подтвердила создание сейфа.': 'The panel did not confirm that the vault was created.',
  'Сейф создан. Для отпирания используйте сохраненный комплект.':
    'The vault was created. Use the materials you saved to unlock it.',
  'Сохраните ключ и положите его файлом на сервер. Укажите путь в SEKVYR_ROOT_KEY_FILE, иначе после перезапуска панель будет заперта. Копию храните отдельно от бэкапов.':
    'Save the key and place it in a file on the server. Set SEKVYR_ROOT_KEY_FILE to that path or the panel will be locked after a restart. Keep a copy separately from backups.',
  'Сохраните ключ в менеджере паролей. После перезапуска панели его нужно будет ввести здесь. Без него значения из резервной копии не открыть.':
    'Save the key in a password manager. You will need to enter it here after the panel restarts. It is also needed to read values from a backup.',
  'Результат создания неизвестен. Сохраните этот комплект. Повторное подтверждение проверит или завершит создание сейфа с этим же ключом.':
    'It is unclear whether the vault was created. Keep these materials. Confirm again to verify or finish creating the vault with the same key.',
  'Подтвердить создание': 'Confirm creation',
  'Подготовить ключ или доли': 'Prepare the key or shares',
  'Сохраните комплект и дождитесь подтверждения смены, прежде чем запирать панель.':
    'Keep the materials and wait for rotation to be confirmed before locking the panel.',
  'Записал, скрыть': 'Written down, hide',
  'Сменить корневой ключ': 'Rotate the root key',
  'Корневой ключ сменён. Прежние доли и прежний ключ больше не работают — замените их везде, где они лежат.':
    'The root key has been rotated. The old shares and key no longer work — replace them wherever they are kept.',
  'Как только панель заперта, значения перестают выдаваться и людям, и серверам.':
    'Once the panel is locked, values stop being handed out — to people and servers alike.',
  'Долей должно быть хотя бы две — иначе это просто копия ключа.':
    'There must be at least two shares — otherwise it is just a copy of the key.',
  'Порог 1 означает, что каждая доля сама по себе открывает панель. Возьмите от 2.':
    'A threshold of 1 means every single share unseals the panel on its own. Use 2 or more.',
  'Порог не может быть больше числа долей.': 'The threshold cannot exceed the number of shares.',
  'Панель заперта: чтобы читать значения, введите корневой ключ.':
    'The panel is locked: enter the root key to read values.',
}

// Без сохраненного выбора язык берется из браузера: русский тем, у кого браузер
// русский, остальным английский. Раньше всем доставался русский, и человек,
// поставивший панель с GitHub, начинал с поиска переключателя.
function initialLang(): Lang {
  const saved = localStorage.getItem(LANG_KEY)
  if (saved === 'ru' || saved === 'en') return saved
  const browser = (navigator.languages?.[0] || navigator.language || '').toLowerCase()
  return browser.startsWith('ru') ? 'ru' : 'en'
}

let current: Lang = initialLang()
// index.html объявляет русский; без этой строки браузер считал бы английскую
// страницу русской (переносы, проверка орфографии, чтение с экрана).
document.documentElement.setAttribute('lang', current)

/** Язык интерфейса вне React-дерева. */
export function currentLang(): Lang {
  return current
}

/** Перевод вне React-дерева (например, в api.ts, где хука нет). */
export function tr(text: string, vars?: Record<string, string | number>): string {
  const base = current === 'en' ? EN[text] ?? text : text
  if (!vars) return base
  return Object.entries(vars).reduce(
    (acc, [k, v]) => acc.replaceAll(`{${k}}`, String(v)),
    base,
  )
}

type Ctx = {
  lang: Lang
  setLang: (l: Lang) => void
  t: (text: string, vars?: Record<string, string | number>) => string
}

const I18nContext = createContext<Ctx>({ lang: 'ru', setLang: () => {}, t: tr })

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(current)

  const setLang = useCallback((l: Lang) => {
    current = l
    localStorage.setItem(LANG_KEY, l)
    setLangState(l)
    document.documentElement.setAttribute('lang', l)
  }, [])

  const value = useMemo<Ctx>(
    () => ({ lang, setLang, t: (text, vars) => tr(text, vars) }),
    [lang, setLang],
  )
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): Ctx {
  return useContext(I18nContext)
}

/** Русская форма числительного: 1 ключ, 2 ключа, 5 ключей.
 *
 * Нужна именно функция, а не "ключ(а/ей)": панель показывает счетчики в каждой
 * карточке, и "1 своих" бросается в глаза так же, как опечатка. В английском
 * достаточно двух форм, поэтому третья там просто дублирует вторую. */
export function plural(n: number, forms: [string, string, string]): string {
  // Для английского берем вторую форму: третья у "человек" совпадает с первой
  // ("5 person"), а вторая у всех слов переведена множественным числом.
  if (current === 'en') return n === 1 ? forms[0] : forms[1]
  const mod100 = Math.abs(n) % 100
  const mod10 = mod100 % 10
  if (mod100 >= 11 && mod100 <= 14) return forms[2]
  if (mod10 === 1) return forms[0]
  if (mod10 >= 2 && mod10 <= 4) return forms[1]
  return forms[2]
}
