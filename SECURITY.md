# Вход

## Провайдер пользователей

`Druidvav\AuthBundle\Security\UserProvider` загружает пользователя по email при входе и по ID при восстановлении сессии. Репозиторий реализует `Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface` и возвращает `null`, если пользователь не найден. При смене алгоритма хеширования провайдер сохраняет новый хеш в транзакции Doctrine ORM. Для провайдера укажите класс пользователя и идентификатор сервиса репозитория в `config/packages/dv_auth.yaml`. Оба параметра задаются вместе.

```yaml
dv_auth:
    user_class: App\Entity\User
    user_repository: App\Repository\UserRepository
```

Пример для `config/packages/security.yaml`. Добавьте параметры к действующему firewall.

```yaml
security:
    providers:
        account_user:
            id: Druidvav\AuthBundle\Security\UserProvider
    firewalls:
        main:
            provider: account_user
            user_checker: Druidvav\AuthBundle\Security\UserChecker
```

`UserChecker` проверяет `isLoginAllowed()` до входа. Для действий после успешного входа через firewall используйте событие `Symfony\Component\Security\Http\Event\LoginSuccessEvent`. `PasswordGenerator::generate()` возвращает строку из 16 шестнадцатеричных символов.

## Программный вход

Сервис `Druidvav\AuthBundle\Security\ProgrammaticLogin` используется там, где приложение уже подтвердило личность пользователя. Вызывающий код выполняет эту проверку до вызова `authenticate()`. Например, приложение проверяет ответ OAuth-провайдера или завершает регистрацию.

Укажите имя firewall в `config/packages/dv_auth.yaml`. Бандл подключит хранилище токенов Symfony, обработчик remember-me при наличии настройки firewall и свой `Druidvav\AuthBundle\Security\UserChecker`. Программный вход устанавливает токен напрямую и не отправляет `LoginSuccessEvent`.

```yaml
dv_auth:
    firewall: main
```

Сервис вызывает `checkPreAuth()` до установки токена и преобразует `DisabledException` в `UserNotFoundException`. По умолчанию `authenticate($user)` не выпускает cookie. При вызове `authenticate($user, rememberMe: true)` обработчик создаёт remember-me cookie по настройкам firewall текущего запроса.

## Remember-me

Без `remember_me` форма скрывает флажок запоминания. Программный вход работает без создания cookie.

Чтобы запоминать вход, добавьте `remember_me` к нужному firewall в `config/packages/security.yaml`. В этом блоке можно задать имя cookie через `name` и свойства пользователя для подписи через `signature_properties`. Symfony по умолчанию использует `%kernel.secret%` (значение `framework.secret`), срок жизни 31536000 секунд, путь `/` и домен `null` (текущий хост). Для переопределения задайте `secret`, `lifetime`, `path` или `domain` в том же блоке.

## Вход по бейджу

Включите [веб-вход](README.md#веб-вход) и укажите сервис, реализующий `Druidvav\AuthBundle\Contract\BadgeProviderInterface`.

```yaml
dv_auth:
    badge:
        provider: App\Security\BadgeProvider
```

Метод `findUserByBadge(#[\SensitiveParameter] string $badge): ?UserInterface` возвращает пользователя Symfony или `null`. Провайдер проверяет формат, срок действия и отзыв кода, доступ сотрудника и ограничения по ролям. Приложение отвечает за выпуск, хранение и печать бейджей. У бандла нет требований к схеме их хранения.

Разрешите гостям POST на маршрут `user-login-badge` (путь `/login/badge` относительно префикса импорта). Бандл добавляет аутентификатор к выбранному firewall и форму на страницу входа. Для своего шаблона подключите `@DvAuth/auth/_badge.html.twig` при `badge_login`. Сканер с эмуляцией клавиатуры передаёт код в поле `_badge`. Для QR используйте URL страницы входа с фрагментом `#badge=` и URL-кодированным значением. Скрипт удаляет фрагмент из адресной строки. Автоматическая отправка разрешена только при `Sec-Fetch-Site: none`. В остальных случаях пользователь подтверждает вход кнопкой.

Форма передаёт `_csrf_token` с идентификатором `badge-authenticate`. По умолчанию лимит составляет 30 попыток в минуту с IP. Для изменения лимита настройте `framework.rate_limiter.badge_login`. Сервис `limiter.badge_login` можно использовать и в других точках входа приложения.

После входа по бейджу Symfony хранит в сессии `RememberMeToken`. Проверка `IS_AUTHENTICATED_REMEMBERED` проходит, а `IS_AUTHENTICATED_FULLY` требует повторного входа. Роли пользователя сохраняются. Для этого режима не нужно включать `remember_me` в firewall. Вход по бейджу не создаёт постоянную cookie.

Бандл применяет одинаковые правила к входу по бейджу и сессиям, восстановленным из remember-me cookie. В профиле можно редактировать обычные поля, например имя. Для изменения пароля или email, управления Passkey и OAuth и удаления аккаунта нужен `IS_AUTHENTICATED_FULLY`. Ссылка в профиле открывает страницу подтверждения входа и возвращает пользователя в профиль после успешной авторизации. Приложение самостоятельно задаёт права на административные операции.

Для отзыва действующих сессий приложение может сравнить атрибут токена `Druidvav\AuthBundle\Security\BadgeAuthenticator::TOKEN_HASH` (SHA-256 кода в hex) с актуальным значением при каждом запросе. Не записывайте код и тело запроса в журналы.

## Удаление аккаунта

Удаление выключено по умолчанию. Для включения задайте `account_deletion: true` в `config/packages/dv_auth.yaml` вместе с `user_class` и `user_repository`. Класс пользователя реализует `Druidvav\AuthBundle\Contract\DeletableUserInterface`, а репозиторий реализует `Druidvav\AuthBundle\Contract\AccountDeletionRepositoryInterface`.

```yaml
dv_auth:
    user_class: App\Entity\User
    user_repository: App\Repository\UserRepository
    account_deletion: true
```

Внедрите сервис `Druidvav\AuthBundle\Deletion\AccountDeletion` в обработчики приложения. Метод `schedule($user)` планирует удаление через неделю и при подключённой почте отправляет уведомление по email. Метод `cancel($user)` отменяет запланированное удаление. При отключённой функции попытки запланировать или отменить удаление завершаются исключением.

Когда удаление включено, бандл регистрирует команду `symfony console dv-auth:delete-due-accounts`. Настройте её периодический запуск в планировщике приложения или через cron. Команда вызывает `deleteDueAccounts($logger)`, а фактическое удаление выполняет репозиторий.

Если подключён [веб-интерфейс бандла](README.md#веб-вход), при включённом удалении общий импорт добавляет маршрут `user-remove`. Вошедший пользователь может запланировать или отменить своё удаление. Обе операции требуют POST и токен CSRF. После сохранения выполняется переход на маршрут `dv_auth.account_route` (по умолчанию `user-account`). Шаблон страницы можно переопределить в `templates/bundles/DvAuthBundle/deletion/remove.html.twig`.

Для показа ссылки на `user-remove` при включённом удалении передайте параметр контейнера `dv_auth.account_deletion` в Twig через `config/packages/twig.yaml`.

```yaml
twig:
    globals:
        account_deletion: '%dv_auth.account_deletion%'
```
