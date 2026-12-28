# druidvav/auth-bundle

Symfony-бандл для входа и подготовки писем аккаунта. Требует PHP 8.4 и Symfony 7.4 или 8.x.

## Возможности

- [Веб-вход](#веб-вход) по паролю со страницей входа и сменой аккаунта.
- [Провайдер](SECURITY.md) для загрузки пользователя, проверки доступа и обновления хеша пароля.
- [OAuth](OAUTH.md) с одноразовым состоянием запроса и проверкой привязки аккаунта.
- [Регистрация](#регистрация) по email и паролю с подтверждением адреса.
- [Программный вход](SECURITY.md#программный-вход) после проверки личности.
- [Удаление аккаунта](SECURITY.md#удаление-аккаунта) с отложенным исполнением и возможностью отмены.
- [Восстановление аккаунта](RECOVERY.md) с готовыми страницами сброса пароля и подтверждения email.
- [Письма аккаунта](EMAIL.md) и подписанные ссылки для подтверждения адреса и восстановления пароля.
- [Шаблоны писем](TEMPLATES.md) с возможностью переопределения в приложении.

## Подключение

Зарегистрируйте `Druidvav\AuthBundle\DvAuthBundle` после `DvEmailBundle` в файле `config/bundles.php`. Реализуйте `Contract\AuthUserInterface` в классе пользователя. Метод `getUserIdentifier()` должен возвращать email.

Бандл регистрирует `UserChecker`, `PasswordGenerator`, `AuthMailer`, `AccountEmailFactory` и `AccountLinkSigner`. Настройте нужные сервисы в `config/packages/dv_auth.yaml`.

```yaml
dv_auth:
    user_class: App\Entity\User
    user_repository: App\Repository\UserRepository
    firewall: main
```

`user_class` и `user_repository` подключают провайдер пользователей. `firewall` подключает программный вход. Если эти сервисы уже объявлены в `config/services.yaml`, перенесите настройки в `dv_auth` и удалите прежние объявления. Настройка Symfony Security, проверка пользователя и включение удаления описаны в [документации безопасности](SECURITY.md).

Для писем аккаунта заполните секцию `dv_auth.email` по примеру в [документации писем](EMAIL.md).

## Веб-вход

Для готовых страниц входа и восстановления укажите общие настройки в `config/packages/dv_auth.yaml`. `success_route` используется после входа без сохранённой цели и на странице подтверждения email.

```yaml
dv_auth:
    user_class: App\Entity\User
    user_repository: App\Repository\UserRepository
    firewall: main
    success_route: homepage
    memcached_service: app.memcached
    email:
        project_name: Example
        project_domain: example.com
        support_email: support@example.com
```

Репозиторий реализует `AccountRecoveryRepositoryInterface`. Импортируйте маршруты бандла с нужным URL-префиксом и удалите прежние обработчики тех же маршрутов. Импорт включает вход, выход, смену аккаунта, регистрацию и [восстановление](RECOVERY.md). Маршруты OAuth подключаются по настройкам.

```yaml
app_auth:
    resource: '@DvAuthBundle/config/routes.php'
    prefix: /user
```

Объявите firewall с именем из `dv_auth.firewall` в `config/packages/security.yaml` и настройте провайдер пользователей. Бандл дополняет этот firewall проверкой пользователя, входом по паролю с CSRF, обработчиком успешного входа и выходом. Явные настройки firewall имеют приоритет. Страница входа использует `skeleton.twig` приложения с блоками `bodyArgs` и `body`. Переопределить шаблон можно через `templates/bundles/DvAuthBundle/auth/login.html.twig`. На странице подтверждения пароля для запомненной сессии доступна смена аккаунта. На странице входа без сессии показана ссылка на регистрацию.

Веб-конфигурация всегда включает восстановление. Секция `recovery` нужна для изменения [лимитов отправки](RECOVERY.md#лимиты-отправки). Для другого общего хранилища используйте `cache_pool` и `lock_factory` вместо `memcached_service`. Для входа через OAuth настройте `dv_auth.oauth` и подключите [сущность привязки](OAUTH.md#готовые-маршруты). При переходе со старой секции `oauth` перенесите маршрут после входа и настройки хранилища на верхний уровень `dv_auth`, а для собственного маршрута кабинета задайте там `account_route`.

При переходе с версии 0.1 добавьте `AuthUserInterface` в класс пользователя, передаваемого в `AccountEmailFactory` и `AccountLinkSigner`. Подписанные ссылки из версии 0.1 действуют до истечения их срока при прежнем секрете и состоянии аккаунта.

## Регистрация

Для регистрации пользователь реализует `Druidvav\AuthBundle\Contract\RegistrationUserInterface` и имеет публичный конструктор без обязательных аргументов. Веб-конфигурация подключает `user-register` и `user-register-result`. Страницы можно переопределить в `templates/bundles/DvAuthBundle/registration/`. Кнопка «Продолжить» на странице результата ведёт на `dv_auth.success_route`.

Приложение может добавлять поля через расширение типа `Druidvav\AuthBundle\Form\RegistrationForm`. Порядок вывода задаёт опция `priority`. У email, имени, пароля и кнопки отправки приоритеты 50, 40, 20 и 0 соответственно.

Пользователь и изменения подписчиков `Druidvav\AuthBundle\Event\UserRegistrationEvent` сохраняются в одной транзакции. Подпишитесь на это событие, чтобы записать согласие или событие аудита. Письмо подтверждения отправляется после сохранения пользователя на текущей локали переводчика. После успешной отправки бандл выполняет вход.

Если модель реализует `Druidvav\AuthBundle\Contract\LocaleAwareUserInterface`, бандл перед сохранением нового аккаунта присваивает ему текущую локаль переводчика. Это действует при регистрации по паролю и через OAuth. Модели с фиксированной локалью продолжают возвращать её из `getLocale()`. Письмо о регистрации в обоих случаях использует текущий язык переводчика.

При обновлении модели, которая получала локаль через `OAuthUserInterface::setLocale()`, добавьте `LocaleAwareUserInterface` в список реализуемых интерфейсов, чтобы сохранить это поведение.

Форма проверяет email в строгом режиме Symfony Validator и ограничивает число попыток регистрации с одного IP. По умолчанию доступны пять запросов за час. Укажите своё ограничение в `dv_auth.registration` с ключами `limit` и `interval`, где `interval` задан в секундах.

## Проверки

С установленными зависимостями запустите `symfony php tests/account-link-signer.php`, `symfony php tests/config.php`, `symfony php tests/auth-services.php`, `symfony php tests/deletion.php`, `symfony php tests/registration.php` и `symfony php tests/recovery-limiter.php`. Проверка конфигурации читает определения контейнера без его компиляции. Для проверки провайдера нужен Doctrine ORM. Тест использует подмену менеджера сущностей в памяти.
