# druidvav/auth-bundle

Symfony-бандл для входа и подготовки писем аккаунта. Требует PHP 8.4 и Symfony 7.4 или 8.x.

## Возможности

- [Провайдер](SECURITY.md) для загрузки пользователя, проверки доступа и обновления хеша пароля.
- [OAuth](OAUTH.md) с одноразовым состоянием запроса и проверкой привязки аккаунта.
- [Программный вход](SECURITY.md#программный-вход) после проверки личности.
- [Удаление аккаунта](SECURITY.md#удаление-аккаунта) с отложенным исполнением и возможностью отмены.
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

Для OAuth настройте `dv_auth.oauth` и подключите [маршруты и сущность привязки](OAUTH.md#готовые-маршруты). Создание новых аккаунтов через OAuth включается отдельно.

Для писем аккаунта заполните секцию `dv_auth.email` по примеру в [документации писем](EMAIL.md).

При переходе с версии 0.1 добавьте `AuthUserInterface` в класс пользователя, передаваемого в `AccountEmailFactory` и `AccountLinkSigner`. Подписанные ссылки из версии 0.1 действуют до истечения их срока при прежнем секрете и состоянии аккаунта.

## Проверки

С установленными зависимостями запустите `symfony php tests/account-link-signer.php`, `symfony php tests/config.php`, `symfony php tests/auth-services.php` и `symfony php tests/deletion.php`. Проверка конфигурации читает определения контейнера без его компиляции. Для проверки провайдера нужен Doctrine ORM. Тест использует подмену менеджера сущностей в памяти.
