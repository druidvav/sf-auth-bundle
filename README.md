# druidvav/auth-bundle

Symfony-бандл для входа и подготовки писем аккаунта. Требует PHP 8.4 и Symfony 7.4 или 8.x.

## Возможности

- [Провайдер](SECURITY.md) для загрузки пользователя, проверки доступа и обновления хеша пароля.
- [Программный вход](SECURITY.md#программный-вход) после проверки личности.
- [Письма аккаунта](EMAIL.md) и подписанные ссылки для подтверждения адреса и восстановления пароля.
- [Шаблоны писем](TEMPLATES.md) с возможностью переопределения в приложении.

## Подключение

Зарегистрируйте `Druidvav\AuthBundle\DvAuthBundle` после `DvEmailBundle` в файле `config/bundles.php`. Реализуйте `Contract\AuthUserInterface` в классе пользователя. Метод `getUserIdentifier()` должен возвращать email.

Бандл регистрирует `UserChecker`, `PasswordGenerator`, `AuthMailer`, `AccountEmailFactory` и `AccountLinkSigner`. Порядок подключения провайдера и программного входа описан в [документации безопасности](SECURITY.md).

При переходе с версии 0.1 добавьте `AuthUserInterface` в класс пользователя, передаваемого в `AccountEmailFactory` и `AccountLinkSigner`. Подписанные ссылки из версии 0.1 действуют до истечения их срока при прежнем секрете и состоянии аккаунта.

## Проверки

С установленными зависимостями запустите `symfony php tests/account-link-signer.php` и `symfony php tests/auth-services.php`. Для проверки провайдера нужен Doctrine ORM. Тест использует подмену менеджера сущностей в памяти.
