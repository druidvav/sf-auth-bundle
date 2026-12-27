# druidvav/auth-bundle

Symfony-бандл для программного входа и подготовки писем аккаунта. Требует PHP 8.4 и Symfony 7.4 или 8.x.

## Возможности

- [Программный вход](SECURITY.md) после проверки личности, установка токена Symfony и создание remember-me cookie.
- [Письма аккаунта](EMAIL.md) и подписанные ссылки для подтверждения адреса и восстановления пароля.
- [Шаблоны писем](TEMPLATES.md) с возможностью переопределения в приложении.

## Подключение

Зарегистрируйте `Druidvav\AuthBundle\DvAuthBundle` после `DvEmailBundle` в `config/bundles.php`. Бандл автоматически регистрирует фабрику писем и сервис подписанных ссылок. Для программного входа укажите сервис проверки пользователя и имя firewall в `config/services.yaml`. Пример предполагает включённый autowire.

```yaml
services:
    Druidvav\AuthBundle\Security\ProgrammaticLogin:
        arguments:
            $userChecker: '@App\Security\UserChecker'
            $firewallName: 'main'
```
