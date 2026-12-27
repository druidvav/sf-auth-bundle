# Вход

## Провайдер пользователей

`Druidvav\AuthBundle\Security\UserProvider` загружает пользователя по email при входе и по ID при восстановлении сессии. Репозиторий реализует `Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface` и возвращает `null`, если пользователь не найден. При смене алгоритма хеширования провайдер сохраняет новый хеш в транзакции Doctrine ORM. Для провайдера установите `doctrine/orm` и зарегистрируйте сервис в приложении.

Пример для `config/services.yaml` с включённым autowire для менеджера сущностей.

```yaml
services:
    Druidvav\AuthBundle\Security\UserProvider:
        arguments:
            $repository: '@App\Repository\UserRepository'
            $userClass: 'App\Entity\User'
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

`UserChecker` проверяет `isLoginAllowed()` до входа. Приложение может расширить его и переопределить `checkPostAuth()`. `PasswordGenerator::generate()` возвращает строку из 16 шестнадцатеричных символов.

## Программный вход

Сервис `Druidvav\AuthBundle\Security\ProgrammaticLogin` используется там, где приложение уже подтвердило личность пользователя. Вызывающий код выполняет эту проверку до вызова `authenticate()`. Например, приложение проверяет ответ OAuth-провайдера или завершает регистрацию.

Приложение передаёт сервису имя firewall, его `UserCheckerInterface`, хранилище токенов и стандартный `RememberMeHandlerInterface` Symfony. Сервис вызывает `checkPreAuth()` до установки токена и преобразует `DisabledException` в `UserNotFoundException`. По умолчанию `authenticate($user)` не выпускает cookie. При вызове `authenticate($user, rememberMe: true)` обработчик создаёт remember-me cookie по настройкам firewall текущего запроса.

Зарегистрируйте сервис в `config/services.yaml`. Пример предполагает включённый autowire.

```yaml
services:
    Druidvav\AuthBundle\Security\ProgrammaticLogin:
        arguments:
            $userChecker: '@Druidvav\AuthBundle\Security\UserChecker'
            $firewallName: 'main'
```
