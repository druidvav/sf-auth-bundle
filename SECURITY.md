# Программный вход

Сервис `Druidvav\AuthBundle\Security\ProgrammaticLogin` используется там, где приложение уже подтвердило личность пользователя. Вызывающий код выполняет эту проверку до вызова `authenticate()`. Например, приложение проверяет ответ OAuth-провайдера или завершает регистрацию.

Приложение передаёт сервису имя firewall, его `UserCheckerInterface`, хранилище токенов и стандартный `RememberMeHandlerInterface` Symfony. Сервис вызывает `checkPreAuth()` до установки токена и преобразует `DisabledException` в `UserNotFoundException`. По умолчанию `authenticate($user)` не выпускает cookie. При вызове `authenticate($user, rememberMe: true)` обработчик создаёт remember-me cookie по настройкам firewall текущего запроса.
