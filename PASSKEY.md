# Ключи доступа (WebAuthn)

Укажите домен без схемы, порта и пути. Для отображаемого названия сервиса задайте `passkey.rp_name`. По умолчанию используется `email.project_name`, а при отсутствии почты — `passkey.rp_id`. Без почты доступны привязка ключей и вход для существующих пользователей.

```yaml
dv_auth:
    passkey:
        entity_class: App\Entity\UserPasskey
        rp_id: example.com
        rp_name: Example
        allow_linking: true
        allow_registration: false
```

| `allow_linking` | `allow_registration` | Доступные действия |
|---|---|---|
| false | false | Passkey выключен. Это значение по умолчанию |
| true | false | Можно добавить ключ в профиле и входить по ключу |
| false | true | Можно создать аккаунт с ключом и входить по нему. Привязка дополнительных ключей выключена |
| true | true | Доступны оба варианта |

Для `allow_registration: true` общая настройка `dv_auth.registration.enabled` должна оставаться включённой. Если включён хотя бы один вариант, пользователь может управлять уже добавленными ключами. Маршруты подключаются через обычный импорт бандла. Существующие способы входа остаются доступными.

## Хранение

Перед включением примените [SQL для PostgreSQL](sql/user_passkey.sql) в базе приложения. Пример предполагает таблицу пользователей `user_auth` с целочисленным первичным ключом `id`. Удаление аккаунта удаляет и связанные записи ключей.

Одна строка `user_passkey` соответствует одному ключу. `credential_id` уникален во всей таблице. Индекс по `user_id` позволяет получить все ключи пользователя. `user_handle` хранит идентификатор пользователя WebAuthn, `credential_source` содержит JSON с данными для проверки подписи, `name` задаёт отображаемое имя ключа. Закрытый ключ остаётся у аутентификатора. `created_time` обязателен, `last_used_time` остаётся `NULL` до первого входа.

```php
namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Entity\AbstractUserPasskey;

#[ORM\Entity]
#[ORM\Table(name: 'user_passkey')]
class UserPasskey extends AbstractUserPasskey
{
    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    public function setUser(AuthUserInterface $user): static
    {
        if (!$user instanceof User) {
            throw new \InvalidArgumentException('Expected an application user.');
        }

        $this->user = $user;

        return $this;
    }

    public function getUser(): User
    {
        return $this->user;
    }
}
```

Репозиторий пользователя должен реализовывать `AccountRecoveryRepositoryInterface`. Модель ключа и пользователь используют один менеджер Doctrine. Для аудита бандл отправляет `PasskeyAddedEvent` и `PasskeyRemovedEvent` внутри транзакции. Если подключена почта, после привязки или удаления ключа пользователь получает уведомление.

## Требования к аккаунту

Для привязки к существующему аккаунту поле пароля можно оставить обязательным. Перед включением регистрации с ключом убедитесь, что модель допускает `NULL` в поле пароля и новый пользователь без пароля возвращает `null` из `getPassword()`. Для remember-me у такого пользователя задайте непустое значение свойства подписи, которое меняется после установки первого пароля. Оставьте способ восстановления через подтверждённый email.

## Домен и вход

По умолчанию разрешён только источник `https://example.com` для указанного выше `rp_id`. Для другого порта или разрешённых поддоменов задайте полный список `origins`. Не определяйте его из заголовка Host. Изменение `rp_id` после создания ключей может лишить пользователей доступа к ним.

При входе по ключу браузер предлагает выбрать аккаунт. Сервер проверяет ответ по открытому ключу и завершает вход через Symfony Security.

Для добавления и удаления ключей требуется полный вход в текущей сессии (`IS_AUTHENTICATED_FULLY`). Вход только по cookie remember-me и режим подмены пользователя не дают такого права. Создание ключа пользователь подтверждает в браузере. Удалить последний ключ можно при наличии пароля или доступной привязки OAuth.

Одноразовое задание WebAuthn действует пять минут. Бандл использует настроенные Symfony Cache и Lock. Публичные маршруты получения и проверки задания входа имеют раздельные лимиты по 20 запросов за 10 минут на IP. Если в приложении действует Content Security Policy, разрешите выполнение скрипта профиля и входа согласно политике приложения.
