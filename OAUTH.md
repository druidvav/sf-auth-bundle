# OAuth

Секция `dv_auth.oauth` дополняет [конфигурацию веб-входа](README.md#веб-вход) сервисами `OAuthBrowserState`, `OAuthStateStore` и `OAuthAccountResolver`. Состояние OAuth и блокировки используют верхнеуровневые настройки хранилища `dv_auth`. С `memcached_service` бандл создаёт отдельный пул Symfony Cache для состояния OAuth. Все процессы, принимающие запросы, должны использовать общее хранилище кеша и общие блокировки.

## Хранение

[Схема PostgreSQL для новой установки](sql/user_oauth.sql) предполагает `user_auth(id INTEGER PRIMARY KEY)`. Каждая строка `user_oauth` связывает пользователя с внешним аккаунтом. `service` содержит имя сервиса из конфигурации. Репозиторий ищет аккаунт по паре `resource_owner` и `external_id`. Уникальное ограничение не даёт привязать один внешний аккаунт к двум пользователям. Перед добавлением ограничения в существующую таблицу проверьте, нет ли дубликатов.

`external_name` и `external_email` хранят данные профиля. При отсутствии адреса у новой привязки сервис записывает пустую строку. `access_token` хранит JSON с токенами провайдера, включая refresh token при наличии. Ограничьте доступ к этому полю. `created_time` и `updated_time` заполняет сущность.

## Готовые маршруты

Готовый контроллер поддерживает Google и Apple. Установите и настройте `druidvav/simple-oauth-bundle`, указав `user-oauth-connect` как маршрут возврата. Для форм привязки и отвязки включите Symfony CSRF и установите `symfony/expression-language`. Для хранения привязок подключите DoctrineBundle и Doctrine ORM. Включите Symfony Validator.

Класс пользователя должен реализовать `Druidvav\AuthBundle\Contract\OAuthUserInterface`. Он расширяет контракт `RegistrationUserInterface`. Если модель сохраняет язык пользователя, подключите [необязательный интерфейс локали](README.md#регистрация). Репозиторий использует поля пользователя `id`, `email`, `password` и `active`. При отвязке OAuth проверяет `active` и `password` под блокировкой строки пользователя.

Создайте сущность привязки на базе `AbstractUserOAuth` и сопоставьте её полю `user` класс пользователя приложения. Обе сущности должны использовать один менеджер Doctrine. При включённом `auto_mapping` DoctrineBundle находит базовый класс автоматически. При явной настройке сопоставлений добавьте `DvAuthBundle: { type: attribute, is_bundle: true }` в список `mappings` нужного менеджера.

```php
namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Entity\AbstractUserOAuth;

#[ORM\Entity]
#[ORM\Table(name: 'user_oauth')]
class UserOAuth extends AbstractUserOAuth
{
    #[ORM\ManyToOne(targetEntity: User::class)]
    #[ORM\JoinColumn(name: 'user_id', nullable: false, onDelete: 'CASCADE')]
    private User $user;

    public function getUser(): User
    {
        return $this->user;
    }

    public function setUser(OAuthUserInterface $user): static
    {
        if (!$user instanceof User) {
            throw new \InvalidArgumentException('Expected an application user.');
        }

        $this->user = $user;

        return $this;
    }
}
```

Добавьте секцию `oauth` в настройки веб-входа.

```yaml
dv_auth:
    oauth:
        entity_class: App\Entity\UserOAuth
```

По умолчанию OAuth позволяет входить в существующие аккаунты. Чтобы разрешить создание аккаунтов, установите `allow_registration: true` в `dv_auth.oauth` и заполните `dv_auth.email`. Обе сущности должны иметь публичный конструктор без обязательных аргументов. У нового пользователя `password` должен быть `null`. Пользователь и первая привязка сохраняются в одной операции. После сохранения бандл отправляет событие `Druidvav\AuthBundle\Event\OAuthUserRegistered`, затем письмо о регистрации.

Контроллер использует маршруты `user-login` и `user-account`. Для другого маршрута профиля укажите `dv_auth.account_route`. После успешного входа контроллер использует сохранённую цель или `dv_auth.success_route`. Чтобы продолжить отдельный запрос приложения после успешного входа, можно передать сервис `OAuthContinuationInterface` в `continuation`.

При заданной секции `oauth` маршруты OAuth входят в [общий импорт бандла](README.md#веб-вход). Страница входа показывает кнопки для Google и Apple по списку провайдеров, настроенных в `druidvav/simple-oauth-bundle` с идентификаторами `google` и `apple`. Блок `alternative_login` в шаблоне входа можно переопределить.

Ссылки на вход используют `user-oauth-redirect`, формы привязки и отвязки используют `user-oauth-link` и `user-oauth-unlink`. Внешний провайдер возвращает пользователя на `user-oauth-connect`. Маршрут `user-oauth-link-complete` завершает привязку Apple после межсайтового POST.

## Собственный контроллер

### Начало и завершение входа

В HTTPS-маршруте начала входа создайте запрос через `OAuthBrowserState` и установите выданную cookie на ответ с перенаправлением.

```php
$challenge = $browserState->issue($provider);
$response = $this->redirectToProvider($provider, $challenge->state);
$response->headers->setCookie($challenge->cookie);

return $response;
```

Передайте провайдеру только строку `state`. Cookie содержит отдельный случайный секрет и действует 10 минут. У каждого `state` своя cookie с префиксом `__Host-`, флагами `Secure`, `HttpOnly`, `SameSite=None`, путём `/` и без атрибута `Domain`. Это позволяет вернуть секрет при межсайтовом POST, в том числе Apple `form_post`, и поддерживать вход в нескольких вкладках. Начало и завершение входа должны использовать один HTTPS-хост.

Для привязки укажите именованный аргумент `userId` с ID текущего полностью аутентифицированного пользователя. Для продолжения входа в приложение передайте `requestToken`. Запрос на привязку и отвязку должен исходить из защищённой от CSRF формы. Повторная попытка привязки для одного пользователя заменяет предыдущую.

До обмена кода на токены вызовите `$browserState->consume($request, $provider)`. Сервис читает `state` из query для GET и из формы для POST. Для подтверждения запроса используется соответствующая cookie и одноразовая запись `OAuthStateStore`. При результате `null` прекратите обработку и предложите начать заново. Перед отправкой ответа вызовите `$browserState->clear($request, $response)`, чтобы удалить cookie завершившегося запроса, в том числе при отказе провайдера.

- При наличии `userId` привязывайте профиль только к сохранённому аккаунту. Если на callback доступна сессия другого пользователя, прервите привязку.
- При наличии `requestToken` проверьте, что исходный запрос приложения ещё действителен.
- Если оба значения равны `null`, завершите обычный вход. Не определяйте действие по наличию сессии в момент возврата.

Для привязки через межсайтовый POST вызовите `$browserState->deferLink($provider, $state, $code, $user)` после проверки исходного `state`. Передайте провайдерский `code` и, если есть, исходную строку `user`. Установите новую cookie и верните `303` на маршрут продолжения с выданным `state`. Код и данные пользователя остаются в кеше. В GET-маршруте вызовите `$browserState->resumeLink($request, $provider)` и проверьте, нет ли сессии другого пользователя. Если сессии нет, используйте сохранённый ID уже подтверждённого при начале привязки аккаунта. Повторный вход для завершения привязки не требуется. Продолжение одноразовое, действует максимум 60 секунд в пределах исходного срока и отменяется новой попыткой привязки. После обработки удалите его cookie через `clear()`.

Старые запросы, начатые до перехода на этот формат, нужно начать заново. Очистка кеша также отменяет незавершённые запросы.

### Выбор аккаунта

Приложение получает профиль через клиент OAuth и создаёт `OAuthIdentity` с именем провайдера, внешним ID, именем, email и признаком подтверждения email. В качестве ID используйте стабильный идентификатор провайдера. Поле `emailVerified` заполняйте только по подтверждённым данным провайдера. Если соответствующий признак отсутствует, передавайте `false`.

```php
$user = $resolver->resolve(
    $identity,
    findLinkedAccount: $this->findLinkedUser(...),
    findByEmail: $this->findUserByEmail(...),
    saveBinding: $this->saveLink(...),
    register: $this->registerUser(...),
);
```

Сначала бандл ищет привязку по паре провайдера и внешнего ID. Для уже привязанного аккаунта повторная передача email не требуется. Если привязки нет, поиск по email возможен только для подтверждённого адреса провайдера. У найденной учётной записи адрес также должен быть подтверждён. При неоднозначном совпадении обработчик поиска должен прерывать операцию исключением.

Приложение может разрешить только вход существующих пользователей, опустив `register`. Для работы без постоянных привязок передайте функцию поиска привязки, возвращающую `null`, и опустите `saveBinding`. Регистрация получает email и `OAuthIdentity`, сохраняет нового пользователя и его привязку одной операцией и возвращает пользователя. Выполняйте вход только после успешного завершения операции.

Для явной привязки из профиля вызовите `$resolver->link($user, $identity, $findLinkedAccount, $saveBinding)`. Функция сохранения принимает пользователя и объект `OAuthIdentity`. Привязка к другому аккаунту вызывает `OAuthLinkedToAnotherUserException`. Для одновременных вызовов по одной внешней идентичности используется общая блокировка. Если метод вернул `null`, не создавайте сессию и не подтверждайте привязку.

## Проверки

`symfony php tests/oauth-state.php`, `symfony php tests/oauth-browser.php` и `symfony php tests/oauth-accounts.php` используют кеш, блокировки и тестовые данные в памяти.
