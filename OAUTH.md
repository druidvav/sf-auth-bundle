# OAuth

Секция `dv_auth.oauth` включает сервисы `OAuthBrowserState`, `OAuthStateStore` и `OAuthAccountResolver`. В качестве хранилища можно указать существующий сервис `Memcached`. Бандл создаст для него отдельный пул Symfony Cache и фабрику блокировок Symfony Lock.

```yaml
dv_auth:
    oauth:
        memcached_service: app.memcached
```

Для другого общего хранилища укажите идентификаторы готового пула Symfony Cache и фабрики Symfony Lock.

```yaml
dv_auth:
    oauth:
        cache_pool: oauth.state.cache
        lock_factory: oauth.state.lock_factory
```

Все процессы, принимающие запросы, должны использовать общее хранилище кеша и общие блокировки. Примеры на основе памяти процесса подходят только для тестов.

## Готовые маршруты

Готовый контроллер поддерживает Google и Apple. Установите и настройте `druidvav/simple-oauth-bundle`, указав `user-oauth-connect` как маршрут возврата. Для форм привязки и отвязки включите Symfony CSRF и установите `symfony/expression-language`. Для хранения привязок подключите DoctrineBundle и Doctrine ORM. Включите Symfony Validator.

Класс пользователя должен реализовать `Druidvav\AuthBundle\Contract\OAuthUserInterface`. Он расширяет `AuthUserInterface` методами `setLocale()`, `getFullName()` и `setFullName()`. Репозиторий использует поля пользователя `id`, `email`, `password` и `active`. При отвязке OAuth проверяет `active` и `password` под блокировкой строки пользователя.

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
    #[ORM\JoinColumn(name: 'user_id', nullable: false)]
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

В секции `dv_auth` задайте `user_class`, `user_repository` и `firewall`. В секции `dv_auth.oauth` укажите класс сущности привязки и маршрут после входа.

```yaml
dv_auth:
    user_class: App\Entity\User
    user_repository: App\Repository\UserRepository
    firewall: main
    oauth:
        memcached_service: app.memcached
        entity_class: App\Entity\UserOAuth
        success_route: homepage
```

По умолчанию OAuth позволяет входить в существующие аккаунты. Чтобы разрешить создание аккаунтов, установите `allow_registration: true` в `dv_auth.oauth` и заполните `dv_auth.email`. Обе сущности должны иметь публичный конструктор без обязательных аргументов. У нового пользователя `password` должен быть `null`. Для строгой проверки email установите `egulias/email-validator`. Пользователь и первая привязка сохраняются в одной операции. После сохранения бандл отправляет событие `Druidvav\AuthBundle\Event\OAuthUserRegistered`, затем письмо о регистрации.

Если приложение использует другие имена маршрутов входа и профиля, задайте `login_route` и `account_route`. По умолчанию контроллер использует `user-login` и `user-account`. Чтобы продолжить отдельный запрос приложения после успешного входа, можно передать сервис `OAuthContinuationInterface` в `continuation`.

Импортируйте маршруты бандла и укажите нужный префикс URL.

```yaml
app_oauth:
    resource: '@DvAuthBundle/config/routes/oauth.php'
    prefix: /user
```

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
