# Sarmacja OAuth Client

Biblioteka PHP dla serwerowych aplikacji korzystających z OAuth 2.0, OpenID Connect i API v2 Sarmacji.

Pakiet obsługuje Authorization Code z PKCE S256, wymianę i odświeżanie tokenów, weryfikację podpisu ID Token przez JWKS oraz uwierzytelnione żądania JSON do API. Wymaga klienta OAuth typu **Confidential**.

## Instalacja z publicznego repozytorium GitHub

Repozytorium pakietu: [levengothon-bot/sarmacja-oauth-client](https://github.com/levengothon-bot/sarmacja-oauth-client).

```sh
composer config repositories.sarmacja-oauth-client '{"type":"vcs","url":"https://github.com/levengothon-bot/sarmacja-oauth-client","no-api":true}'
composer require --prefer-source sarmacja/oauth-client:^1.0
```

Opcje `no-api` i `--prefer-source` pozwalają Composerowi pobrać pakiet przez
Git zamiast korzystać z GitHub API i archiwum ZIP. Wymagają zainstalowanego
Gita. Jeśli nie możesz użyć Gita, poczekaj na odnowienie limitu GitHub API
albo skonfiguruj token dostępu.

Composer automatycznie zainstaluje zależności pakietu:

- `league/oauth2-client` — przepływ OAuth i PKCE,
- `guzzlehttp/guzzle` — komunikacja HTTP,
- `firebase/php-jwt` — weryfikacja podpisu ID Token.

Wpis `repositories` jest konfiguracją projektu instalującego pakiet. Po publikacji w Packagist będzie można pominąć konfigurację VCS i instalować pakiet samą komendą `composer require`.

## Szybki start

```php
use Sarmacja\OAuthClient\OAuthClient;
use Sarmacja\OAuthClient\OAuthSession;

$oauth = new OAuthClient(
    'https://www.sarmacja.org',
    $_ENV['SARMACJA_OAUTH_CLIENT_ID'],
    $_ENV['SARMACJA_OAUTH_CLIENT_SECRET'],
    $_ENV['SARMACJA_OAUTH_REDIRECT_URI'],
);

ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
$session = new OAuthSession($oauth);

header('Location: ' . $session->beginLogin(['openid', 'profile']), true, 302);
exit;
```

Aby buforować JWKS między żądaniami, przekaż opcjonalną implementację
`Psr\SimpleCache\CacheInterface` jako nazwany argument `jwksCache`. Przy wielu
workerach PHP użyj współdzielonego magazynu, na przykład Redis lub APCu.
Czas życia wpisu wynika z `Cache-Control: max-age`; jeśli nagłówek go nie
określa, wynosi pięć minut, maksymalnie godzinę. Nieznany klucz z bufora
powoduje odświeżenie, ograniczone do jednego żądania na wystawcę w ciągu
30 sekund. PSR-16 nie zapewnia atomowej blokady, dlatego równoczesne braki
w buforze mogą nadal wywołać kilka żądań JWKS. Bez przekazanego bufora JWKS
jest pobierany przy każdej weryfikacji.

Po powrocie z `/oauth/authorize` helper porównuje `state`, wymienia kod z PKCE,
weryfikuje ID Token przez JWKS i zapisuje tożsamość oraz tokeny w sesji:

```php
$identity = $session->completeLogin($_GET['code'], $_GET['state']);
```

Pobranie access tokenu automatycznie odświeża go, gdy zbliża się wygaśnięcie,
i zapisuje w sesji nowy refresh token po rotacji:

```php
$accessToken = $session->accessToken();
$identity = $session->identity();
```

CSRF formularza można obsłużyć helperem. Formularz nadal musi wysłać ukryte pole:

```php
$csrfToken = $session->csrfToken();
$session->validateCsrfToken($_POST['csrf_token'] ?? null);
```

`validateCsrfToken()` zgłasza `CsrfValidationException`, gdy token jest nieprawidłowy.
`logout()` usuwa dane OAuth z własnej przestrzeni sesji pakietu.

Helper wymaga wcześniej uruchomionej natywnej sesji PHP, ale celowo nie ustawia
jej ciasteczka. Aplikacja musi skonfigurować flagi `Secure`, `HttpOnly` i
`SameSite` przed `session_start()`. Nie zapisuj `client_secret`, access tokenu
ani refresh tokenu w HTML, JavaScript ani publicznym repozytorium.

## Service Account

Zaufana aplikacja serwerowa może pobrać token bez logowania mieszkańca, jeśli
Service Account został włączony w konfiguracji aplikacji OAuth instytucji.
Token Client Credentials nie zawiera refresh tokenu. Jest ograniczony do
odczytowych endpointów API v2: `users`, `users/filtered`, `press`,
`press/feed/{feed_id}`, `press/limited/{feed_id}`, `forum/province-activity`,
`forum/hearts`, `geo/provinces`, `geo/cities`, `geo/province-cities`,
`institutions` oraz `cwirek/hash`, a także do `POST /transfers/from-institution`.
Ten przelew wymaga tokenu Service Account (token użytkownika jest odrzucany) i
obciąża wyłącznie konto instytucji przypisanej do aplikacji:

```php
$serviceClient = new OAuthClient(
    'https://www.sarmacja.org',
    $_ENV['SARMACJA_CLIENT_ID'],
    $_ENV['SARMACJA_CLIENT_SECRET'],
);

$tokens = $serviceClient->clientCredentialsToken();
$provinces = $serviceClient->getJson('geo/provinces', $tokens->accessToken);

// Wykonuj wyłącznie po świadomym zleceniu przelewu przez aplikację.
$transfer = $serviceClient->postForm(
    'transfers/from-institution',
    $tokens->accessToken,
    ['recipient' => 'A0001', 'amount' => '1.00', 'title' => 'Przelew aplikacji'],
    bin2hex(random_bytes(16)),
);
```

Token jest krótkotrwały; pobierz nowy przez `clientCredentialsToken()` po jego
wygaśnięciu. Przelew wymaga unikalnego `Idempotency-Key`; ponawiając to samo
żądanie po błędzie sieci, zachowaj i użyj ponownie ten sam klucz. Pozostałe
operacje wykonywane w imieniu mieszkańca nadal wymagają tokenu użytkownika.

## API v2

Każdy endpoint API wymaga ważnego access tokenu Bearer, również te bez dodatkowego scope:

```php
// GET bez dodatkowego scope; nadal wymaga access tokenu.
$provinces = $oauth->getJson('geo/provinces', $tokens->accessToken);

// GET danych zalogowanego użytkownika; wymaga users:read i users:balance:read.
$profile = $oauth->getJson(
    'users/' . rawurlencode($identity->subject),
    $tokens->accessToken,
);

// POST wymaga właściwego scope oraz unikalnego Idempotency-Key.
$result = $oauth->postForm(
    'notifications',
    $tokens->accessToken,
    ['recipient' => $identity->subject, 'message' => 'Wiadomość'],
    bin2hex(random_bytes(16)),
);
```

`postForm()` akceptuje formularz `application/x-www-form-urlencoded`, zgodnie z kontraktem API. Ponawiając identyczne żądanie po błędzie sieci, zachowaj i ponownie użyj dokładnie tego samego `Idempotency-Key`; dla nowej operacji wygeneruj nowy klucz. Błędy HTTP API zgłaszane są jako `ApiException` z dostępnymi `statusCode` i `responseBody`.

Lista endpointów i wymaganych scope: `https://www.sarmacja.org/api/v2/integracja/renderDoc`.

## Wymagania i ograniczenia

- PHP 8.2 lub nowszy oraz rozszerzenia `json` i `openssl`.
- Aplikacja musi działać po stronie serwera przez HTTPS.
- Zarejestruj dokładny HTTPS `redirect_uri` w panelu instytucji.
- Wystawca nie obsługuje obecnie parametru OIDC `nonce`; biblioteka nie dodaje go do żądań autoryzacji.
- Czas systemowy serwera aplikacji powinien być zsynchronizowany.
- `OAuthSession` przechowuje tokeny i stan OAuth w natywnej sesji PHP oraz udostępnia obsługę CSRF; aplikacja nadal odpowiada za bezpieczne ustawienie i uruchomienie sesji, umieszczenie tokenu w formularzu oraz wywołanie walidacji przy zapisie.
- Dla innych backendów sesji lub trwałego magazynu tokenów użyj bezstanowego `OAuthClient` i zaimplementuj ten adapter w aplikacji.

## Testy

```sh
composer install
composer test
```
