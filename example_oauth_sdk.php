<?php

declare(strict_types=1);

/*
 * Przykład serwerowej aplikacji PHP korzystającej z pakietu sarmacja/oauth-client.
 *
 * Instalacja:
 * 1. Utwórz poufną aplikację OAuth w panelu instytucji i zapisz client_id oraz
 *    client_secret. W trybie user wpisz dokładny HTTPS adres tego pliku jako
 *    Redirect URI. Tryb service_account nie wymaga Redirect URI.
 * 2. Repozytorium pakietu: https://github.com/levengothon-bot/sarmacja-oauth-client
 *    Uruchom polecenia w katalogu głównym projektu. Jeśli nie ma tam jeszcze
 *    pliku composer.json, najpierw utwórz go poleceniem:
 *
 *    composer init
 *
 *    Następnie dodaj źródło VCS i wymagane pakiety:
 *
 *    composer config repositories.sarmacja-oauth-client '{"type":"vcs","url":"https://github.com/levengothon-bot/sarmacja-oauth-client","no-api":true}'
 *    composer require --prefer-source sarmacja/oauth-client:^1.0 vlucas/phpdotenv:^5.0 symfony/cache:^7.0
 *
 *    Opcje no-api i --prefer-source pobierają pakiet przez Git zamiast GitHub API.
 *    Wymagają zainstalowanego Gita. Composer pobierze też zależności OAuth, HTTP i JWT.
 *    Tryb user wymaga też włączonego rozszerzenia APCu.
 * 3. Skopiuj ten plik do katalogu głównego aplikacji PHP. Utwórz tam plik .env:
 *
 *    SARMACJA_OAUTH_ISSUER=https://www.sarmacja.org
 *    SARMACJA_OAUTH_MODE=user
 *    SARMACJA_OAUTH_CLIENT_ID=WKLEJ_CLIENT_ID
 *    SARMACJA_OAUTH_CLIENT_SECRET=WKLEJ_TAJNY_SEKRET
 *    SARMACJA_OAUTH_REDIRECT_URI=https://moja-aplikacja.example/example_oauth_sdk.php
 *
 *    Aby uruchomić przykład bez logowania użytkownika, ustaw
 *    SARMACJA_OAUTH_MODE=service_account. W tym trybie Redirect URI można pominąć.
 * 4. W trybie user włącz scope openid i profile dla logowania,
 *    users:read oraz users:balance:read dla przykładu GET chronionego scope,
 *    a także user:notify dla przykładu POST. W trybie service_account włącz
 *    Service Account w panelu aplikacji; ten tryb nie wymaga scope użytkownika.
 * 5. Dopisz .env do .gitignore i uruchom aplikację wyłącznie przez HTTPS.
 * 6. Tryb user pokaże przycisk logowania. Tryb service_account pobierze dane
 *    bez logowania użytkownika.
 *
 * Odczyty bez dodatkowego scope nadal wymagają tokenu Bearer. Sekret i tokeny
 * pozostają po stronie serwera. OAuthSession obsługuje w trybie user state, PKCE,
 * zapis i rotację tokenów oraz CSRF formularza. Konfiguracja bezpiecznego
 * ciasteczka PHP nadal należy do aplikacji (patrz niżej).
 * Formularz POST korzysta też z Idempotency-Key; przy ponawianiu tej samej
 * próby klucz jest ten sam.
 */

use GuzzleHttp\Exception\GuzzleException;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use Sarmacja\OAuthClient\ApiException;
use Sarmacja\OAuthClient\AuthenticationRequiredException;
use Sarmacja\OAuthClient\CsrfValidationException;
use Sarmacja\OAuthClient\OAuthClient;
use Sarmacja\OAuthClient\OAuthSession;
use Symfony\Component\Cache\Adapter\ApcuAdapter;
use Symfony\Component\Cache\Psr16Cache;

require __DIR__ . '/vendor/autoload.php';
\Dotenv\Dotenv::createImmutable(__DIR__)->safeLoad();

$environmentValue = static function (string $name): string {
    $value = $_ENV[$name] ?? $_SERVER[$name] ?? getenv($name);

    return is_string($value) ? trim($value) : '';
};

$requestedScopes = ['openid', 'profile', 'users:read', 'users:balance:read', 'user:notify'];

$issuer = rtrim($environmentValue('SARMACJA_OAUTH_ISSUER'), '/');
$oauthMode = $environmentValue('SARMACJA_OAUTH_MODE');
if ($oauthMode === '') {
    $oauthMode = 'user';
}
$serviceAccountMode = $oauthMode === 'service_account';
$clientId = $environmentValue('SARMACJA_OAUTH_CLIENT_ID');
$clientSecret = $environmentValue('SARMACJA_OAUTH_CLIENT_SECRET');
$redirectUri = $environmentValue('SARMACJA_OAUTH_REDIRECT_URI');
if (
    !in_array($oauthMode, ['user', 'service_account'], true)
    || $issuer === ''
    || $clientId === ''
    || $clientSecret === ''
    || (!$serviceAccountMode && $redirectUri === '')
) {
    http_response_code(503);
    exit('Uzupełnij poprawne ustawienia klienta OAuth w pliku .env.');
}

if (!$serviceAccountMode && (!extension_loaded('apcu') || !apcu_enabled())) {
    http_response_code(503);
    exit('W trybie user rozszerzenie APCu musi być zainstalowane i włączone.');
}

$jwksCache = $serviceAccountMode
    ? null
    : new Psr16Cache(new ApcuAdapter('sarmacja_oauth_sdk_example'));

try {
    $oauth = new OAuthClient(
        $issuer,
        $clientId,
        $clientSecret,
        $serviceAccountMode ? null : $redirectUri,
        jwksCache: $jwksCache,
    );
} catch (InvalidArgumentException $exception) {
    http_response_code(503);
    exit('Ustawienia OAuth muszą zawierać poprawne adresy HTTPS.');
}

if ($serviceAccountMode) {
    try {
        $serviceToken = $oauth->clientCredentialsToken();
        $provinces = $oauth->getJson('geo/provinces', $serviceToken->accessToken);
    } catch (
        ApiException
        | GuzzleException
        | IdentityProviderException
        | JsonException
        | UnexpectedValueException $exception
    ) {
        http_response_code(502);
        exit('Nie udało się pobrać danych tokenem aplikacji. Sprawdź aktywność aplikacji i włączenie Service Account.');
    }

    $pageData = json_encode(
        ['GET /geo/provinces' => $provinces],
        JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
    );
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="pl"><meta charset="utf-8">';
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>Przykład Service Account Sarmacji</title><body>';
    echo '<h1>Token aplikacji (Service Account)</h1>';
    echo '<p>Dane pobrano bez logowania użytkownika. Token nie jest wyświetlany.</p>';
    echo '<h2>GET /geo/provinces</h2><pre>';
    echo htmlspecialchars($pageData, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '</pre></body></html>';
    exit;
}

session_name('sarmacja_oauth_sdk_example');
ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
$oauthSession = new OAuthSession($oauth);
$startLogin = static function () use ($oauthSession, $requestedScopes): never {
    header('Location: ' . $oauthSession->beginLogin($requestedScopes), true, 302);
    exit;
};

if (isset($_GET['error'])) {
    $receivedState = $_GET['state'] ?? null;
    if (!is_string($receivedState)) {
        http_response_code(400);
        exit('Nieprawidłowa odpowiedź autoryzacyjna OAuth.');
    }
    try {
        $oauthSession->cancelLogin($receivedState);
    } catch (UnexpectedValueException $exception) {
        http_response_code(400);
        exit('Nieprawidłowa odpowiedź autoryzacyjna OAuth.');
    }

    http_response_code(403);
    exit('Logowanie lub zgoda zostały anulowane.');
}

if (isset($_GET['code'])) {
    $receivedState = $_GET['state'] ?? null;
    if (
        !is_string($receivedState)
        || !is_string($_GET['code'])
        || $_GET['code'] === ''
    ) {
        http_response_code(400);
        exit('Nieprawidłowa lub wygasła odpowiedź OAuth.');
    }

    try {
        $oauthSession->completeLogin($_GET['code'], $receivedState);
    } catch (
        GuzzleException
        | IdentityProviderException
        | JsonException
        | InvalidArgumentException
        | RuntimeException $exception
    ) {
        http_response_code(502);
        exit('Nie udało się bezpiecznie zakończyć logowania OAuth/OIDC.');
    }

    header('Location: ' . $redirectUri, true, 303);
    exit;
}

$requestMethod = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($requestMethod === 'POST' && ($_POST['action'] ?? null) === 'login') {
    try {
        $oauthSession->validateCsrfToken($_POST['csrf_token'] ?? null);
    } catch (CsrfValidationException $exception) {
        http_response_code(400);
        exit('Nieprawidłowy token CSRF. Odśwież stronę i spróbuj ponownie.');
    }

    $startLogin();
}

try {
    $accessToken = $oauthSession->accessToken();
    $identity = $oauthSession->identity();
} catch (AuthenticationRequiredException $exception) {
    $loginCsrfToken = htmlspecialchars(
        $oauthSession->csrfToken(),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8',
    );
    $escapedAction = htmlspecialchars($redirectUri, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="pl"><meta charset="utf-8">';
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>Logowanie przez Sarmację</title><body>';
    echo '<h1>Zaloguj się przez Sarmację</h1>';
    echo '<p>Po kliknięciu zostaniesz przekierowany na stronę logowania Sarmacji.</p>';
    echo '<form method="post" action="' . $escapedAction . '">';
    echo '<input type="hidden" name="csrf_token" value="' . $loginCsrfToken . '">';
    echo '<input type="hidden" name="action" value="login">';
    echo '<button type="submit">Zaloguj przez Sarmację</button>';
    echo '</form></body></html>';
    exit;
} catch (GuzzleException | IdentityProviderException | UnexpectedValueException $exception) {
    http_response_code(502);
    exit('Nie udało się odświeżyć sesji OAuth.');
}

$csrfToken = $oauthSession->csrfToken();

if ($requestMethod === 'POST') {
    $messageValue = $_POST['message'] ?? null;
    try {
        $oauthSession->validateCsrfToken($_POST['csrf_token'] ?? null);
    } catch (CsrfValidationException $exception) {
        http_response_code(400);
        exit('Nieprawidłowy token CSRF. Odśwież stronę i spróbuj ponownie.');
    }
    if (!is_string($messageValue) || trim($messageValue) === '' || strlen($messageValue) > 2000) {
        http_response_code(400);
        exit('Wpisz wiadomość o długości do 2000 bajtów.');
    }

    $message = trim($messageValue);
    $fingerprint = hash('sha256', $identity->subject . "\0" . $message);
    $previousAttempt = $_SESSION['sarmacja_oauth_post_attempt'] ?? null;
    if (
        is_array($previousAttempt)
        && ($previousAttempt['fingerprint'] ?? null) === $fingerprint
        && is_string($previousAttempt['idempotency_key'] ?? null)
    ) {
        $idempotencyKey = $previousAttempt['idempotency_key'];
    } else {
        $idempotencyKey = bin2hex(random_bytes(16));
    }
    $_SESSION['sarmacja_oauth_post_attempt'] = [
        'fingerprint' => $fingerprint,
        'idempotency_key' => $idempotencyKey,
    ];

    try {
        $result = $oauth->postForm(
            'notifications',
            $accessToken,
            ['recipient' => $identity->subject, 'message' => $message],
            $idempotencyKey,
        );
        unset($_SESSION['sarmacja_oauth_post_attempt']);
        $_SESSION['sarmacja_oauth_post_result'] = ['status' => 200, 'body' => $result];
    } catch (ApiException $exception) {
        $_SESSION['sarmacja_oauth_post_result'] = [
            'status' => $exception->statusCode,
            'body' => $exception->responseBody,
        ];
    } catch (GuzzleException | JsonException | UnexpectedValueException $exception) {
        $_SESSION['sarmacja_oauth_post_result'] = [
            'status' => 0,
            'body' => 'Błąd połączenia lub formatu odpowiedzi. Ponów tę samą próbę.',
        ];
    }

    header('Location: ' . $redirectUri, true, 303);
    exit;
}

try {
    // GET bez dodatkowego scope; endpoint nadal wymaga access tokenu Bearer.
    $provinces = $oauth->getJson('geo/provinces', $accessToken);

    // GET z parametrem query; wynik zawiera passport i nickname, bez dodatkowego scope.
    $homelessUsers = $oauth->getJson(
        'users/filtered?' . http_build_query(['is_homeless' => 'true']),
        $accessToken,
    );

    // GET chroniony scope users:read i users:balance:read; wyłącznie własne dane.
    $profile = $oauth->getJson(
        'users/' . rawurlencode($identity->subject),
        $accessToken,
    );
} catch (ApiException | GuzzleException | JsonException | UnexpectedValueException $exception) {
    http_response_code(502);
    exit('Nie udało się pobrać danych z API. Sprawdź scope i konfigurację aplikacji.');
}

$pageData = json_encode(
    [
        'logged_in_user' => ['subject' => $identity->subject, 'name' => $identity->name],
        'get_without_extra_scope' => $provinces,
        'filtered_homeless_users' => $homelessUsers,
        'get_with_scopes' => $profile,
    ],
    JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
);
$postResult = $_SESSION['sarmacja_oauth_post_result'] ?? null;
unset($_SESSION['sarmacja_oauth_post_result']);

header('Content-Type: text/html; charset=utf-8');
$escapedPageData = htmlspecialchars($pageData, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$escapedCsrfToken = htmlspecialchars($csrfToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$escapedAction = htmlspecialchars($redirectUri, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
echo '<!doctype html><html lang="pl"><meta charset="utf-8">';
echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
echo '<title>Przykład klienta OAuth Sarmacji</title><body>';
echo '<h1>Połączono z Sarmacją</h1>';
echo '<p>Zalogowano jako ' . htmlspecialchars($identity->name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '.</p>';
echo '<h2>GET: bez dodatkowego scope (wymaga tokenu Bearer)</h2>';
echo '<p>Przykłady obejmują prowincje oraz listę użytkowników bezdomnych z filtrem query.</p>';
echo '<h2>GET: z wymaganymi scope</h2><pre>' . $escapedPageData . '</pre>';
if (is_array($postResult)) {
    echo '<h2>Wynik POST (HTTP ' . (int) ($postResult['status'] ?? 0) . ')</h2><pre>';
    echo htmlspecialchars(
        json_encode($postResult, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8',
    );
    echo '</pre>';
}
echo '<h2>POST: wyślij sobie powiadomienie</h2>';
echo '<p>Wymaga scope <code>user:notify</code>. Powiadomienie zostanie wysłane po wysłaniu formularza.</p>';
echo '<form method="post" action="' . $escapedAction . '">';
echo '<input type="hidden" name="csrf_token" value="' . $escapedCsrfToken . '">';
echo '<label for="message">Treść powiadomienia</label><br>';
echo '<textarea id="message" name="message" maxlength="500" required></textarea><br>';
echo '<button type="submit">Wyślij powiadomienie</button>';
echo '</form></body></html>';
