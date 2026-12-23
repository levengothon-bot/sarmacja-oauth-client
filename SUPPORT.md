# Konfiguracja aplikacji połączonej z Sarmacją

Ten poradnik opisuje instalację klienta OAuth, rejestrację aplikacji i przykładowe wywołania API v2. Szczegóły endpointów oraz nazwy elementów panelu mogą się zmieniać — przed wdrożeniem sprawdź aktualną dokumentację Sarmacji.

## 1. Instalacja bibliotek na serwerze Sarmacji

Jeżeli aplikacja będzie hostowana na serwerach Sarmacji, przed wdrożeniem uzgodnij z Naczelną Izbą Architektury (NIA), czy biblioteki mogą być instalowane przez Composer i czy serwer ma dostęp do źródła pakietu. Przekaż NIA:

- nazwę i lokalizację aplikacji oraz środowisko, na którym ma działać;
- prośbę o instalację zależności w katalogu projektu, zgodnie z poniższymi poleceniami albo przyjętym sposobem wdrażania na serwerze.

Jeśli projekt leży poza serwerem KS i nie ma jeszcze `composer.json`, utwórz go w katalogu aplikacji (`composer init`). Następnie skonfiguruj źródło pakietu i zainstaluj zależności:

```sh
composer config repositories.sarmacja-oauth-client '{"type":"vcs","url":"https://github.com/levengothon-bot/sarmacja-oauth-client","no-api":true}'
composer require --prefer-source sarmacja/oauth-client:^1.0 vlucas/phpdotenv:^5.0 symfony/cache:^7.0
```

`--prefer-source` i `no-api` kierują Composer do pobrania kodu przez Git; wymagają Gita i dostępu serwera do repozytorium. Pakiet automatycznie instaluje swoje zależności OAuth, HTTP i JWT. `vlucas/phpdotenv` i `symfony/cache` są użyte w przykładzie SDK, a APCu jest wymagane przez jego konfigurację cache. Jeśli aplikacja nie używa przykładu w tej postaci, uzgodnij potrzebne zależności z jej kodem zamiast instalować je bez potrzeby.

Po instalacji sprawdź, że autoloader `vendor/autoload.php` jest dostępny dla aplikacji i że sposób wdrożenia zachowuje zgodność `composer.lock`.

## 2. Przykład użycia klienta OAuth

Przykład SDK znajduje się w pliku [`example_oauth_sdk.php`]

### Konfiguracja

1. Zainstaluj pakiet i zależności według poprzedniej sekcji.
2. Skonfiguruj zmienne środowiskowe:

   ```dotenv
   SARMACJA_OAUTH_ISSUER=https://www.sarmacja.org
   SARMACJA_OAUTH_MODE=user
   SARMACJA_OAUTH_CLIENT_ID=...
   SARMACJA_OAUTH_CLIENT_SECRET=...
   SARMACJA_OAUTH_REDIRECT_URI=https://twoja-domena.example/example_oauth_sdk.php
   ```

3. W trybie `user` w panelu instytucji zarejestruj aplikację OAuth i podaj dokładnie ten sam HTTPS `redirect_uri`. Różnica w ścieżce, domenie lub protokole może uniemożliwić powrót z logowania. W trybie `service_account` ustaw `SARMACJA_OAUTH_MODE=service_account`, pomiń `redirect_uri` i włącz Service Account w konfiguracji aplikacji.
4. Dodaj `.env` do `.gitignore`. W trybie `user` włącz HTTPS, skonfiguruj bezpieczne ciasteczko sesyjne przed `session_start()` i APCu do cache JWKS. Tryb `service_account` nie wymaga sesji PHP ani APCu.
5. Otwórz aplikację. Tryb `user` rozpoczyna logowanie dopiero po kliknięciu przycisku; `service_account` pobiera dane API bez logowania użytkownika.

### Co pokazuje przykład

- `OAuthClient` konfiguruje wystawcę oraz poświadczenia klienta, a `OAuthSession` obsługuje sesję OAuth.
- Tryb `service_account` pobiera token Client Credentials i przykładowe dane z `GET /geo/provinces`; aplikacja musi być aktywna i mieć włączone Service Account. Poza endpointami odczytowymi token ten obsługuje `POST /transfers/from-institution` jako jedyny endpoint transferu; token użytkownika nie jest tam akceptowany.
- Logowanie wykorzystuje Authorization Code z PKCE S256, parametr `state`, wymianę kodu, weryfikację ID Token przez JWKS oraz odświeżanie tokenu. Po błędzie lub odmowie autoryzacji przykład kończy obsługę czytelnym statusem HTTP.
- Odczyty API zwracają przykłady żądań `GET`: listę prowincji, listę użytkowników z filtrem `is_homeless=true` i dane zalogowanego użytkownika. Pierwsze dwa nie wymagają dodatkowych scope według komentarzy przykładu, ale nadal wymagają tokenu Bearer. Odczyt `users/{subject}` wymaga `users:read` oraz `users:balance:read`.
- Formularz powiadomienia wykonuje `POST notifications` z polami `recipient` i `message`; wymaga scope `user:notify`. Formularz ma własny token CSRF, a ponowienie tej samej próby używa zachowanego `Idempotency-Key`.
- Przykład waliduje wejście, koduje dane wyjściowe HTML i obsługuje błędy API oraz połączenia. Dostosowując go, zachowaj te zabezpieczenia; nie wyświetlaj użytkownikom surowych sekretów ani tokenów.

Zakresy należy ograniczyć do tych, których faktycznie potrzebuje aplikacja. Pełne wymagania endpointów sprawdź w aktualnej dokumentacji API.

## 3. Endpointy i kontrakty API v2

Dokumentacja endpointów wskazana w README pakietu: [API v2 — integracja](https://www.sarmacja.org/api/v2/integracja/renderDoc). 

- Każde chronione żądanie API wymaga tokenu dostępu Bearer, również odczyty bez dodatkowego scope. Dokumentacja oznacza endpointy akceptujące token użytkownika lub aplikacji (Service Account), a przelew z konta instytucji jako dostępny wyłącznie dla Service Account; pozostałe wymagają tokenu użytkownika.
- `postForm()` wysyła dane formularza i wymaga unikalnego `Idempotency-Key`. Przy ponawianiu tej samej operacji po błędzie sieci użyj tego samego klucza; dla nowej operacji wygeneruj nowy.
- Odpowiedzi API są obsługiwane jako JSON. Błąd HTTP jest zgłaszany jako `ApiException`, która udostępnia `statusCode` i `responseBody`.
- Klient buduje adresy API z bazowego prefiksu; parametry query należy kodować, a identyfikatory w segmentach ścieżki — bezpiecznie kodować, tak jak `rawurlencode()` w przykładzie.

## 4. Rejestracja aplikacji i nadanie uprawnień

Otwórz [panel instytucji](https://www.sarmacja.org/instytucja) i edytuj profil właściwej instytucji z którą skojarzona będzie aplikacja.

Podczas rejestracji:

1. Utwórz aplikację typu **Confidential** — klient biblioteki działa po stronie serwera i korzysta z `client_secret`.
2. Dodaj dokładny HTTPS adres powrotu aplikacji (`redirect_uri`). Wartość musi być zgodna z `SARMACJA_OAUTH_REDIRECT_URI`.
3. Zapisz identyfikator klienta (`client_id`) i sekret (`client_secret`) w zmiennych środowiskowych lub bezpiecznym magazynie sekretów. Sekretu nie wolno umieszczać w HTML, JavaScript ani publicznym repozytorium.
4. Włącz wyłącznie scope potrzebne funkcjom aplikacji. Dla przykładu SDK są to `openid`, `profile`, `users:read`, `users:balance:read` oraz `user:notify`; dwa ostatnie przykłady odczytów bez scope dodatkowego wymagają nadal tokenu Bearer.
5. Upewnij się, że użytkownicy aplikacji mogą zatwierdzić wymagane uprawnienia i że serwer może bezpiecznie odebrać przekierowanie na zarejestrowany adres.