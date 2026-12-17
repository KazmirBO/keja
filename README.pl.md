# Keja - menedżer sesji SSH i RDP

Wersja angielska: [README.md](README.md).

Desktopowa aplikacja do sesji SSH i RDP (oraz przesyłania plików przez FTP) z drzewem hostów w stylu mRemoteNG: katalogi, dziedziczenie ustawień z katalogu na host, hasła w pliku zaszyfrowanym hasłem głównym. Rust + Tauri 2, interfejs w Svelte 5 z terminalem xterm.js, po angielsku albo po polsku (dziennik diagnostyczny jest zawsze po angielsku). Dopóki nie wybierzesz języka, program bierze język systemu, a gdy nie jest nim polski, angielski.

Program nazywa się Keja (w mowie żeglarzy: nabrzeże, przy którym się cumuje), a polecenie to `keja`. Do wersji 0.1.1-rc3 nosił roboczą nazwę "Menedżer sesji" i polecenie `multiremotemanager`; katalog danych zachował dawny identyfikator `dev.multiremotemanager.client`, więc plik z hostami i ustawienia zostają na miejscu.

## Stan projektu

Wczesna wersja rozwojowa. Bieżące wydanie to stabilne 0.2.1, które względem 0.2.0 dodaje kolejność drzewa hostów według nazwy (A-Z, Z-A) albo własną, ustawianą przeciąganiem, wbudowaną czcionkę terminala Iosevka Term z ikonami Nerd Fonts oraz własną czcionkę zainstalowaną w systemie, domyślnie włączoną akcelerację sprzętową (H.264 w RDP dekodowane na karcie graficznej, obraz RDP rysowany przez WebGL), z procesorem jako zapasem, niepodpisany obraz dysku dla macOS (Apple silicon) i dokładniejszy dziennik diagnostyczny (znaczniki sesji, powody końca, etapy łączenia i strumienie H.264 w RDP), sprawia, że opcja informowania o wydaniach wstępnych działa także na zainstalowanym wydaniu wstępnym, oraz wprowadza poprawki z przeglądu konserwacyjnego i bezpieczeństwa (m.in. zaufane certyfikaty RDP po zmianie języka, długie łańcuchy bastionów i folder synchronizacji). Wydanie wstępne 0.2.2-rc1 dodaje krótkie animacje interfejsu (okna, menu, drzewo hostów, karty i nakładki), które wyłącza systemowe ustawienie ograniczenia ruchu, a 0.2.2-rc2 podnosi limit przekierowanych połączeń z kartami w RDP i dokładniej zapisuje w dzienniku połączenia z kartami oraz operacje na kluczach bezpieczeństwa, a 0.2.2-rc3 przy układaniu drzewa hostów przeciąganiem otwiera pustą szczelinę w miejscu upuszczenia, a 0.2.2-rc4 pozwala KeePassXC na zdalnym pulpicie użyć challenge-response klucza YubiKey przez przekierowany czytnik kart (neutralne nazwy czytników, Windows), a 0.2.2-rc5 pyta przed zapisem do katalogu niewybranego w oknie systemowym, importuje ustawienia logowania RDP tylko na życzenie i przynosi poprawki z reszty przeglądu konserwacyjnego i bezpieczeństwa, a 0.2.2-rc6 dodaje nowy katalog, zmianę nazwy i usuwanie w panelu plików na serwerze, kartę plików bez terminala (także dla kont ograniczonych do SFTP) oraz hosty FTP (domyślnie jawne FTPS, zwykłe FTP na życzenie). Wydanie stabilne 0.2.0 uczyniło angielski głównym językiem programu (polski zostaje drugim językiem interfejsu, a komunikaty programu idą za językiem interfejsu), a panel plików na serwerze odświeża się w nim po poleceniach. Wydanie stabilne 0.1.3 dodało względem 0.1.2 m.in. pytania serwera przy logowaniu SSH (kody jednorazowe), szukanie i odnośniki w terminalu, przyjęcie istniejącego pliku z hostami przy pierwszym uruchomieniu, listę zaufanych kluczy, systemowe okna wyboru ścieżek i proces RDP na nowszym stosie IronRDP oraz poprawiło łączenie RDP ze starszymi serwerami Windows i z serwerami usług pulpitu zdalnego, zrywanie długich sesji RDP na Windows i łączenie SSH ze starszymi urządzeniami sieciowymi; pakiety są niepodpisane: instalator dla Windows, deb i od 0.2.1-rc5 obraz dysku macOS; opis zmian jest w [CHANGELOG.md](CHANGELOG.md). Wcześniejsze wydania wstępne mają numery 0.0.0-0.0.5 (do 20.11.2026 nosiły numery 0.1.0-0.1.5 i ich instalatory nadal je zgłaszają). Rozwijana i używana na Linuksie (Gentoo, KDE na Waylandzie). Kod jest pisany także pod Windows: instalator był uruchamiany na Windows, a sesje RDP i przechwytywanie klawiszy (hak klawiatury, od 0.0.3) potwierdzono tam w 0.0.4, ale większość funkcji nie ma na Windows pełnego sprawdzenia. macOS (Apple silicon, 11 lub nowszy) ma niepodpisany obraz dysku budowany w CI; na macOS aplikacja została zbudowana i uruchomiona do ekranu pierwszego uruchomienia, ale sesji SSH i RDP, otwierania linków, klucza sprzętowego i przechwytywania klawiszy systemowych w RDP nie sprawdzono (dwóch ostatnich na macOS jeszcze nie ma).

Sprawdzone w działaniu: sesje SSH (także przez bastion), sesje RDP z NLA, zmiana rozdzielczości pulpitu razem z oknem i schowek w obie strony. Niesprawdzone: Kerberos z prawdziwym KDC oraz dodane 16.11.2026 lokalny kursor RDP, profil łącza, przechwytywanie klawiszy na Linuksie (na Windows potwierdzone w 0.0.4) i renderer WebGL terminala.

## Możliwości

- **Drzewo hostów** z katalogami, ulubionymi, wyszukiwaniem, przeciąganiem, kolejnością według nazwy (A-Z, Z-A) albo własną, ustawianą przeciąganiem, duplikowaniem hosta i podglądem notatki. Port, użytkownik, domena, hasło, bastion i schemat terminala dziedziczą się z katalogu, a host może każde pole nadpisać.
- **Zaszyfrowany plik hostów**: Argon2id i XChaCha20-Poly1305, zapis atomowy, rotowane kopie zapasowe (domyślnie pięć, do 20) z przywracaniem. Hasła nie trafiają do warstwy interfejsu. Opcjonalnie klucz sprzętowy FIDO2 jako składnik szyfrowania i kod jednorazowy (TOTP) przy otwieraniu.
- **SSH**: terminal w karcie z rendererem WebGL, uwierzytelnianie kluczem prywatnym (zapisanym w pliku hostów albo wskazanym ścieżką, także zaszyfrowanym), agentem SSH albo hasłem, bastiony (odpowiednik ProxyJump, także łańcuchy), typ terminala i starsze algorytmy SSH dla starych serwerów (np. AIX), zapamiętywanie kluczy hostów z ostrzeżeniem o zmianie, polecenie po zalogowaniu, podtrzymywanie połączenia, opcjonalny dziennik sesji, wysyłanie plików na serwer przez SFTP (przeciągnięciem na terminal albo z menu karty), wysuwany panel z drzewem plików na serwerze, rozwiniętym do bieżącego katalogu terminala, pobieranie plików i całych katalogów z tego panelu oraz, w jego menu, nowy katalog, zmiana nazwy i usuwanie (katalogu razem z zawartością, po pytaniu z liczbą elementów; dowiązania są usuwane, a nie otwierane). Karta plików ("Otwórz pliki (SFTP)" w menu hosta SSH) otwiera ten sam panel na całym widoku bez terminala, także dla kont ograniczonych do SFTP. Szukanie tekstu w buforze terminala (przycisk w rogu terminala, menu karty albo własny skrót) i adresy w terminalu, które Ctrl+klik kopiuje do schowka.
- **RDP**: pulpit w karcie z uwierzytelnianiem NLA (CredSSP), rozdzielczość podążająca za rozmiarem okna, pełny ekran, Ctrl+Alt+Del, lokalny kursor, profil łącza (szybkie albo wolne, także dla katalogu i hosta), przechwytywanie klawiszy z ustawieniem i przyciskiem (także klawiszy systemowych, np. Win i Alt+Tab), schowek w obie strony (tekst, HTML, obrazy, pliki i katalogi), zapamiętywanie certyfikatów. Na Windows także przekierowanie kluczy bezpieczeństwa FIDO2/WebAuthn (np. YubiKey) do zdalnego pulpitu, włączane dla hosta albo katalogu; niesprawdzone z prawdziwym kluczem. Tak samo włącza się przekierowanie czytników kart inteligentnych (PIV, klucz sprzętowy z interfejsem kart), też niesprawdzone z prawdziwym czytnikiem. Przy neutralnych nazwach czytników Keja odpowiada też na challenge-response (HMAC-SHA1) KeePassXC przez interfejs klawiatury USB YubiKeya, bo klucz podłączony przez USB liczy go tylko tam; sprawdzone testami, jeszcze nie z prawdziwym kluczem. Serwer bez nowoczesnych szyfrów TLS (Windows Server 2012 R2 i starsze) dostaje drugą próbę z TLS biblioteki systemowej (Schannel na Windows, OpenSSL na Linuksie); niesprawdzone z prawdziwym serwerem.
- **FTP**: host FTP otwiera kartę plików z tym samym panelem (przeglądanie, wysyłanie, pobieranie, nowy katalog, zmiana nazwy, usuwanie). Domyślnie połączenie to jawne FTPS (AUTH TLS), a certyfikat serwera zatwierdza się po odcisku jak certyfikat RDP; zwykłe FTP bez szyfrowania tylko po wybraniu w ustawieniach hosta albo katalogu, z ostrzeżeniem. Bez nazwy użytkownika program loguje się anonimowo. FTP łączy się bezpośrednio: bastion odziedziczony z katalogu jest pomijany. Pliku z hostem FTP nie otworzą wersje sprzed 0.2.2-rc6, także na innym komputerze, który synchronizuje ten sam plik. Sprawdzone serwerem testowym w testach, jeszcze nie z prawdziwym serwerem FTP.
- **Akceleracja sprzętowa** (domyślnie włączona, można ją wyłączyć w Ustawieniach, Wygląd): sesje RDP korzystają z potoku graficznego (EGFX), więc serwer może wysyłać pulpit jako H.264, dekodowane na karcie graficznej: na Linuksie przez GStreamer (VA-API na AMD i Intel, NVDEC na NVIDIA), na Windows przez Media Foundation z Direct3D 11 (każdy producent). Bez dekodera sprzętowego H.264 dekoduje procesor (GStreamer `avdec_h264`, programowy dekoder Media Foundation), a bez żadnego dekodera H.264 serwer wysyła inne kodeki, jak dotąd. Obraz RDP i terminal są rysowane przez WebGL, z canvasem 2D albo DOM jako zapasem. Pasek sesji pokazuje GPU albo CPU. Windows w edycji N dekoduje H.264 dopiero z pakietem Media Feature Pack. Na macOS nie ma jeszcze dekodera H.264: serwer wysyła inne kodeki, dekodowane przez procesor, a WebGL służy tylko do rysowania. Gdy okno zostaje puste (na Linuksie zwykle sterownik NVIDIA z WebKitGTK), uruchom Keja z `WEBKIT_DISABLE_DMABUF_RENDERER=1` albo ustaw `"hardware_acceleration": false` w `config.json` w katalogu danych. Jeszcze niesprawdzone z prawdziwym serwerem ani kartą graficzną.
- **Podział ekranu**: do czterech sesji obok siebie albo jedna nad drugą, przez przeciągnięcie karty na obszar sesji albo z menu karty, z powiększeniem pojedynczego panelu.
- **Konsola CLI hostów Windows**: "Połącz do CLI" w menu hosta RDP otwiera terminal przez SSH (OpenSSH Server na Windows) z Windows PowerShell, PowerShell 7 albo cmd.
- **Szybkie łączenie** (domyślnie Ctrl+Shift+K), które bez wpisanego tekstu zaczyna od ostatnio używanych hostów, i linki `ssh://` oraz `rdp://`. Link nigdy nie łączy sam: otwiera zapisany host z pytaniem albo formularz nowego.
- **Powiadomienie o nowej wersji** po uruchomieniu, z linkiem do strony wydań (do wyłączenia w Ustawieniach).
- **Logowanie SSH z dodatkowym pytaniem serwera** (keyboard-interactive): kod jednorazowy po haśle albo po kluczu (np. `AuthenticationMethods publickey,keyboard-interactive`) wpisuje się w oknie z pytaniem serwera; odpowiedzi nie są zapisywane.
- **Synchronizacja** zaszyfrowanego pliku przez wskazany folder (np. Syncthing, Nextcloud, dysk sieciowy) z wykrywaniem konfliktów i podglądem różnic między wersją lokalną a tą z folderu.
- **Eksport i import hostów**: osobny plik zaszyfrowany hasłem, z wyborem danych (np. bez haseł i kluczy) przy eksporcie i przy imporcie. Import scala po identyfikatorach: nowe hosty dodaje, a istniejące pomija albo aktualizuje, zostawiając niezaznaczone dane bez zmian. Importuje też zwykłą listę hostów w CSV, np. zrzuconą z Active Directory (opis niżej).
- Ikona w zasobniku, blokada pliku (także automatyczna po bezczynności), ustawienia podzielone na kategorie z wyborem czcionki (także wbudowanej Iosevka Term z ikonami Nerd Fonts dla promptów takich jak Starship czy Powerlevel10k albo dowolnej czcionki zainstalowanej w systemie, po nazwie), kursora i historii terminala, edytowalne skróty, motyw jasny i ciemny, dziennik diagnostyczny bez sekretów. Lista zaufanych kluczy hostów i certyfikatów z wyszukiwaniem i usuwaniem (Ustawienia, Bezpieczeństwo).

Poza zakresem: edycja zawartości plików na serwerze i zmiana ich uprawnień, tunele, import z mRemoteNG. Jeszcze niezrobione: wiele monitorów w RDP, rejestracja schematów linków w Windows, automatyczne aktualizacje.

## Wymagania

- Rust 1.94 lub nowszy, Node.js 22 lub nowszy, pnpm.
- Linux: biblioteki Tauri, czyli WebKitGTK 4.1, GTK 3 i libsoup 3 (w Debianie i Ubuntu pakiety `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`), biblioteka appindicator dla ikony w zasobniku oraz nagłówki libudev dla klucza sprzętowego (`libudev-dev`), nagłówki OpenSSL dla procesu RDP (`libssl-dev`) i nagłówki GStreamera do dekodowania H.264 (`libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev`). W czasie działania dekodery pochodzą z wtyczek GStreamera: `gstreamer1.0-plugins-bad` (VA-API, NVDEC, parser H.264) i `gstreamer1.0-libav` (programowy); bez nich RDP działa bez H.264.
- Windows: narzędzia MSVC (Visual Studio Build Tools z obsługą C++). Asembler NASM nie jest potrzebny: `.cargo/config.toml` pozwala bibliotece kryptograficznej użyć gotowych obiektów, gdy polecenia `nasm` nie ma w `PATH`.
- macOS (11 lub nowszy): narzędzia wiersza poleceń Xcode (`xcode-select --install`). OpenSSL dla procesu RDP jest budowany ze źródeł i linkowany statycznie, więc nic więcej nie trzeba (Rust, Node.js i pnpm np. z Homebrew).
- Do testów opcjonalnie: OpenSSH (`sshd`, `ssh-agent`) i `freerdp-shadow-cli`. Testy, które ich potrzebują, pomijają się, gdy ich nie ma.

## Budowa i uruchomienie

Polecenia uruchamia się z katalogu repozytorium; działają w bash i w fish.

```
pnpm --dir app/ui install
pnpm --dir app/ui build
cargo build --manifest-path tools/rdp/Cargo.toml
mkdir -p crates/app/binaries
cp tools/rdp/target/debug/rdp-worker "crates/app/binaries/keja-rdp-worker-$(rustc -vV | sed -n 's/^host: //p')"
cargo build -p app --features custom-protocol
./target/debug/keja
```

Kilka rzeczy, które nie są oczywiste:

- Obsługa RDP jest osobnym procesem (`tools/rdp`, własny workspace Cargo), bo zależności IronRDP nie mieszczą się w jednym `Cargo.lock` z biblioteką SSH. Budowa aplikacji wymaga jego kopii w `crates/app/binaries`, stąd kroki `mkdir` i `cp`; bez niej nie przejdzie także `cargo clippy` ani `cargo test` dla całego workspace. Na Windows plik ma rozszerzenie `.exe`.
- Cecha `custom-protocol` wbudowuje interfejs w binarkę. Bez niej okno ładuje `http://localhost:1420` i wymaga działającego `pnpm --dir app/ui dev`.
- Po zmianie interfejsu trzeba ponowić `pnpm --dir app/ui build` i budowę aplikacji, a po zmianie procesu RDP jego budowę.

Pakiet instalacyjny (deb) z procesem RDP w środku buduje `scripts/build-release.sh --bundles deb`, na macOS aplikację i obraz dysku `scripts/build-release.sh --bundles app,dmg`. Obraz dla macOS nie jest podpisany ani notaryzowany: przed pierwszym uruchomieniem zdejmij atrybut kwarantanny (`xattr -dr com.apple.quarantine /Applications/Keja.app`) albo zezwól na program w Ustawieniach systemowych, Prywatność i ochrona. Wydanie na GitHubie (tag, instalator NSIS, deb i obraz dysku dla macOS) robi workflow `release` uruchamiany ręcznie z gałęzi `main`; wersję bierze z `crates/app/tauri.conf.json`, a opis z `CHANGELOG.md`. Pakiety nie mają podpisu, ale każde wydanie ma plik `SHA256SUMS` i atestację pochodzenia z GitHub Actions: pobrany plik sprawdza `sha256sum -c --ignore-missing SHA256SUMS` (w katalogu z pobranymi plikami) albo `gh attestation verify keja_<wersja>_x64-setup.exe --repo KazmirBO/keja`.

## Import listy hostów z CSV

Oprócz własnych plików eksportu program importuje zwykłą listę hostów w CSV (Ustawienia, "Import i eksport", sekcja Import). Plik ma wiersz nagłówka i kolumny:

| Kolumna | Znaczenie |
|---|---|
| `name` | nazwa hosta w drzewie |
| `address` | adres albo nazwa DNS |
| `protocol` | `ssh`, `rdp` albo `ftp` |
| `folder` | opcjonalnie: ścieżka katalogów rozdzielona ukośnikiem, np. `Serwery/Bazy` |

Separatorem może być przecinek, średnik albo tabulator, pola mogą być w cudzysłowach, a plik musi być zapisany w UTF-8. Polskie nazwy kolumn z wersji do 0.1.x (`nazwa`, `adres`, `protokol`, `katalog`) nadal są przyjmowane. Lista niesie tylko nazwy, adresy, protokół i strukturę katalogów; loginy i hasła ustawiasz w programie (np. raz, we właściwościach katalogu).

Identyfikator hosta wynika z jego adresu, a katalogu ze ścieżki. Dzięki temu import odświeżonej listy z opcją "Zaktualizuj" zmienia te same hosty zamiast je dublować, a dane ustawione w programie zostają. Hostów, które z listy zniknęły, import nie usuwa.

Przykład dla Active Directory: lista komputerów z jednostki organizacyjnej, z jej podjednostkami jako podkatalogami (PowerShell z modułem ActiveDirectory; podstaw własną ścieżkę jednostki i sufiks DNS):

```powershell
$ou = "OU=Serwery,DC=firma,DC=example"
$sufiks = "firma.example"
Get-ADComputer -Filter * -SearchBase $ou | ForEach-Object {
  $czesci = @($_.DistinguishedName -split '(?<!\\),' | Where-Object { $_ -like 'OU=*' } | ForEach-Object { $_.Substring(3) })
  [array]::Reverse($czesci)
  [pscustomobject]@{ name = $_.Name; address = "$($_.Name).$sufiks"; protocol = "rdp"; folder = $czesci -join "/" }
} | Export-Csv -Path serwery.csv -NoTypeInformation -Encoding UTF8
```

Żeby pominąć wybrane podjednostki, dodaj filtr zaraz po `Get-ADComputer`, np. `| Where-Object { $_.DistinguishedName -notmatch 'OU=(Wylaczone|Linux),' }`.

## Dane i bezpieczeństwo

- Plik hostów `hosts.mrm` leży w katalogu danych aplikacji, na Linuksie w `~/.local/share/dev.multiremotemanager.client/`, na macOS w `~/Library/Application Support/dev.multiremotemanager.client/`. Do prób bez dotykania własnych danych: `env XDG_DATA_HOME=/tmp/proba ./target/debug/keja`.
- Przy pierwszym uruchomieniu ustawiasz hasło główne (co najmniej 8 znaków). Nie da się go odzyskać: bez niego pliku nie można odszyfrować.
- Masz już plik z hostami z innego komputera? Na ekranie pierwszego uruchomienia wybierz "Mam już plik z hostami..." i wskaż plik `hosts.mrm` (z katalogu danych tamtego komputera albo z folderu synchronizacji). Program sprawdza tylko, czy to plik z hostami, kopiuje go do katalogu danych i pyta o jego hasło główne (oraz klucz sprzętowy albo kod, jeśli plik ich wymaga). Wskazanego pliku nie zmienia. Jeśli hasło nie pasuje, "To nie ten plik" odkłada przyjętą kopię pod nazwę `hosts.mrm.rejected-<czas>` i wraca do pierwszego uruchomienia.
- Plik możesz zabezpieczyć kluczem sprzętowym FIDO2 (Ustawienia, Bezpieczeństwo). Sekret, który klucz zwraca (rozszerzenie hmac-secret), jest częścią szyfrowania: plik otwiera wtedy hasło główne razem z kluczem, także w innym narzędziu. Każdy zarejestrowany klucz (do 4) otwiera plik sam, więc zarejestruj dwa i trzymaj drugi w bezpiecznym miejscu; kodu odzyskiwania nie ma i po utracie jedynego klucza pliku nie da się otworzyć. Klucz musi mieć ustawiony PIN. Na Linuksie program pyta o PIN sam i rozmawia z kluczem po USB (dostęp do urządzenia dają zalogowanemu użytkownikowi reguły udev z systemd), na Windows pyta okno systemu. Kopie zapasowe pliku sprzed dodania klucza nadal otwiera samo hasło: jeśli to ma znaczenie, usuń je po dodaniu klucza. Plik z kluczem ma nowszą wersję formatu i starsze wersje programu go nie otworzą.
- Otwieranie pliku możesz dodatkowo zabezpieczyć kodem jednorazowym z aplikacji uwierzytelniającej (TOTP; Ustawienia, Bezpieczeństwo). Sekret leży w zaszyfrowanym pliku, więc to bramka w programie, a nie część szyfrowania: chroni przed otwarciem pliku w programie przez kogoś, kto zna samo hasło, ale nie przed odszyfrowaniem pliku innym narzędziem. Przy włączaniu dostajesz kody zapasowe; bez telefonu i bez nich pliku nie otworzysz w programie. Plik z włączonymi kodami ma nowszą wersję formatu i starsze wersje programu go nie otworzą.
- Klucz prywatny SSH możesz zapisać w pliku hostów (jest odszyfrowywany przy imporcie i chroniony hasłem głównym) albo wskazać ścieżką do pliku; program korzysta też z agenta SSH.
- Dziennik sesji, jeśli go włączysz, zapisuje wyjście terminala jawnym tekstem w katalogu `logs` (na Linuksie z dostępem tylko dla właściciela).
- Pola ze ścieżkami (folder synchronizacji, plik klucza SSH, plik eksportu, cel pobierania) mają obok przycisk otwierający systemowe okno wyboru. Okno tylko podaje ścieżkę: program nie dostaje przez nie dostępu do żadnych plików, a ścieżkę nadal można wpisać ręcznie.
- Schowek RDP działa tylko wtedy, gdy widok sesji ma fokus, i da się go wyłączyć w Ustawieniach.
- Po uruchomieniu program pyta `api.github.com` o listę wydań i informuje, gdy jest nowsza wersja. To jedyne połączenie, którego nie zlecasz sam; nie wysyła żadnych danych z programu, niczego nie pobiera i da się je wyłączyć (Ustawienia, Narzędzia).

## Praca nad kodem

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # w tym testy na prawdziwym sshd (ok. 20 s)
cargo test --manifest-path tools/rdp/Cargo.toml # testy procesu RDP
pnpm --dir app/ui check                         # svelte-check
pnpm --dir app/ui test                          # vitest
```

Sam interfejs da się obejrzeć w przeglądarce bez Tauri i bez prawdziwych połączeń: `pnpm --dir app/ui dev`, potem `http://localhost:1420/mock.html?seed=1`.

Układ repozytorium:

| Katalog | Zawartość |
|---|---|
| `crates/lang` | język komunikatów backendu (angielski i polski) |
| `crates/vault` | format i szyfrowanie pliku, kopie zapasowe |
| `crates/model` | drzewo hostów, dziedziczenie ustawień, parser linków |
| `crates/ssh` | sesje SSH, bastiony, agent |
| `crates/sync` | synchronizacja pliku przez folder |
| `crates/fido` | klucz sprzętowy FIDO2 (hmac-secret) jako składnik szyfrowania pliku (Linux: USB HID, Windows: WebAuthn, atrapa do testów) |
| `crates/keygrab` | hak klawiatury Windows do przechwytywania klawiszy w sesji RDP |
| `crates/rdp`, `crates/rdp-proto` | klient procesu RDP i wspólny protokół |
| `crates/app` | aplikacja Tauri: komendy, sesje, schowek, zasobnik |
| `app/ui` | interfejs (Svelte 5, xterm.js) |
| `tools/rdp` | proces RDP na IronRDP i sonda diagnostyczna |
| `design` | tokeny wizualne, ikony i plansze projektu |

Więcej: [CLAUDE.md](CLAUDE.md) (architektura i pułapki, pisane dla asystenta kodu, ale przydatne także ludziom).

## Licencja

Do wyboru: [MIT](LICENSE-MIT) albo [Apache-2.0](LICENSE-APACHE).

Wbudowana czcionka terminala Iosevka Term Nerd Font Mono (podzbiór, w `app/ui/src/fonts/iosevka-term-nerd`) jest na licencji SIL Open Font License 1.1, a licencje zestawów ikon wymienia jej README.
