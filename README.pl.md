# Keja

Sesje SSH, RDP, VNC i FTP w jednym drzewie hostów, a wszystkie hasła w pliku zaszyfrowanym Twoim hasłem głównym.

Wersja angielska: [README.md](README.md).

Keja to desktopowy menedżer sesji w duchu mRemoteNG: katalogi, których ustawienia spływają na hosty, prawdziwy terminal, zdalny pulpit w karcie i do czterech sesji obok siebie. Jest dla osób, które opiekują się wieloma serwerami i maszynami z Windows i chcą ustawić użytkownika, domenę, hasło albo bastion raz na katalog, a nie osobno dla każdego hosta. To wolne oprogramowanie napisane w Rust z Tauri 2, na Linuksa, Windows i macOS, z interfejsem po angielsku albo po polsku. Keja w mowie żeglarzy to nabrzeże, przy którym się cumuje.

![Keja z drzewem hostów, terminalem SSH i panelem plików na serwerze](design/screenshots/ssh.webp)

**[Pobierz najnowsze wydanie](https://github.com/KazmirBO/keja/releases/latest)** · [Wszystkie wydania i wydania wstępne](https://github.com/KazmirBO/keja/releases) · [Lista zmian](CHANGELOG.md) · [Strona programu](https://kazmirbo.github.io/keja/)

## Możliwości

Hosty VNC i FTP, karta plików, przekierowania portów, fragmenty komend, RDP przez bastion, import z innych programów i aktualizacja z okna programu wchodzą z wersją 0.2.2, na razie dostępną jako [wydanie wstępne](https://github.com/KazmirBO/keja/releases).

- **Drzewo hostów** z katalogami, ulubionymi, wyszukiwaniem, przeciąganiem, kolejnością według nazwy albo własną, duplikowaniem hosta i podglądem notatki. Port, użytkownik, domena, hasło, bastion i schemat terminala dziedziczą się z katalogu, a host może każde pole nadpisać.
- **Terminal SSH** w karcie (xterm.js z WebGL): klucz prywatny z pliku hostów albo ze ścieżki, agent SSH albo hasło, łańcuchy bastionów (jak ProxyJump), kody jednorazowe, o które serwer pyta przy logowaniu, starsze algorytmy dla starych urządzeń (np. AIX), zapamiętane klucze hostów z ostrzeżeniem o zmianie, polecenie po zalogowaniu, przekierowania portów zapisane przy hoście (lokalne, zdalne i proxy SOCKS5, jak `ssh -L`, `-R` i `-D`) uruchamiane z każdym terminalem i wypisane ze stanem na pasku sesji (takie, które wpuszcza inne komputery, rusza dopiero, gdy zezwolisz na nie na tym komputerze), opcjonalny dziennik sesji, szukanie w buforze z podświetleniem wszystkich trafień i licznikiem oraz adresy http(s) w wyjściu, które Ctrl+klik otwiera w przeglądarce (Ctrl+Shift+klik je kopiuje).
- **Pliki na serwerze** przez SFTP: wysuwany panel obok terminala, który idzie za jego bieżącym katalogiem, albo karta plików bez terminala (także dla kont ograniczonych do SFTP). Wysyłanie przez upuszczenie plików na terminal, pobieranie plików i całych katalogów, tworzenie katalogów, zmiana nazwy i usuwanie.
- **Hosty FTP** otwierają tę samą kartę plików. Domyślnie połączenie to jawne FTPS, a certyfikat serwera jest zaufany po odcisku; zwykłe FTP tylko wtedy, gdy je wybierzesz, z ostrzeżeniem. Bez nazwy użytkownika Keja loguje się anonimowo; gdy konto może tylko dodawać pliki, po pierwszej odmowie nowe pliki trafiają od razu pod swoje nazwy, a FTP zawsze łączy się bezpośrednio, bez bastionu. Plik hostów z hostem FTP wymaga wersji 0.2.2-rc6 lub nowszej.
- **RDP w karcie** z NLA, także przez bastion (tunel SSH zestawiany przez Keję): rozdzielczość i skala (HiDPI) podążają za oknem i jego ekranem albo obraz skaluje się do okna, dźwięk zdalnego pulpitu, pełny ekran, Ctrl+Alt+Del, przechwytywanie klawiszy systemowych (Win, Alt+Tab), schowek w obie strony z tekstem, obrazami, plikami i katalogami, zapamiętane certyfikaty i profil łącza dla szybkich albo wolnych połączeń. Na Windows także przekierowanie kluczy bezpieczeństwa FIDO2 (Keja uruchomiona na zdalnym pulpicie może otworzyć plik hostów chroniony takim kluczem) i czytników kart inteligentnych oraz challenge-response YubiKeya dla KeePassXC na zdalnym pulpicie.
- **VNC w karcie**: host typu VNC łączy się z serwerem VNC (TigerVNC, TightVNC, x11vnc, Udostępnianie ekranu w macOS) hasłem VNC albo, na macOS, kontem macOS, bezpośrednio albo przez bastion. Obraz dopasowuje się do okna albo jest 1:1 (pulpity do 7680x4320 pikseli łącznie), kursor serwera, pełny ekran i Ctrl+Alt+Del. Samo VNC nie jest szyfrowane, więc w sieci, której nie ufasz, używaj bastionu; schowka jeszcze nie ma. Hasło wzięte z katalogu trafia pod nowy adres dopiero po Twojej zgodzie, a nazwę użytkownika konta macOS trzeba wpisać w samym hoście. Nieobsługiwane: serwery przyjmujące tylko szyfrowane połączenia, np. wayvnc z domyślnymi ustawieniami w Raspberry Pi OS. Plik hostów z hostem VNC wymaga wersji 0.2.2-rc8 lub nowszej.
- **Akceleracja sprzętowa**: RDP korzysta z potoku graficznego (EGFX), więc serwer może wysyłać H.264, dekodowane na karcie graficznej przez GStreamer na Linuksie (VA-API, NVDEC) albo Media Foundation na Windows, z procesorem jako zapasem. Obraz RDP i terminal są rysowane przez WebGL.
- **Podział ekranu** na maksymalnie cztery sesje obok siebie albo jedna nad drugą, przez przeciągnięcie karty na obszar sesji, z powiększaniem pojedynczego panelu.
- **Fragmenty komend** zapisane w pliku hostów i wysyłane z menu karty do jednego terminala, do wszystkich paneli podzielonego ekranu albo do wybranych sesji naraz; tak samo idzie tekst wpisany jednorazowo.
- **Konsola CLI hostów Windows**: "Połącz z CLI" na hoście RDP otwiera Windows PowerShell, PowerShell 7 albo cmd przez OpenSSH Server na tym samym koncie.
- **Szybkie łączenie** (Ctrl+Shift+K), które zaczyna od ostatnio używanych hostów, oraz linki `ssh://` i `rdp://`, które otwierają zapisany host albo formularz nowego i nigdy nie łączą się bez pytania.
- **Synchronizacja przez folder** (Syncthing, Nextcloud, udział sieciowy) z wykrywaniem konfliktów, podglądem różnic i scalaniem zmian z obu stron (wersję wybierasz tylko dla elementów zmienionych po obu stronach).
- **Import i eksport**: zaszyfrowane pliki eksportu z wyborem danych (np. bez haseł), zwykła lista hostów w CSV, na przykład zrzucona z Active Directory ([niżej](#import-listy-hostów-z-csv)), oraz hosty z innych programów: konfiguracja klienta OpenSSH, połączenia mRemoteNG i pliki Pulpitu zdalnego ([niżej](#import-z-innych-programów)).
- Ikona w zasobniku, automatyczne blokowanie po bezczynności, jasny i ciemny motyw, edytowalne skróty, wybrana czcionka terminala (wbudowana Iosevka Term z ikonami Nerd Fonts dla promptów takich jak Starship), lista zaufanych kluczy hostów i certyfikatów, powiadomienia o nowych wersjach, instalowanych jednym kliknięciem ([niżej](#aktualizacja)), i dziennik diagnostyczny bez sekretów.

## Zrzuty ekranu

| Podział ekranu | Ustawienia, które spływają | Jasny motyw |
|---|---|---|
| ![Dwie sesje SSH obok siebie](design/screenshots/split.webp) | ![Właściwości hosta z wartościami dziedziczonymi z katalogów](design/screenshots/host.webp) | ![To samo okno w jasnym motywie z panelem plików](design/screenshots/light.webp) |
| Do czterech paneli, przez przeciągnięcie karty albo z menu karty. | Host pokazuje, z którego katalogu pochodzi każda dziedziczona wartość. | Panel plików idzie za bieżącym katalogiem terminala. |

Zrzuty pokazują interfejs po angielsku; po polsku wygląda tak samo.

## Instalacja

Każde wydanie na GitHubie ma pakiety budowane przez GitHub Actions z gałęzi `main`. Nie są jeszcze podpisane.

- **Linux**: `keja_<wersja>_amd64.deb` dla Debiana 12, Ubuntu 22.04 lub nowszych. Do H.264 w RDP zainstaluj wtyczki GStreamera `gstreamer1.0-plugins-bad` (VA-API, NVDEC) i `gstreamer1.0-libav` (dekodowanie programowe); bez nich RDP działa z innymi kodekami.
- **Gentoo**: pakiet `net-misc/keja-bin` w overlayu [KazmirBO/gentoo-overlay](https://github.com/KazmirBO/gentoo-overlay), robiony z pakietu deb. Wydania wstępne wymagają wpisu `net-misc/keja-bin **` w `package.accept_keywords`.
- **Windows**: `keja_<wersja>_x64-setup.exe`, 64-bitowy instalator. Windows ostrzega o nieznanym wydawcy. Windows w edycji N dekoduje H.264 dopiero z pakietem Media Feature Pack.
- **macOS**: `keja_<wersja>_aarch64.dmg` dla Apple silicon i macOS 11 lub nowszego. Przed pierwszym uruchomieniem zdejmij atrybut kwarantanny poleceniem `xattr -dr com.apple.quarantine /Applications/Keja.app` albo zezwól na program w Ustawieniach systemowych, Prywatność i ochrona.

Każde wydanie ma plik `SHA256SUMS` i atestację pochodzenia buildu. W katalogu z pobranymi plikami:

```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify keja_<wersja>_x64-setup.exe --repo KazmirBO/keja
```

Suma kontrolna wykrywa uszkodzone pobranie; podmianę pakietu w wydaniu wykrywa dopiero atestacja.

Gdy okno zostaje puste (na Linuksie zwykle sterownik NVIDIA z WebKitGTK), uruchom Keję z `WEBKIT_DISABLE_DMABUF_RENDERER=1` albo ustaw `"hardware_acceleration": false` w `config.json` w katalogu danych.

### Aktualizacja

Gdy jest nowsza wersja, na dole okna, w Ustawieniach, Narzędzia i w "O programie" pojawia się "Zaktualizuj do ...". Przycisk jest też na ekranie odblokowania, razem ze "Sprawdź aktualizacje", więc pliku hostów nie trzeba odblokowywać. Po kliknięciu Keja pobiera pakiet z wydania na GitHubie, sprawdza go sumą SHA-256 podaną przez GitHuba i instaluje. Gdy są otwarte sesje, najpierw pyta, bo ponowne uruchomienie je rozłącza.

- **Windows**: instalator pokazuje tylko pasek postępu i uruchamia Keję ponownie.
- **Debian, Ubuntu**: pakiet instaluje `apt-get`, gdy system zapyta o hasło administratora (`pkexec`), a potem Keja uruchamia się ponownie.
- **Gentoo**: pliki należą do Portage, więc Keja pokazuje tylko komendę `emerge` do skopiowania.
- **macOS**: Keja otwiera pobrany obraz dysku, a program przeciągasz do Aplikacji.

Kopia zbudowana ze źródeł albo rozpakowana ręcznie dostaje odnośnik do strony wydań. Suma kontrolna wykrywa uszkodzone pobranie, a nie podmianę pakietu w wydaniu; żeby mieć tę pewność, pobierz pakiet samodzielnie i sprawdź atestację jak wyżej.

## Pierwsze uruchomienie

Przy pierwszym uruchomieniu ustawiasz hasło główne (co najmniej 8 znaków). Nie da się go odzyskać: bez niego pliku hostów nie można odszyfrować. Jeśli masz już plik z hostami z innego komputera, wybierz "Mam już plik z hostami..." i wskaż jego `hosts.mrm`; program kopiuje go do katalogu danych i pyta o jego hasło, nie zmieniając wskazanego pliku.

Plik hostów `hosts.mrm` leży w katalogu danych: na Linuksie `~/.local/share/dev.multiremotemanager.client/`, w Windows `%APPDATA%\dev.multiremotemanager.client\`, na macOS `~/Library/Application Support/dev.multiremotemanager.client/` (identyfikator pochodzi z wczesnej roboczej nazwy programu i zostaje, żeby istniejące dane się odnalazły). Żeby wypróbować program bez dotykania własnych danych, zakończ Keję i uruchom ją poleceniem `env XDG_DATA_HOME=/tmp/proba keja`. Gdy inna Keja już działa, to polecenie tylko pokaże jej okno, z prawdziwymi hostami.

## Bezpieczeństwo

- Plik hostów jest szyfrowany w całości algorytmem XChaCha20-Poly1305 kluczem wyprowadzonym z hasła głównego przez Argon2id. Odszyfrowuje go tylko backend w Rust, a hasła nigdy nie trafiają do warstwy interfejsu. Zapis jest atomowy, z rotowanymi kopiami zapasowymi (domyślnie pięć, do 20) i wersją z początku każdego z ostatnich 7 dni ze zmianami; można je przywrócić z programu.
- Opcjonalnie **klucz sprzętowy FIDO2** staje się częścią szyfrowania (rozszerzenie hmac-secret): plik otwiera wtedy tylko hasło razem z jednym z maksymalnie czterech zarejestrowanych kluczy. Klucz musi mieć PIN. Zarejestruj dwa i trzymaj drugi w bezpiecznym miejscu albo utwórz **kod odzyskiwania**: 28 znaków do zapisania, które razem z hasłem otwierają plik zamiast klucza, także w systemie bez obsługi kluczy, i pozwalają usunąć zgubiony klucz. Kod działa wiele razy, zmiana hasła go zachowuje, a usunięcie dowolnego klucza unieważnia. Klucz można zarejestrować na komputerze, do którego jest wpięty, albo przez RDP z włączonym przekierowaniem kluczy zabezpieczeń; w Windows zajmuje on jedno z miejsc na klucze dostępu na kluczu. Kopie zapasowe sprzed dodania klucza nadal otwiera samo hasło, dlatego po dodaniu klucza albo zmianie hasła program wypisuje starsze kopie i proponuje ich usunięcie.
- Opcjonalnie przed otwarciem pliku wymagany jest **kod jednorazowy (TOTP)**, z kodami zapasowymi. To bramka w programie, a nie część szyfrowania. Plik z kluczem sprzętowym albo kodami ma nowszą wersję formatu, której starsze wersje programu nie otworzą, a plik z kodem odzyskiwania wymaga wersji, która zna takie kody.
- Klucz prywatny SSH (Ed25519, ECDSA, RSA albo postkwantowy klucz hybrydowy z OpenSSH: `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) można zapisać w pliku hostów, pod ochroną hasła głównego, albo wskazać ścieżką.
- Klucze hostów oraz certyfikaty RDP i FTPS są zapamiętywane, z ostrzeżeniem o zmianie. Ten sam adres prywatny za dwoma bastionami to dwa różne serwery.
- Schowek RDP działa tylko wtedy, gdy widok sesji ma fokus, i da się go wyłączyć dla hosta albo katalogu, a w Ustawieniach dla wszystkich. Serwer z przekierowanym kluczem bezpieczeństwa też może go użyć tylko wtedy.
- Dziennik sesji, jeśli go włączysz, zapisuje wyjście terminala jawnym tekstem w katalogu `logs`. Dziennik diagnostyczny pomija sekrety, ale zawiera nazwy, adresy i loginy; "Kopiuj do zgłoszenia" zamienia je na znaczniki.
- Jedyne połączenie, które Keja nawiązuje sama, to sprawdzenie nowych wydań w `api.github.com` po uruchomieniu. Nie wysyła żadnych danych z programu, niczego nie pobiera i da się je wyłączyć w Ustawieniach, Narzędzia. Nową wersję program pobiera dopiero po kliknięciu "Zaktualizuj do ..." (zobacz [Aktualizacja](#aktualizacja)).

## Stan

Wczesna wersja rozwojowa, budowana i używana codziennie na Linuksie (Gentoo, KDE na Waylandzie). Każda zmiana wychodzi najpierw jako wydanie wstępne, a wydanie stabilne zbiera je, gdy się sprawdzą. Na Windows sprawdzono instalator, sesje RDP i przechwytywanie klawiszy, ale większość funkcji nie ma tam pełnego sprawdzenia. Na macOS program został tylko zbudowany i uruchomiony do ekranu pierwszego uruchomienia; przechwytywania klawiszy systemowych w RDP, klucza sprzętowego i dekodowania H.264 na macOS jeszcze nie ma.

Sprawdzone w codziennym użyciu: sesje SSH (także przez bastion), RDP z NLA i rozmiarem pulpitu podążającym za oknem, schowek RDP w obie strony, połączenia z serwerami usług pulpitu zdalnego i długie sesje RDP na Windows, zapasowy TLS dla starszych serwerów Windows (z Windows), challenge-response YubiKeya dla KeePassXC przez RDP (z czytnikami przekierowanymi pod neutralnymi nazwami), otwieranie pliku hostów kluczem FIDO2 przekierowanym przez RDP, instalacja aktualizacji z okna programu, własna kolejność drzewa i powiadomienia o wydaniach wstępnych.

Czeka na sprawdzenie w praktyce: otwieranie pliku hostów kluczem FIDO2 wpiętym do tego samego komputera z Windows, dodawanie klucza do pliku hostów na Windows i przez RDP, otwieranie pliku kodem odzyskiwania, logowanie na stronach kluczem FIDO2 przekierowanym przez RDP, karty inteligentne w przekierowanym czytniku, dekodowanie H.264 na prawdziwej karcie graficznej i serwerze, zapasowy TLS dla starszych serwerów Windows na Linuksie i macOS, FTP i VNC z prawdziwymi serwerami, Kerberos z prawdziwym KDC, sesje SSH i RDP na macOS.

Poza zakresem: edycja plików na serwerze i zmiana ich uprawnień, przekierowanie X11 i agenta. Jeszcze niezrobione: wiele monitorów w RDP, rejestracja schematów linków w Windows.

## Import listy hostów z CSV

Oprócz własnych plików eksportu Keja importuje zwykłą listę hostów w CSV (Ustawienia, "Import i eksport"). Plik ma wiersz nagłówka i kolumny:

| Kolumna | Znaczenie |
|---|---|
| `name` | nazwa hosta w drzewie |
| `address` | adres albo nazwa DNS |
| `protocol` | `ssh`, `rdp`, `ftp` albo `vnc` |
| `folder` | opcjonalnie: ścieżka katalogów rozdzielona ukośnikiem, np. `Serwery/Bazy` |

Separatorem może być przecinek, średnik albo tabulator, pola mogą być w cudzysłowach, a plik musi być w UTF-8. Polskie nazwy kolumn z wersji do 0.1.x (`nazwa`, `adres`, `protokol`, `katalog`) są nadal przyjmowane. Lista niesie tylko nazwy, adresy, protokół i katalogi; loginy i hasła ustawia się w programie, np. raz we właściwościach katalogu.

Identyfikator hosta wynika z jego adresu, a katalogu z jego ścieżki, więc import odświeżonej listy z opcją "Zaktualizuj" zmienia te same hosty zamiast je dublować i zachowuje dane ustawione w programie. Import nie usuwa hostów, które zniknęły z listy.

Nowy host w katalogu z zapisanym hasłem loguje się tym hasłem, dlatego podgląd i raport każdego importu wymieniają takie hosty z adresami. Raport wymienia też hosty, które już masz, a które plik przeniósł do takiego katalogu.

<details>
<summary>Przykład: komputery z jednostki organizacyjnej Active Directory</summary>

Jednostki podrzędne stają się podkatalogami (PowerShell z modułem ActiveDirectory; podstaw własną ścieżkę jednostki i sufiks DNS):

```powershell
$ou = "OU=Servers,DC=corp,DC=example"
$suffix = "corp.example"
Get-ADComputer -Filter * -SearchBase $ou | ForEach-Object {
  $parts = @($_.DistinguishedName -split '(?<!\\),' | Where-Object { $_ -like 'OU=*' } | ForEach-Object { $_.Substring(3) })
  [array]::Reverse($parts)
  [pscustomobject]@{ name = $_.Name; address = "$($_.Name).$suffix"; protocol = "rdp"; folder = $parts -join "/" }
} | Export-Csv -Path servers.csv -NoTypeInformation -Encoding UTF8
```

Żeby pominąć wybrane jednostki, dodaj filtr zaraz po `Get-ADComputer`, np. `| Where-Object { $_.DistinguishedName -notmatch 'OU=(Disabled|Linux),' }`.

</details>

## Import z innych programów

To samo okno (Ustawienia, "Import i eksport") czyta pliki innych programów; rodzaj pliku program rozpoznaje po zawartości. Ponowny import odświeżonego pliku z opcją "Zaktualizuj" zmienia te same hosty zamiast je dublować: adres, port i wartości zapisane w pliku pochodzą z pliku, a to, co ustawisz w Kei, a czego plik nie ma, zostaje. Wpisy, których nie da się zachować, są pomijane, a podgląd mówi, ile ich było.

- **Konfiguracja klienta OpenSSH** (`~/.ssh/config`): każdy alias `Host` bez wzorca staje się hostem SSH w katalogu `ssh_config`, z wartościami ustalonymi tak jak w `ssh` (wygrywa pierwsza wartość, `Host *` daje domyślne): `HostName`, `Port`, `User`, pierwszy `IdentityFile` (bezwzględny albo od `~`), `ProxyJump` jako bastion, gdy host skoku jest w tym samym pliku, oraz starsze algorytmy, gdy lista algorytmów dodaje któryś przez `+`. `Include` i bloki `Match` z warunkami są pomijane.
- **mRemoteNG** (`confCons.xml`): kontenery stają się katalogami, a połączenia SSH2, RDP i VNC hostami z portem, użytkownikiem, domeną, hasłem i opisem jako notatką; wartości, które mRemoteNG dziedziczy, zostają dziedziczone z katalogu (odziedziczony port zapisuje się na hoście). Hasła program odszyfrowuje domyślnym hasłem głównym mRemoteNG albo, gdy plik ma własne, tym, które wpiszesz (pliki AES-GCM z mRemoteNG 1.76 i starsze AES-CBC; inne szyfry przychodzą bez haseł). Hasła trafiają do programu tylko przy zaznaczonym polu "Hasła".
- **Pulpit zdalny** (`.rdp`): jeden host RDP nazwany od pliku, z adresem, portem, użytkownikiem i domeną. Hasło zapisane w pliku jest zaszyfrowane dla konta Windows jego autora i program go nie czyta.

## Budowa ze źródeł

Wymagania:

- Rust 1.94 lub nowszy, Node.js 22 lub nowszy, pnpm.
- Linux: WebKitGTK 4.1, GTK 3 i libsoup 3 (w Debianie i Ubuntu `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libsoup-3.0-dev`), biblioteka appindicator dla ikony w zasobniku, `libudev-dev` dla klucza sprzętowego, `libssl-dev` i `libasound2-dev` (dźwięk) dla procesu RDP oraz `libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev` dla H.264.
- Windows: Visual Studio Build Tools z obsługą C++. NASM nie jest potrzebny: `.cargo/config.toml` pozwala bibliotece kryptograficznej użyć gotowych obiektów.
- macOS 11 lub nowszy: narzędzia wiersza poleceń Xcode (`xcode-select --install`). OpenSSL dla procesu RDP jest budowany ze źródeł i linkowany statycznie.
- Do testów opcjonalnie: OpenSSH (`sshd`, `ssh-agent`) i `freerdp-shadow-cli`; testy, które ich potrzebują, pomijają się, gdy ich nie ma.

Z katalogu repozytorium (działa w bash i w fish):

```
pnpm --dir app/ui install
pnpm --dir app/ui build
cargo build --manifest-path tools/rdp/Cargo.toml
mkdir -p crates/app/binaries
cp tools/rdp/target/debug/rdp-worker "crates/app/binaries/keja-rdp-worker-$(rustc -vV | sed -n 's/^host: //p')"
cargo build -p app --features custom-protocol
./target/debug/keja
```

- RDP działa w osobnym procesie (`tools/rdp`, własny workspace Cargo), żeby awaria albo limit pamięci dotyczyły jednej sesji, a nie całej aplikacji. Aplikacja potrzebuje jego kopii w `crates/app/binaries`, także do `cargo clippy` i `cargo test` całego workspace. Na Windows plik ma rozszerzenie `.exe`.
- Cecha `custom-protocol` wbudowuje interfejs w binarkę. Bez niej okno ładuje `http://localhost:1420` i potrzebuje działającego `pnpm --dir app/ui dev`.
- Po zmianie interfejsu powtórz `pnpm --dir app/ui build` i budowę aplikacji, a po zmianie procesu RDP jego budowę.

Pakiety: `scripts/build-release.sh --bundles deb` buduje deb z procesem RDP w środku, a `scripts/build-release.sh --bundles app,dmg` aplikację i obraz dysku dla macOS. Wydanie na GitHubie (tag, instalator, deb, obraz dysku i `SHA256SUMS`) robi workflow `release` uruchamiany ręcznie z `main`; wersję bierze z `crates/app/tauri.conf.json`, a opis z `CHANGELOG.md`.

## Praca nad kodem

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                          # w tym testy na prawdziwym sshd (ok. 20 s)
cargo test --manifest-path tools/rdp/Cargo.toml # testy procesu RDP
pnpm --dir app/ui check                         # svelte-check
pnpm --dir app/ui test                          # vitest
```

Sam interfejs działa w przeglądarce bez Tauri i bez prawdziwych połączeń: `pnpm --dir app/ui dev`, potem `http://localhost:1420/mock.html?seed=1`.

| Katalog | Zawartość |
|---|---|
| `crates/lang` | język komunikatów backendu (angielski i polski) |
| `crates/vault` | format i szyfrowanie pliku hostów, kopie zapasowe |
| `crates/model` | drzewo hostów, dziedziczenie ustawień, parser linków |
| `crates/ssh` | sesje SSH, bastiony, agent, SFTP |
| `crates/ftp` | sesje FTP i FTPS |
| `crates/rfb` | klient VNC (RFB) |
| `crates/sync` | synchronizacja pliku przez folder |
| `crates/fido` | klucz sprzętowy FIDO2 (hmac-secret) jako część szyfrowania |
| `crates/update` | pobieranie, suma kontrolna i instalacja nowej wersji |
| `crates/keygrab` | hak klawiatury Windows do przechwytywania klawiszy w RDP |
| `crates/rdp`, `crates/rdp-proto` | klient procesu RDP i wspólny protokół |
| `crates/app` | aplikacja Tauri: polecenia, sesje, schowek, zasobnik |
| `app/ui` | interfejs (Svelte 5, xterm.js) |
| `tools/rdp` | proces RDP na IronRDP i sonda diagnostyczna |
| `design` | ikony, plansze projektowe i zrzuty ekranu |
| `site` | [strona programu](https://kazmirbo.github.io/keja/) na GitHub Pages |

Architektura i pułapki są opisane w [CLAUDE.md](CLAUDE.md), napisanym dla asystenta programistycznego, ale przydatnym także ludziom.

## Licencja

Do wyboru: [MIT](LICENSE-MIT) albo [Apache-2.0](LICENSE-APACHE).

Wbudowana czcionka terminala Iosevka Term Nerd Font Mono (podzbiór, w `app/ui/src/fonts/iosevka-term-nerd`) jest na licencji SIL Open Font License 1.1, a licencje zestawów ikon są wymienione w jej README.
