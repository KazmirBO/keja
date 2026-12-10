# Zmiany

Opis wydań. Sekcja danej wersji trafia do opisu wydania na GitHubie (workflow `release`).

## 0.1.3 - 2026-12-10

Wydanie stabilne. Zbiera zmiany z wydań wstępnych 0.1.3-rc1 do 0.1.3-rc5; ich szczegółowe opisy są niżej. Kod jest ten sam co w rc5, zmienia się tylko numer wersji. Pakiety są niepodpisane, więc Windows przy instalacji ostrzega o nieznanym wydawcy.

Potwierdzone w działającym programie (zgłoszenia z 10.12.2026): połączenie RDP ze starszym serwerem Windows, czyli druga próba TLS przez Schannel i pomiar łącza po licencjonowaniu, oraz połączenie SSH ze starszym przełącznikiem. Nowe funkcje z rc3 i sesja RDP na nowszym stosie IronRDP (schowek, zmiana rozdzielczości) mają zgłoszenie ogólne, bez rozpisania na kroki. Niepotwierdzone z prawdziwym serwerem: druga próba TLS z Linuksa (OpenSSL), poprawki RDP z rc1 (licencjonowanie usług pulpitu zdalnego, długie sesje na Windows), Kerberos, karty i WebAuthn przez RDP.

### Przed aktualizacją

- Format pliku z hostami się nie zmienił: wersja 0.1.2 otwiera plik zapisany przez 0.1.3 i odwrotnie.
- Pakiet deb zależy teraz także od `libssl3` (jest w Ubuntu 22.04 i w Debianie 12).
- Budowa ze źródeł wymaga Rusta 1.94, a na Linuksie nagłówków OpenSSL (`libssl-dev`).

### Zmiany względem 0.1.2

- RDP, starsze serwery Windows: druga próba TLS biblioteką systemu (Schannel na Windows, OpenSSL na Linuksie), gdy serwer nie ma nowoczesnych szyfrów (rc4), oraz odpowiedź na pomiar łącza, który serwer wysyła w trakcie licencjonowania i po nim (rc1, rc5).
- RDP: długie sesje na Windows nie urywają się już błędem "cannot decrypt peer's message" (rc1). Proces RDP działa na nowszym stosie IronRDP, a wadliwa bitmapa z serwera nie kończy sesji (rc3).
- SSH i urządzenia sieciowe: połączenie ze starszymi przełącznikami, które przy wymianie kluczy group-exchange podają małą grupę DH, dokładniejsze komunikaty o brakujących algorytmach i o niedostępnym agencie na Windows (rc2).
- SSH: pytania serwera przy logowaniu, np. o kod jednorazowy, także w logowaniu łańcuchowym (klucz, potem kod) (rc3).
- Terminal: szukanie w buforze i odnośniki kopiowane przez Ctrl+klik (rc3).
- Plik z hostami i ustawienia: przyjęcie istniejącego pliku przy pierwszym uruchomieniu, lista zaufanych kluczy hostów i certyfikatów RDP z usuwaniem, wybór ścieżek systemowym oknem, ostatnio używane hosty w szybkim łączeniu, pytanie przed blokadą pliku przy połączonych sesjach i podpowiedzi pierwszych kroków w pustym drzewie (rc3).
- Dziennik diagnostyczny: wpisy o pytaniach o zaufanie i ich wyniku (rc2) oraz o drugiej próbie TLS (rc4).
- Zależności: Tauri 2.13.0, russh 0.66.1, Svelte 5.60.2, Vite 8.4.1 i pozostałe paczki na najnowszych zgodnych wersjach (rc3). Usunięte porady bezpieczeństwa: RUSTSEC-2026-0649 i RUSTSEC-2026-0650 (`serde_json`, rc1), RUSTSEC-2026-0620 (`curve25519-dalek`, rc3), RUSTSEC-2026-0662 (`p521` i `ecdsa`, rc5).
- Pakiet deb: wpis w menu ma kategorie `Network;RemoteAccess` (rc3).

### Pakiety

- `keja_0.1.3_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.3-rc5 - 2026-12-10

Wydanie wstępne, piąty kandydat do wersji 0.1.3: pakiety są niepodpisane. Dwie zmiany względem rc4: poprawka łączenia RDP ze starszym serwerem Windows i aktualizacja dwóch paczek kryptograficznych po poradzie bezpieczeństwa. Poprawka RDP jest sprawdzona testami jednostkowymi i czeka na próbę z prawdziwym serwerem. Druga próba TLS przez Schannel z rc4 zadziałała na prawdziwym serwerze (2026-12-10).

### Poprawki

- RDP: połączenie ze starszym serwerem Windows kończyło się po zaufaniu certyfikatowi błędem "uwierzytelnianie (NLA) i licencjonowanie: ... MultitransportRequestPdu ... received 10 bytes, expected 28 bytes". Serwer wysyła pomiar łącza (auto-detekcję) także po licencjonowaniu, a biblioteka RDP przyjmowała w tym miejscu tylko żądanie transportu UDP. Program odpowiada teraz na taki pomiar do końca zestawiania sesji, tak jak od rc1 robi to w trakcie licencjonowania.

### Zmiany

- Zależności: `p521` 0.14.1 i `ecdsa` 0.17.1 w programie i w procesie RDP (porada RUSTSEC-2026-0662 o podpisie ECDSA P-521).

### Pakiety

- `keja_0.1.3-rc5_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3-rc5_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.3-rc4 - 2026-12-09

Wydanie wstępne, czwarty kandydat do wersji 0.1.3: pakiety są niepodpisane. Jedna zmiana względem rc3: druga próba TLS dla starszych serwerów RDP. Sprawdzona testami na Linuksie (OpenSSL); droga dla Windows (Schannel) nie była jeszcze uruchamiana i czeka na próbę z prawdziwym serwerem.

### Poprawki

- RDP: połączenie ze starszym serwerem, który nie ma nowoczesnych szyfrów TLS (np. Windows Server 2012 R2 z certyfikatem RSA), kończyło się od razu błędem "połączenie: TLS: ... (os error 10054)". Gdy pierwsze uzgadnianie TLS kończy się brakiem wspólnej wersji albo szyfru, program łączy się od nowa i używa biblioteki TLS systemu: Schannel na Windows, OpenSSL na Linuksie. Wersje i szyfry wyznaczają wtedy ustawienia systemu. Pytanie o certyfikat serwera pojawia się jak dotąd, jeden raz. Dziennik diagnostyczny dostaje wpisy "TLS: ..." z powodem drugiej próby i jej wynikiem.

### Zmiany

- Pakiet deb zależy od `libssl3`, a budowa na Linuksie wymaga nagłówków OpenSSL (`libssl-dev`).

### Pakiety

- `keja_0.1.3-rc4_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3-rc4_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.3-rc3 - 2026-12-09

Wydanie wstępne, trzeci kandydat do wersji 0.1.3: pakiety są niepodpisane. Nowe funkcje SSH, terminala i ustawień, wszystkie zależności na aktualnych wersjach oraz proces RDP na nowszym stosie IronRDP. Sprawdzone testami (w tym z lokalnym serwerem testowym FreeRDP), ale jeszcze nie w oknie programu ani z serwerem Windows. Poprawki RDP z rc1 i SSH z rc2 bez zmian.

### Nowe

- SSH: pytania serwera przy logowaniu. Serwer, który po haśle albo po kluczu pyta o coś jeszcze (np. kod jednorazowy), dostaje odpowiedź z okna z pytaniem zamiast nieudanej próby. Działa też logowanie łańcuchowe (klucz, potem kod). Serwer może zadać najwyżej 3 pytania na próbę, a na odpowiedź jest 120 s.
- Terminal: szukanie w buforze. Pasek otwiera przycisk lupy, pozycja "Szukaj w terminalu" w menu karty albo akcja skrótów (bez klawisza domyślnego). Enter szuka wstecz, Shift+Enter w przód, Esc zamyka.
- Terminal: odnośniki. Ctrl+klik kopiuje adres do schowka, a pasek na dole pokazuje pełny adres pod kursorem. Program nie otwiera adresów z serwera w przeglądarce.
- Pierwsze uruchomienie: "Mam już plik z hostami..." przyjmuje istniejący plik `hosts.mrm` z innego komputera i od razu pyta o jego hasło. "To nie ten plik" wraca do wyboru, a wskazany plik odkłada jako `hosts.mrm.odrzucony-<czas>`.
- Ustawienia, Bezpieczeństwo: lista zaufanych kluczy hostów i certyfikatów RDP z wyszukiwaniem i usuwaniem ("Pokaż i usuń...").
- Wybór ścieżek systemowym oknem: przycisk przy folderze synchronizacji, pliku klucza SSH, pliku eksportu i celu pobierania.
- Szybkie łączenie bez wpisanego tekstu zaczyna od ostatnio używanych hostów (pamiętane na tym komputerze, poza plikiem z hostami).
- Blokada pliku z przycisku i ze skrótu pyta, gdy są połączone sesje i włączone jest pytanie przed zamknięciem karty. Blokada po bezczynności i z zasobnika nie pyta.
- Puste drzewo i pusty obszar sesji podpowiadają pierwsze kroki (nowy host, nowy katalog, import hostów).

### Zmiany

- RDP: proces RDP działa na nowszym stosie IronRDP (`ironrdp-connector` 0.12, `ironrdp-session` 0.13, `sspi` 0.23). Wadliwa bitmapa z serwera nie kończy już sesji: program ją odrzuca, prosi serwer o narysowanie pulpitu od nowa i zostawia wpis w dzienniku diagnostycznym. Nowe `sspi` poprawia logowanie NTLM i Kerberos. Niesprawdzone z serwerem Windows: Kerberos, licencjonowanie usług pulpitu zdalnego, schowek, zmiana rozdzielczości, karty i WebAuthn.
- Zależności: Tauri 2.13.0, russh 0.66.1, Svelte 5.60.2, Vite 8.4.1 i pozostałe paczki na najnowszych zgodnych wersjach; budowa wymaga Rusta 1.94. Z `tools/rdp` znika `curve25519-dalek` 5.0.0-rc.1 (porada RUSTSEC-2026-0620), jest 5.1.0.
- Nowy plik z hostami ma włączone pytania przed zamknięciem karty z połączoną sesją i przed zamknięciem programu. Istniejące pliki zachowują swoje ustawienie.
- Przykłady ścieżek w polach zależą od systemu, a Ustawienia wyjaśniają, że wydanie wstępne informuje o kolejnych wydaniach wstępnych niezależnie od opcji.
- Pakiet deb: wpis w menu ma kategorie `Network;RemoteAccess`.

### Pakiety

- `keja_0.1.3-rc3_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3-rc3_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.3-rc2 - 2026-12-08

Wydanie wstępne, drugi kandydat do wersji 0.1.3: pakiety są niepodpisane. Poprawki SSH dla starszych urządzeń sieciowych; sprawdzone testami (w tym z serwerem testowym, który podaje grupę DH 1024 bity), ale jeszcze nie z urządzeniami, na których występował błąd. Poprawki RDP z rc1 bez zmian.

### Poprawki

- SSH: połączenie z częścią starszych przełączników kończyło się błędem "Key exchange init failed" mimo włączonej opcji "Starsze algorytmy SSH". Przyczyna: przy wymianie kluczy group-exchange urządzenie podaje grupę DH mniejszą, niż przyjmuje biblioteka russh (dotąd co najmniej 3072 bity), a lista starszych algorytmów stawia group-exchange przed stałymi grupami. Teraz przy starszych algorytmach program przyjmuje grupy od 2048 bitów, a gdy wymiana kluczy mimo to się nie uda, łączy się ponownie bez group-exchange (ze stałą grupą DH) i zapamiętuje to dla tego serwera do zamknięcia programu. Dziennik diagnostyczny odnotowuje takie połączenie.
- SSH: gdy serwer oferuje tylko starsze algorytmy, a host nie ma włączonej opcji "Starsze algorytmy SSH", błąd podaje teraz, czego brakuje i co oferuje serwer, oraz podpowiada włączenie tej opcji (zamiast samego "No common Kex algorithm").
- SSH na Windows: komunikat "agent SSH jest niedostępny: early eof" mówi teraz wprost, że agent zamknął połączenie, co zwykle znaczy, że nie działa ani usługa agenta OpenSSH, ani Pageant. Dziennik odnotowuje też, że program w takiej sytuacji pyta o hasło i łączy ponownie.
- Dziennik diagnostyczny: pytanie o zaufanie do klucza hosta albo certyfikatu RDP zostawia wpis o pytaniu i o jego wyniku (zaufano, odrzucono w oknie, brak odpowiedzi w ciągu 120 s, przerwano), więc po wpisie "klucz hosta ... został odrzucony" widać, skąd wzięła się odmowa.

### Pakiety

- `keja_0.1.3-rc2_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3-rc2_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.3-rc1 - 2026-12-07

Wydanie wstępne, pierwszy kandydat do wersji 0.1.3: pakiety są niepodpisane. Dwie poprawki RDP; obie sprawdzone testami, ale jeszcze nie z serwerem, na którym występował błąd.

### Poprawki

- RDP: połączenie z częścią serwerów usług pulpitu zdalnego (z serwerem licencji) kończyło się błędem "decode during SERVER_NEW_LICENSE/LicenseExchangeState::UpgradeLicense ... decode error" (czasem "...PlatformChallenge"), a kolejna próba bywała udana. Prawdopodobna przyczyna: serwer wysyła w trakcie wymiany licencji pomiar sieci (auto-detekcję), który biblioteka IronRDP próbowała odczytać jako komunikat licencji. Teraz taki komunikat dostaje odpowiedź albo jest pomijany. Gdy licencjonowanie mimo to się nie uda, dziennik diagnostyczny pokazuje nagłówki ramki (bez treści), a błąd podaje pełny łańcuch przyczyn zamiast samego "decode error".
- RDP na Windows: długie sesje urywały się po kilkudziesięciu minutach błędem "odczyt z serwera: cannot decrypt peer's message". Proces RDP sprawdzał sieć odczytem z limitem czasu 5 ms, a po upływie takiego limitu Windows nie gwarantuje poprawnego stanu połączenia. W trakcie sesji gniazdo jest teraz nieblokujące.
- Zależności: serde_json 1.0.157 (porady bezpieczeństwa RUSTSEC-2026-0649 i RUSTSEC-2026-0650).

### Pakiety

- `keja_0.1.3-rc1_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.3-rc1_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2 - 2026-12-04

Wydanie stabilne. Zbiera zmiany z wydań wstępnych 0.1.2-rc1 do 0.1.2-rc12; ich szczegółowe opisy są niżej. Pakiety są niepodpisane, więc Windows przy instalacji ostrzega o nieznanym wydawcy.

Zmiany sprawdzono testami (w tym na lokalnym serwerze OpenSSH) i w atrapie interfejsu. Potwierdzeń w działającym programie jeszcze nie mają, w szczególności podział ekranu, panel plików, pobieranie, logowanie do switchy i konsola CLI z prawdziwym serwerem Windows; lista rzeczy do przejścia ręcznie jest w `TESTY-RECZNE.md`.

### Przed aktualizacją

- Format pliku z hostami się nie zmienił: wersja 0.1.1 otwiera plik zapisany przez 0.1.2 i odwrotnie. Przy synchronizacji z komputerem, na którym zostaje 0.1.1, ustawienia konsoli CLI (port i powłoka) znikają z pliku, gdy 0.1.1 go zapisze, a schemat terminala "Kolorowy" wygląda tam jak domyślny. Najlepiej zaktualizować program na wszystkich komputerach.
- Wersje 0.1.2-rc1 do 0.1.2-rc9 nie widzą wydań rc10-rc12, ale to wydanie wykrywają normalnie, tak samo jak 0.1.1.

### Zmiany względem 0.1.1

- Pliki w sesji SSH (SFTP, w tym samym połączeniu, także przez bastion): wysyłanie plików przeciągnięciem na terminal albo z menu karty (rc2), panel plików na serwerze z drzewem od `/` rozwiniętym do bieżącego katalogu terminala (rc3) oraz pobieranie plików i katalogów bez nadpisywania czegokolwiek lokalnie (rc4).
- Podział ekranu: do 4 sesji SSH i RDP widocznych naraz, z menu karty albo przeciągnięciem karty na krawędź widoku (rc9).
- Konsola CLI hostów Windows: "Połącz do CLI" w menu hosta RDP otwiera PowerShell (albo inną powłokę z listy) przez SSH tym samym kontem co RDP (rc12).
- SSH i urządzenia sieciowe: wymiana kluczy ECDH na krzywych NIST (rc6), logowanie tylko metodami, które przyjmuje serwer, hasło metodą keyboard-interactive i dokładniejszy komunikat o nieudanym logowaniu (rc7, rc8), certyfikaty OpenSSH z agenta (rc8), biblioteka `russh` 0.65.4 (rc8).
- Terminal: kolorowy schemat z prawdziwymi kolorami ANSI (rc6); wklejany tekst traci znaki sterujące (rc8).
- Import hostów w osobnym oknie z podglądem (rc5), wyraźniejszy komunikat o zajętym skrócie (rc5), ręczne sprawdzanie aktualizacji i opcja informowania o wydaniach wstępnych (rc5) oraz poprawne porównanie numerów `rc10` i dalszych (rc11).
- Odporność na wrogi albo zawieszony serwer SSH, SFTP i RDP, zawieszony folder synchronizacji i podrzucone pliki: limity pamięci, czasu i rozmiaru, zamykanie sesji bez czekania na zawieszone połączenie, ochrona przed podmianą pliku z hostami przy synchronizacji i imporcie, przywracanie kopii zapasowej przy uszkodzonym pliku (rc1, rc8).
- Pakiety: deb dla Ubuntu 22.04 i Debiana 12 z poprawnie zadeklarowanymi zależnościami, proces RDP na Windows bez pakietu Visual C++ Redistributable, plik `SHA256SUMS` i atestacja pochodzenia (rc8).
- Repozytorium nazywa się `KazmirBO/keja` (rc1).

### Pakiety

- `keja_0.1.2_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc12 - 2026-12-04

Wydanie wstępne, dwunasty kandydat do wersji 0.1.2: pakiety są niepodpisane. Konsola CLI hostów Windows przez SSH ("Połącz do CLI"); sprawdzona testami i w atrapie interfejsu, ale jeszcze nie z prawdziwym serwerem Windows.

### Zmiany

- Konsola CLI hostów Windows: menu hosta RDP (prawy przycisk) ma pozycję "Połącz do CLI", która otwiera kartę terminala z konsolą PowerShell na tym samym serwerze. Połączenie idzie przez SSH, więc na serwerze Windows musi działać OpenSSH Server (Windows Server 2025 ma go zainstalowanego, ale wyłączonego; starsze wersje doinstalowują go jako funkcję opcjonalną). Logowanie tym samym kontem co RDP: z domeną hosta (`DOMENA\użytkownik`) i zapisanym hasłem albo hasłem podanym na tę sesję. Nowe pola hosta i katalogu (Połączenie): "Port konsoli CLI (SSH)", domyślnie 22, i "Powłoka konsoli CLI": Windows PowerShell (domyślna), PowerShell 7, wiersz polecenia albo domyślna powłoka serwera. Bastion można teraz ustawić także dla hosta RDP; dotyczy tylko konsoli CLI. Karta konsoli ma na pasku oznaczenie "CLI" i działa jak karta SSH (wysyłanie plików, ponowne łączenie, podział ekranu). Polecenie po zalogowaniu odziedziczone z katalogu nie jest wysyłane do konsoli CLI. Sprawdzone testami i w atrapie interfejsu, niesprawdzone z prawdziwym serwerem Windows.

### Pakiety

- `keja_0.1.2-rc12_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc12_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc11 - 2026-12-03

Wydanie wstępne, jedenasty kandydat do wersji 0.1.2: pakiety są niepodpisane. Poprawka sprawdzania aktualizacji.

### Zmiany

- Sprawdzanie aktualizacji: wydanie `0.1.2-rc10` i nowsze były uznawane za starsze od `0.1.2-rc9`, bo przyrostek `rc10` był porównywany jak tekst. Teraz liczba na końcu przyrostka jest porównywana jako liczba. Wersje do 0.1.2-rc9 mają ten błąd na stałe i nie pokażą wydań od rc10 do kolejnych kandydatów 0.1.2, więc rc11 trzeba zainstalować ręcznie; wydanie 0.1.2 i nowsze numery wykryją poprawnie.

### Pakiety

- `keja_0.1.2-rc11_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc11_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc10 - 2026-12-03

Wydanie wstępne, dziesiąty kandydat do wersji 0.1.2: pakiety są niepodpisane. Program bez zmian względem 0.1.2-rc9; nowsze wersje akcji GitHuba w budowie i wydaniu.

### Zmiany

- Budowa i wydanie: akcje `actions/checkout` 7.0.1, `actions/setup-node` 7.1.0, `pnpm/action-setup` 6.1.1, `actions/upload-artifact` 7.0.2 i `actions/download-artifact` 8.0.2 (zamiast wersji 4, które działały na wycofywanym Node.js 20).

### Pakiety

- `keja_0.1.2-rc10_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc10_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc9 - 2026-12-02

Wydanie wstępne, dziewiąty kandydat do wersji 0.1.2: pakiety są niepodpisane. Podział ekranu na kilka sesji SSH i RDP; sprawdzony testami i w atrapie interfejsu, ale jeszcze nie w działającym programie (przeciąganie w oknie programu, przechwytywanie klawiszy i schowek RDP przy kilku widocznych sesjach).

### Zmiany

- Podział ekranu sesji: do 4 sesji SSH i RDP widocznych naraz. Panel dzieli się w prawo albo w dół z menu karty (prawy przycisk na karcie: "Podziel w prawo", "Podziel w dół", "Usuń z podziału", "Zakończ podział") albo przeciągnięciem karty na krawędź widoku; upuszczenie karty na środek panelu pokazuje ją w tym panelu. Granice paneli przesuwa się myszą albo strzałkami na uchwycie. Panel z fokusem ma obramowanie, a karty widoczne w panelach mają na pasku numer panelu. Kliknięcie karty spoza układu pokazuje ją w panelu z fokusem, a zamknięcie sesji w panelu oddaje jego miejsce sąsiadowi. Pełny ekran RDP w panelu najpierw powiększa panel na cały widok. Nowe akcje w Ustawieniach (Skróty): podział w prawo i w dół, następny i poprzedni panel, powiększenie panelu i zakończenie podziału, domyślnie bez klawiszy. Układ nie jest zapisywany: znika przy blokadzie pliku. Bez podziału program działa jak dotąd.

### Pakiety

- `keja_0.1.2-rc9_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc9_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc8 - 2026-12-02

Wydanie wstępne, ósmy kandydat do wersji 0.1.2: pakiety są niepodpisane. Poprawki po audycie stabilności i bezpieczeństwa (wrogi serwer SSH, SFTP i RDP, wklejanie do terminala, synchronizacja, import, plik z hostami), nowsza biblioteka `russh` oraz pakiet deb dla starszych systemów; połączenie ze switchem po zmianie `russh` jeszcze niesprawdzone.

### Zmiany

- Pakiet deb: budowany na Ubuntu 22.04 i deklaruje wymagane `libc6 (>= 2.35)` oraz `libudev1`. Wcześniej pakiet z wydania wymagał glibc 2.38 bez deklaracji, więc na Debianie 12 i Ubuntu 22.04 instalował się, ale program nie startował. Pakiet rpm deklaruje `libudev.so.1`.
- Windows: proces RDP ma wbudowane środowisko Visual C++ (jak sama aplikacja), więc połączenia RDP działają na czystym Windows bez pakietu "Microsoft Visual C++ Redistributable".
- Wydanie na GitHubie ma plik `SHA256SUMS` z sumami pakietów i atestację pochodzenia; pobrany plik sprawdza `sha256sum -c --ignore-missing SHA256SUMS` albo `gh attestation verify <plik> --repo KazmirBO/keja`.
- SSH: biblioteka `russh` 0.65.4 (z `rsa` 0.10.0) zamiast 0.64.1; nowsza wersja sprawdza, czy podpis klucza hosta używa wynegocjowanego algorytmu (jak OpenSSH), i przyjmuje podpisy ECDSA z nadmiarowymi zerami (np. urządzenia Huawei). Zależności `url`, `cookie` i `curve25519-dalek` podniesione do wersji z poprawkami opublikowanych porad bezpieczeństwa.
- Terminal: wklejany tekst (prawy przycisk, skrót, środkowy przycisk) traci ESC i pozostałe znaki sterujące poza tabulacją i końcem wiersza. Tekst ze schowka zdalnego pulpitu albo ścieżka z nazw z serwera nie mogą już zakończyć trybu bracketed paste przed czasem i wykonać polecenia w powłoce.
- Panel plików: "Kopiuj ścieżkę" odmawia ścieżki z niewidocznymi znakami sterującymi (np. końcem wiersza w nazwie pliku), a nazwy ze znakami sterującymi i znakami kierunku tekstu (np. U+202E, który pokazuje `fakturaexe.pdf` zamiast `faktura...fdp.exe`) panel i okno pobierania pokazują jako widoczny zapis `\u202E`. Pobrany plik ma w miejscu takiego znaku `_`.
- Upuszczenie pliku albo linku poza miejscami, które je przyjmują (np. na pulpit RDP albo ekran odblokowania), nic nie robi. Wcześniej okno programu otwierało upuszczony plik albo stronę zamiast interfejsu, a wszystkie sesje się zamykały. Dodatkowo okno nie przechodzi pod żaden adres spoza aplikacji.
- Link `ssh://` albo `rdp://` przekazany przy otwartym oknie (formularz hosta, ustawienia, import) nie zamyka już tego okna razem z niezapisanymi zmianami albo jednorazowo pokazanymi kodami zapasowymi; otwiera się po jego zamknięciu.
- SSH: program odrzuca kanały, które próbuje otworzyć serwer (przekierowania, X11, agent). Wcześniej każdy taki kanał zostawał w pamięci do końca połączenia, więc wrogi serwer mógł zająć nimi pamięć całego programu.
- SSH: serwer zalewający terminal drobnymi pakietami albo powtarzanym kodem wyjścia nie zatyka już okna programu: wyjście idzie do interfejsu w większych porcjach, a kod wyjścia tylko raz.
- SSH: serwer, który po zalogowaniu nie otwiera powłoki, kończy próbę błędem po limicie czasu łączenia (30 s) zamiast wiecznego "Łączenie...".
- SSH: dane z klawiatury czekające na serwer, który ich nie odbiera, mają limit (8 MiB); po jego przekroczeniu kolejne są odrzucane, a dziennik diagnostyczny dostaje jeden wpis.
- SSH: akceptacja zmienionego klucza hosta z zapamiętaniem usuwa wszystkie stare klucze tego hosta, także klucz innego algorytmu (np. stary RSA po przejściu na Ed25519).
- SSH: serwer, który rozłącza po kilku odrzuconych kluczach (niski `MaxAuthTries`), daje komunikat o nieudanym logowaniu i pytanie o hasło zamiast błędu protokołu "Could not reach the event loop".
- SSH: serwery przyjmujące hasło tylko metodą keyboard-interactive (częste w urządzeniach sieciowych) dostają hasło tą metodą; serwer, który hasła nie przyjmuje wcale, nie wywołuje już bezużytecznego pytania o hasło.
- SSH: certyfikaty OpenSSH z agenta (np. krótkotrwałe certyfikaty z firmowego CA) działają przy logowaniu; próbowane są po zwykłych kluczach agenta.
- Blokada pliku (także automatyczna), przeładowanie interfejsu i zamknięcie karty nie zawieszają się już na serwerze SSH, który przestał odbierać dane: sesje zamykają się równolegle, każda z limitem czasu, a pozostałe sesje i ekran blokady nie czekają na zawieszoną.
- Wysyłanie plików: blokada pliku, przeładowanie interfejsu, zamknięcie karty, koniec sesji i zakończenie programu przerywają trwające wysyłki przed rozłączeniem, więc w katalogu docelowym nie zostaje ukryty plik `.keja-*.part`.
- Blokada pliku w trakcie odblokowania (np. "Zablokuj" w zasobniku tuż po wpisaniu hasła, w czasie czekania na klucz sprzętowy albo kod) przerywa odblokowanie; wcześniej plik mógł zostać odblokowany mimo blokady.
- Panel plików i pobieranie: katalogi są czytane z limitem w osobnym kanale SFTP, więc serwer, który nigdy nie kończy listy katalogu, nie zajmie już całej pamięci programu. Powtórzone nazwy (np. dwa pliki z nazwami w ISO-8859-2, które po zamianie na tekst wyglądają tak samo), nazwy puste i z `/` są pomijane i liczone w dopisku "i N innych pozycji" zamiast zatrzymywać odświeżanie panelu.
- Panel plików: katalog zgłoszony sekwencją OSC 7 jest przyjmowany tylko jako zwykła ścieżka bez `.` i `..`, najwyżej 64 poziomy; wyświetlony w terminalu plik z podstawioną sekwencją nie zawiesza już panelu setkami odczytów.
- Pobieranie: plik, który serwer przysyła znacznie większy, niż podał przy przeglądzie, przerywa pobieranie zamiast zapełniać dysk; przycisk przerwania działa od razu także wtedy, gdy serwer przestał odpowiadać (wcześniej czekał do minuty i kończył się komunikatem o błędzie); plik, który powstał lokalnie w trakcie pobierania, nigdy nie jest zastępowany; ukryte pliki `.keja-*.part` znikają także po zakończeniu programu w trakcie pobierania; dopisek " (1)" przy bardzo długiej nazwie skraca ją zamiast przerywać pobieranie; na Windows nazwy `COM¹`, `LPT¹`, `CONIN$` i podobne dostają `_` na początku.
- Wysyłanie plików: nadpisywany plik o zawężonych uprawnieniach (np. 0600) nie jest w trakcie wysyłki czytelny dla innych użytkowników serwera; nazwa pliku z `\` jest odrzucana (na serwerze Windows byłaby ścieżką poza katalogiem docelowym).
- Dziennik diagnostyczny przy nieudanym wysyłaniu albo pobieraniu zapisuje tylko etap i rodzaj błędu, bez lokalnych ścieżek i nazw plików z serwera.
- RDP: proces sesji kończy się sam najwyżej 5 s po zamknięciu sesji albo programu, także gdy serwer przeciąga łączenie albo reaktywację; wcześniej po zakończeniu programu w takiej chwili zostawał w tle.
- RDP: serwer, który w kółko przełącza kształt kursora, nie zamraża już programu: kształt kursora zmienia się najwyżej 20 razy na sekundę (liczy się ostatni).
- Schowek RDP: serwer dostaje odpowiedź na jedną prośbę o dane naraz (kolejne do czasu odpowiedzi dostają odmowę), więc zalewanie prośbami nie wstrzymuje już odblokowania pliku, łączenia SSH ani innych sesji.
- Schowek RDP: dane i pliki ze zdalnego schowka, które przyszły po przejściu do innego programu, nie podmieniają już schowka lokalnego: program pokazuje powiadomienie, a pobrane dane trafiają do schowka po powrocie do sesji, bez ponownego pobierania (chyba że w międzyczasie skopiowano coś nowego lokalnie albo w sesji). Odpowiedź serwera spóźniona o ponad 2 minuty jest pomijana.
- Schowek RDP: wynik zmiany fokusu sesji nie może się już wyprzedzić z poprzednim (wcześniej szybkie przejście focus i blur mogło zostawić ogłaszanie lokalnego schowka włączone bez fokusu).
- Schowek RDP: powiadomienie "Skopiowano do schowka elementy ze zdalnej sesji" pojawia się dopiero po wstawieniu plików; gdy schowek systemowy odmówi, program mówi o tym, a przyczyna trafia do dziennika diagnostycznego.
- Schowek RDP: zniekształcony komunikat schowka od serwera jest pomijany z wpisem w dzienniku zamiast kończyć sesję; serwer nie dostaje już ścieżki lokalnego katalogu tymczasowego (na Windows z nazwą konta).
- Schowek RDP: pliki ze zdalnego schowka leżą w katalogu dostępnym tylko dla właściciela (Linux: 0700, pliki 0600).
- Schowek RDP: ogłoszenie skopiowanego katalogu z wieloma plikami (np. na wolnym udziale sieciowym) nie wstrzymuje już obrazu i wejścia sesji.
- RDP (Windows): wyłączenie przechwytywania klawiszy z zewnątrz (kliknięcie poza pulpitem, okno modalne, inna karta, Win+L) zwalnia w zdalnej sesji klawisze, które zostały w niej wciśnięte, np. Win po zablokowaniu komputera.
- Synchronizacja: folder, który przestał odpowiadać (np. udział NFS, sshfs albo SMB po utracie sieci), nie zawiesza już programu: zapis hosta czeka na niego najwyżej kilka sekund i zapisuje plik bez wysyłki, blokada pliku (także automatyczna) i zamknięcie programu działają, a okno synchronizacji pokazuje "Folder synchronizacji nie odpowiada".
- Synchronizacja: plik w folderze większy niż 64 MiB (obcy albo uszkodzony) jest odrzucany przed odczytem zamiast zajmować całą pamięć przy każdym sprawdzeniu stanu.
- Synchronizacja: pobranie zapisuje dokładnie tę wersję pliku z folderu, którą sprawdził program; plik zmieniany w tej samej chwili przez inną maszynę nie podmieni jej już wersją obciętą. Wysyłka nie nadpisuje pliku, który zmienił się w folderze po decyzji, tylko prosi o ponowienie.
- Synchronizacja: folder trzeba podać jako ścieżkę bezwzględną. Ścieżka względna wskazywała inny folder zależnie od tego, skąd uruchomiono program; taka ścieżka w `config.json` jest pomijana z wpisem w dzienniku diagnostycznym.
- Ustawienia: liczba kopii zapasowych spoza zakresu 1-20 wpisana ręcznie w `config.json` jest przycinana przy uruchomieniu (wcześniej np. bardzo duża liczba zawieszała każdy zapis).
- Synchronizacja: pobranie odmawia pliku z folderu, który nie wymaga klucza sprzętowego albo kodów jednorazowych chroniących plik na tym komputerze (np. podrzuconej starszej wersji sprzed ich dodania, która otwierałaby się samym hasłem). Celowo zdjęty na innym komputerze składnik trzeba najpierw zdjąć także tutaj, a potem wybrać wersję zdalną.
- Synchronizacja: plik z folderu sprzed dodania klucza sprzętowego (ta sama sól) jest przed pobraniem w pełni uwierzytelniany; uszkodzony w środku nie zastępuje już pliku lokalnego.
- Kopie zapasowe: nieudane zapisy (np. plik chwilowo zajęty przez antywirus albo klienta chmury na Windows) nie wypychają już starszych kopii `.bakN`; wcześniej każda kolejna próba kasowała najstarszą kopię.
- Ekran odblokowania: gdy pliku z hostami nie ma, a obok leżą jego kopie zapasowe, albo gdy plik jest uszkodzony (nie ma struktury pliku z hostami), program proponuje przywrócenie najnowszej kopii; uszkodzony plik zostaje obok z końcówką `.uszkodzony-<czas>`. Plik zapisany przez nowszą wersję programu nie jest uznawany za uszkodzony i nie dostaje takiej propozycji. Błąd odblokowania (złe hasło albo uszkodzony plik) podaje też ścieżkę najnowszej kopii zapasowej.
- Plik z hostami: klucz w obiekcie szyfru oraz stan Argon2, HKDF i HMAC są zerowane w pamięci przy zwalnianiu (cecha `zeroize` bibliotek kryptograficznych); pliki większe niż 64 MiB są odrzucane przed odczytem.
- Ustawienia: błąd zapisu `config.json` (np. pełny dysk) jest zgłaszany przy zmianie ustawień tej maszyny (folder synchronizacji, język, kopie zapasowe, dziennik sesji, schowek RDP, sprawdzanie wersji) zamiast cichego sukcesu, po którym zmiana znikała przy ponownym uruchomieniu.
- Import: zaufany klucz z pliku nie trafia już do hosta, dla którego masz zaufany klucz innego algorytmu (np. RSA z pliku przy zapamiętanym Ed25519); wcześniej taki klucz przechodził jako nowy i połączenie z podstawionym serwerem RSA nie pytało o klucz. Pominięcie liczy się w wyniku importu jako "inny zaufany klucz". Dla hosta, którego jeszcze nie znasz, plik przenosi wszystkie jego klucze (np. RSA i Ed25519), więc import własnego eksportu na nowym komputerze nie gubi żadnego z nich.
- Import: host, któremu plik przy "Zaktualizuj" zmienia adres albo protokół, traci zapisane lokalnie hasło, klucz SSH i ścieżkę klucza (chyba że te dane bierzesz z pliku), żeby nie poszły do innego serwera; wynik importu podaje liczbę takich hostów. Host, który dziedziczy hasło, klucz albo ścieżkę klucza z lokalnego katalogu albo z ustawień domyślnych, zostaje przy dotychczasowym adresie i protokole (pozostałe zmiany z pliku wchodzą), a wynik importu podaje, ilu hostów to dotyczy.
- Import: ścieżki kluczy wskazujące udział sieciowy (`\\serwer\udział`, `//serwer/udział`, także po `~/`, np. `~/\\serwer\udział`) są pomijane; na Windows samo łączenie z hostem wysłałoby do takiego serwera skrót hasła konta Windows (NTLM). Ścieżkę sieciową wpisaną ręcznie w formularzu program nadal przyjmuje.
- Import: plik z katalogami zagnieżdżonymi głębiej niż 32 poziomy jest odrzucany, a długi łańcuch katalogów albo cykl jest wykrywany od razu; wcześniej taki plik blokował program na wiele minut. Lista CSV z bardzo głęboką ścieżką katalogu albo z ponad 20000 hostów i katalogów kończy się błędem od razu, zamiast zająć gigabajty pamięci.

### Pakiety

- `keja_0.1.2-rc8_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc8_amd64.deb` - pakiet dla Debiana i Ubuntu (od Ubuntu 22.04 i Debiana 12).
- `SHA256SUMS` - sumy kontrolne pakietów.

## 0.1.2-rc7 - 2026-12-02

Wydanie wstępne, siódmy kandydat do wersji 0.1.2: pakiety są niepodpisane. Logowanie SSH do urządzeń, które przyjmują tylko hasło, i dokładniejszy komunikat o nieudanym logowaniu; sprawdzone testami, ale jeszcze nie na prawdziwym switchu.

### Zmiany

- SSH: przed logowaniem program pyta serwer, jakie metody przyjmuje (jak OpenSSH), i pomija pozostałe. Switche, które przyjmują samo hasło i rozłączają po kilku nieudanych próbach, dostają od razu hasło zamiast najpierw kluczy z agenta.
- SSH: nieudane logowanie podaje nazwę użytkownika, metody, które przyjmuje serwer, i metody, których próbował program (w komunikacie i w dzienniku diagnostycznym; bez haseł i kluczy).

### Pakiety

- `keja_0.1.2-rc7_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc7_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc6 - 2026-12-02

Wydanie wstępne, szósty kandydat do wersji 0.1.2: pakiety są niepodpisane. Połączenia z serwerami SSH, które znają tylko ECDH na krzywych NIST, i kolorowy schemat terminala; sprawdzone testami na serwerze OpenSSH i w atrapie interfejsu, ale jeszcze nie w działającym programie.

### Zmiany

- SSH: wymiana kluczy `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384` i `ecdh-sha2-nistp521`. Połączenie z serwerem, który oferuje tylko je (np. urządzenia sieciowe, systemy w trybie FIPS), kończyło się błędem "No common Kex algorithm". Algorytmy stoją w tym samym miejscu co w OpenSSH, zaraz po `curve25519`, więc serwer, który zna `curve25519`, nadal go wybierze. Nie trzeba włączać opcji starszych algorytmów.
- Terminal: nowy schemat kolorów "Kolorowy" (Ustawienia, Terminal, albo dla katalogu i hosta) z prawdziwymi kolorami ANSI w wersji dla motywu ciemnego i jasnego. Kolorowe `ls`, `git diff` i podświetlanie składni nie są już szare. Dotychczasowe schematy w skali szarości zostają, a interfejs programu nadal jest bez barwy.

### Pakiety

- `keja_0.1.2-rc6_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc6_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc5 - 2026-12-02

Wydanie wstępne, piąty kandydat do wersji 0.1.2: pakiety są niepodpisane. Wygodniejszy import hostów, wyraźniejszy komunikat o zajętym skrócie oraz ręczne sprawdzanie aktualizacji z opcją wydań wstępnych; sprawdzone w atrapie interfejsu, ale jeszcze nie w działającym programie.

### Zmiany

- Import hostów w osobnym oknie: po wybraniu pliku (Ustawienia, Import i eksport, "Importuj z pliku...") otwiera się okno, które najpierw pyta o hasło pliku (Enter przechodzi dalej), a potem pokazuje zawartość, wybór importowanych danych i przycisk importu. Lista CSV nie ma hasła, więc od razu pokazuje podgląd.
- Zajęty skrót klawiszowy: komunikat pojawia się w ramce pod edytowanym wierszem (a nie pod całą listą), akcja, która ma już ten skrót, jest obramowana, a przycisk "Pokaż" przewija do niej.
- Aktualizacje: przycisk "Sprawdź aktualizacje" w Ustawieniach (Narzędzia) od razu mówi, czy jest nowsza wersja, a gdy jest, pokazuje przycisk strony wydań. Nowe ustawienie "Informuj także o wydaniach wstępnych (rc)" pozwala dostawać informację o wersjach rc także przy wersji stabilnej (dotąd dostawał ją tylko ktoś, kto już używa wersji rc).

### Pakiety

- `keja_0.1.2-rc5_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc5_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc4 - 2026-12-02

Wydanie wstępne, czwarty kandydat do wersji 0.1.2: pakiety są niepodpisane. Pobieranie plików i katalogów z serwera SSH; sprawdzone testami na serwerze OpenSSH i w atrapie interfejsu, ale jeszcze nie w działającym programie.

### Zmiany

- Pobieranie plików i całych katalogów z serwera SSH: "Pobierz..." w menu pliku albo katalogu w panelu plików na serwerze. Okno pokazuje, co zostanie pobrane (liczba plików, rozmiar, pominięte dowiązania), i ścieżkę zapisu, domyślnie w folderze pobranych plików. Nic na dysku nie jest nadpisywane: gdy nazwa jest zajęta, program proponuje wolną, np. `raport (1).pdf`. Postęp i przycisk przerwania widać nad terminalem. Dowiązania symboliczne wewnątrz katalogu są pomijane, a nazwy niedozwolone w Windows są zamieniane na bezpieczne. Limit jednego pobrania to 20000 elementów.

### Pakiety

- `keja_0.1.2-rc4_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc4_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc3 - 2026-12-02

Wydanie wstępne, trzeci kandydat do wersji 0.1.2: pakiety są niepodpisane. Panel plików na serwerze w sesji SSH; sprawdzony testami na serwerze OpenSSH i w atrapie interfejsu, ale jeszcze nie w działającym programie.

### Zmiany

- Panel plików na serwerze w sesji SSH: wysuwa się z prawej strony terminala (przycisk w rogu terminala albo "Pliki na serwerze" w menu karty) i pokazuje drzewo katalogów i plików od `/`, rozwinięte do bieżącego katalogu terminala. Katalog terminala program odczytuje sam na serwerach z Linuksem (także gdy działa w nim inny program, np. podpowłoka); gdzie się nie da, pokazuje katalog domowy. Przycisk w panelu ponownie ustala bieżący katalog. Pliki ukryte pokazuje przełącznik. Upuszczenie plików na katalog w drzewie albo "Wyślij pliki tutaj..." w jego menu wysyła je do tego katalogu. Panel tylko przegląda: plików nie da się z niego pobrać, usunąć ani zmienić.

### Pakiety

- `keja_0.1.2-rc3_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc3_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc2 - 2026-12-01

Wydanie wstępne, drugi kandydat do wersji 0.1.2: pakiety są niepodpisane. Wysyłanie plików do sesji SSH przez SFTP; sprawdzone testami na serwerze OpenSSH i w atrapie interfejsu, ale jeszcze nie w działającym programie.

### Zmiany

- Wysyłanie plików do sesji SSH przez SFTP, w tym samym połączeniu co terminal (bez ponownego logowania, także przez bastion). Pliki wybiera się przeciągnięciem na terminal albo pozycją "Wyślij pliki..." w menu karty. Okno pyta o katalog docelowy (domyślnie katalog domowy, potem ostatnio użyty dla hosta), a przy istniejącym pliku o zastąpienie, pominięcie albo przerwanie. Postęp i przycisk przerwania widać nad terminalem, który działa w tym czasie normalnie. Plik pojawia się pod właściwą nazwą dopiero po odebraniu całości, a zastąpiony plik zachowuje swoje uprawnienia. Na razie tylko pojedyncze pliki, bez katalogów i bez pobierania z serwera. Serwer musi mieć włączony podsystem SFTP (OpenSSH ma go domyślnie).

### Pakiety

- `keja_0.1.2-rc2_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc2_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.2-rc1 - 2026-12-01

Wydanie wstępne, pierwszy kandydat do wersji 0.1.2: pakiety są niepodpisane. Nowa nazwa repozytorium i poprawki z przeglądu całego kodu; zmiany sprawdzono testami, ale nie w działającym programie.

### Zmiany

- Repozytorium nazywa się teraz `KazmirBO/keja` (dotąd `KazmirBO/remotemanager`). Sprawdzanie nowej wersji i przycisk "Strona wydań" używają nowego adresu. Wersje do 0.1.1 korzystają ze starego adresu, który GitHub przekierowuje na nowy.
- Konserwacja (przegląd całego kodu przez 24 agentów, poprawki tylko drobne i potwierdzone). Zmiany zauważalne w programie:
  - Przywrócenie kopii zapasowej nie zmienia już kodów jednorazowych: kopia sprzed ich włączenia nie wyłącza ich bez kodu i nie przywraca zużytych kodów zapasowych.
  - Synchronizacja odmawia pracy z dowiązaniem symbolicznym, potokiem albo urządzeniem w miejscu pliku z hostami (w folderze synchronizacji i lokalnie), zamiast czytać jego cel.
  - Eksport, którego plik przekroczyłby limity importu (np. bardzo długa notatka), kończy się czytelnym błędem i pliku nie zapisuje.
  - Import CSV przyjmuje pliki z końcami wierszy w starym stylu (samo CR), a katalogi różniące się tylko wielkością liter traktuje jako jeden katalog.
  - Porzucony krok kodu albo klucza przy odblokowaniu wygasa po 5 minutach także wtedy, gdy program nie jest używany; odszyfrowany plik nie czeka wtedy w pamięci.
  - Zmiana motywu systemu przełącza od razu także kolory terminala; Escape zamyka podgląd notatki hosta; blokada pliku czyści historię powiadomień.
  - Schowek RDP: powiadomienie o pominiętych plikach wymienia też zbyt głębokie zagnieżdżenie i katalogi, których nie da się odczytać.

### Pakiety

- `keja_0.1.2-rc1_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.2-rc1_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1 - 2026-12-01

Wydanie stabilne. Zbiera zmiany z wydań wstępnych 0.1.1-rc1 do 0.1.1-rc6; ich szczegółowe opisy są niżej. Pakiety są niepodpisane, więc Windows przy instalacji ostrzega o nieznanym wydawcy.

Potwierdzone w działającym programie: import pliku `.mrmx`, kody jednorazowe (TOTP), klucz sprzętowy na Windows 11 (dodanie i odblokowanie), pole hasła klucza SSH widoczne od razu i zamykanie karty środkowym przyciskiem myszy. Pozostałe zmiany sprawdzono testami i w atrapie interfejsu; lista rzeczy do przejścia ręcznie jest w `TESTY-RECZNE.md`.

### Przed aktualizacją

- Program nazywa się teraz Keja, a polecenie to `keja`. Na Windows instaluje się obok "Menedżera sesji": starą wersję odinstaluj ręcznie, bez zaznaczania usuwania danych programu. Plik z hostami, kopie zapasowe i ustawienia zostają na miejscu.
- Pakiet deb z wersji 0.1.0 i wcześniejszych nie dawał się zainstalować (znak spoza ASCII w nazwie pakietu); pakiet `keja` z tego wydania instaluje się normalnie.
- Plik z włączonymi kodami jednorazowymi albo kluczem sprzętowym ma wersję 2 formatu, której wersje sprzed 0.1.1 nie otworzą. Przy synchronizacji zaktualizuj program na wszystkich komputerach, zanim włączysz któryś z tych składników.

### Zmiany względem 0.1.0

- Eksport i import hostów do zaszyfrowanego pliku `.mrmx` z wyborem przenoszonych danych (rc1) oraz import listy hostów z pliku CSV, np. z Active Directory (rc2).
- Synchronizacja: podgląd różnic między wersją lokalną a plikiem z folderu (rc2).
- Dodatkowe składniki przy otwieraniu pliku z hostami: kody jednorazowe TOTP z kodami zapasowymi (rc2) i klucz sprzętowy FIDO2 jako część szyfrowania, do 4 kluczy (rc3).
- Powiadomienie o nowej wersji po uruchomieniu, z możliwością wyłączenia (rc2).
- Nowa nazwa Keja i polecenie `keja` (rc4).
- Wybór języka interfejsu: polski albo angielski; komunikaty błędów i dziennik diagnostyczny zostają po polsku (rc4).
- Drobniejsze usprawnienia ze zgłoszeń: przycisk czyszczenia wyszukiwania, pole hasła klucza SSH widoczne od razu, wyraźniejszy komunikat błędu zapisu, zamykanie karty środkowym przyciskiem myszy (rc5), duplikowanie hosta i podgląd notatki hosta (rc6).

### Pakiety

- `keja_0.1.1_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.1_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc6 - 2026-11-30

Wydanie wstępne, szósty kandydat do wersji 0.1.1: pakiety są niepodpisane. Dwie nowe funkcje ze zgłoszeń; nie były jeszcze sprawdzone w działającym programie.

### Zmiany

- Duplikowanie hosta (zgłoszenie #26): pozycja "Duplikuj" w menu hosta otwiera okno nowego hosta z jego danymi (nazwa z dopiskiem "(kopia)", adres, katalog, notatka, wszystkie ustawienia). Zapisane hasło i klucz SSH przechodzą do kopii, chyba że w oknie je zmienisz albo usuniesz. Kopia nie jest ulubiona.
- Podgląd notatki hosta (zgłoszenie #27): host z notatką ma w drzewie ikonę notatki, a po chwili najechania myszą (albo od razu po przejściu na niego klawiaturą) obok wiersza pojawia się okienko z nazwą, adresem i treścią notatki.

### Pakiety

- `keja_0.1.1-rc6_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.1-rc6_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc5 - 2026-11-30

Wydanie wstępne, piąty kandydat do wersji 0.1.1: pakiety są niepodpisane. Drobne usprawnienia interfejsu ze zgłoszeń; nie były jeszcze sprawdzone w działającym programie.

### Zmiany

- Pole wyszukiwania hostów ma przycisk czyszczenia (x), widoczny, gdy w polu jest tekst. Po wyczyszczeniu fokus zostaje w polu.
- Hasło klucza SSH można podać od razu (zgłoszenie #23): pole "Hasło klucza" w oknie hosta i katalogu jest widoczne, gdy tylko klucz jest wklejony albo wczytany z pliku, a nie dopiero po nieudanym zapisie.
- Komunikat błędu zapisu w oknach hosta, katalogu i ustawień jest wyraźniejszy (zgłoszenie #23): ma ramkę, ikonę ostrzeżenia i większy, pogrubiony tekst, tak jak na ekranie odblokowania.
- Kliknięcie karty środkowym przyciskiem myszy zamyka ją (zgłoszenie #24), z pytaniem o potwierdzenie, jeśli jest włączone w Ustawieniach.

### Pakiety

- `keja_0.1.1-rc5_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.1-rc5_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc4 - 2026-11-30

Wydanie wstępne, czwarty kandydat do wersji 0.1.1: pakiety są niepodpisane. Pierwsze wydanie pod nazwą Keja i pierwsze z pakietem deb, który da się zainstalować. Nowa nazwa, wybór języka i klucz sprzętowy nie były jeszcze sprawdzone w działającym programie; lista rzeczy do przejścia ręcznie jest w `TESTY-RECZNE.md`.

### Zmiany

- Wybór języka interfejsu: polski (domyślny) albo angielski. Język wybiera się na ekranie odblokowania i w Ustawieniach (Wygląd); zmiana działa od razu i jest zapamiętana dla tego komputera, więc osoby korzystające ze wspólnego, synchronizowanego pliku mogą mieć różne języki. Przetłumaczone są stałe teksty interfejsu: okna, przyciski, etykiety, podpowiedzi, nazwy skrótów. Komunikaty błędów, pytania o zaufanie do klucza hosta, teksty ikony w zasobniku i dziennik diagnostyczny zostają po polsku także przy angielskim interfejsie.
- Program nazywa się teraz Keja (w mowie żeglarzy: nabrzeże, przy którym się cumuje), a polecenie to `keja`; dotąd były to robocze "Menedżer sesji" i `multiremotemanager`. Zmieniają się nazwa okna, ikony w zasobniku i wpisu w menu, plik wykonywalny, proces sesji RDP (`keja-rdp-worker`) oraz nazwy plików wydania (`keja_<wersja>_...`). Plik z hostami, kopie zapasowe i ustawienia zostają tam, gdzie były: katalog danych zachowuje dawny identyfikator. Format pliku i zarejestrowane klucze sprzętowe nie zmieniają się.
- Przejście ze starszej wersji: na Windows Keja instaluje się obok "Menedżera sesji", więc starą wersję trzeba odinstalować ręcznie (bez zaznaczania usuwania danych programu). Nowe konta w aplikacji uwierzytelniającej (TOTP) dostają wystawcę "Keja"; istniejące działają dalej pod starą nazwą.
- Naprawiony pakiet deb: dotychczasowe pakiety miały w nazwie pakietu znak spoza ASCII (`menedżer-sesji`), przez co `dpkg` odmawiał ich instalacji. Pakiet nazywa się teraz `keja`.

### Pakiety

- `keja_0.1.1-rc4_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `keja_0.1.1-rc4_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc3 - 2026-11-27

Wydanie wstępne, trzeci kandydat do wersji 0.1.1: pakiety są niepodpisane. Klucz sprzętowy nie był jeszcze sprawdzony z prawdziwym kluczem ani na Linuksie, ani na Windows (testy używają programowej atrapy klucza). Zanim włączysz go na właściwym pliku z hostami, przejdź punkty z `TESTY-RECZNE.md` na osobnym pliku testowym.

### Zmiany

- Klucz sprzętowy FIDO2 przy otwieraniu pliku z hostami (zgłoszenie #17; Ustawienia, Bezpieczeństwo). Po dodaniu klucza plik otwiera hasło główne razem z kluczem: sekret, który klucz zwraca (rozszerzenie hmac-secret), jest częścią szyfrowania, więc sam plik i hasło nie wystarczą, także w innym narzędziu. Można zarejestrować do 4 kluczy i każdy otwiera plik samodzielnie. Nie ma kodu odzyskiwania: drugi klucz jest jedyną drogą odzyskania dostępu po utracie pierwszego, a po utracie jedynego klucza pliku nie da się otworzyć.
- Klucz zawsze sprawdza PIN, więc musi mieć go ustawionego. Na Linuksie program rozmawia z kluczem po USB i sam pyta o PIN (PIN nie jest zapisywany); na Windows o PIN i dotknięcie pyta okno systemu. Dodanie klucza wymaga trzech dotknięć (rejestracja i dwukrotny odczyt sekretu, który musi wyjść taki sam).
- Usunięcie klucza: ostatni klucz trzeba przy tym dotknąć, a gdy zostają inne, plik dostaje nowy klucz szyfrujący i każdy pozostający klucz trzeba dotknąć dwa razy (program prowadzi po kolei przez kolejne klucze). Przycisk "Sprawdź klucz" mówi, czy podłączony klucz otworzy plik, niczego nie zmieniając; służy też do potwierdzenia, że klucz zarejestrowany na jednym systemie działa na drugim.
- Kolejność przy otwieraniu: hasło główne, klucz sprzętowy, kod jednorazowy (jeśli włączony). Hasła nie da się sprawdzić bez klucza, więc błędne hasło wychodzi dopiero po użyciu klucza. Zmiana hasła głównego nie wymaga klucza.
- Plik z kluczem ma wersję 2 formatu z listą kluczy w nagłówku; wersje programu starsze niż ta go nie otworzą. Przy synchronizacji wszystkie komputery muszą mieć tę wersję programu, zanim dodasz klucz, a po zmianie listy kluczy na jednym komputerze pozostałe po pobraniu pliku odblokowują go ponownie. Kopie zapasowe sprzed dodania klucza nadal otwiera samo hasło; kopię z tą samą listą kluczy co otwarty plik program przywraca bez dotykania klucza, a kopii z inną listą kluczy nie odczyta.
- Budowa ze źródeł na Linuksie wymaga teraz nagłówków libudev (w Debianie i Ubuntu pakiet `libudev-dev`).

### Pakiety

- `multiremotemanager_0.1.1-rc3_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.1.1-rc3_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc2 - 2026-11-27

Wydanie wstępne, drugi kandydat do wersji 0.1.1: pakiety są niepodpisane. Nowe funkcje z tego wydania nie były jeszcze sprawdzone w działającym programie; lista rzeczy do przejścia ręcznie jest w `TESTY-RECZNE.md`.

### Zmiany

- Kody jednorazowe przy otwieraniu pliku z hostami (TOTP, zgłoszenie #17): po włączeniu w Ustawieniach (Bezpieczeństwo) program po haśle głównym pyta jeszcze o kod z aplikacji uwierzytelniającej. Włączenie wymaga potwierdzenia pierwszym kodem i daje 8 jednorazowych kodów zapasowych na wypadek braku telefonu; po 5 błędnych kodach trzeba ponownie podać hasło. To zabezpieczenie otwierania pliku w programie, a nie część szyfrowania: kto ma plik i hasło główne, odszyfruje go innym narzędziem. Składnikiem szyfrowania będzie dopiero klucz sprzętowy (w przygotowaniu).
- Nowa wersja formatu pliku z hostami (2) dla plików z włączonym dodatkowym składnikiem. Starsze wersje programu takiego pliku nie otworzą i pokażą błąd o nieobsługiwanej wersji, więc nie pominą wymogu kodu. Pliki bez dodatkowego składnika zostają w wersji 1 i nic się dla nich nie zmienia. Przy synchronizacji wszystkie komputery muszą mieć wersję programu z tą zmianą, zanim włączysz kody.
- Powiadomienie o nowej wersji: po uruchomieniu program pyta GitHuba o listę wydań i pokazuje powiadomienie, gdy jest nowsze wydanie; okno "O programie" podaje wtedy numer i ma przycisk otwierający stronę wydań. Program niczego sam nie pobiera ani nie instaluje. Wydania wstępne widzi tylko ten, kto sam używa wydania wstępnego. Sprawdzanie wyłącza się w Ustawieniach (Narzędzia); ustawienie dotyczy jednej maszyny.
- Import listy hostów z pliku CSV (Ustawienia, "Import i eksport"): kolumny `nazwa`, `adres`, `protokol` (`ssh` albo `rdp`) i opcjonalnie `katalog` (ścieżka rozdzielona ukośnikiem); separator to przecinek, średnik albo tabulator. Lista nie ma hasła i niesie tylko nazwy, adresy, protokół i strukturę katalogów. Identyfikatory wynikają z adresu hosta i ścieżki katalogu, więc import odświeżonej listy aktualizuje te same hosty zamiast je dublować. README ma przykład zrzutu komputerów z jednostki Active Directory.
- Synchronizacja: przycisk "Pokaż różnice" w Ustawieniach (kategoria Synchronizacja) przy zmianach lokalnych, zmianach zdalnych i konflikcie. Lista pokazuje hosty i katalogi, które są tylko u Ciebie, tylko w folderze albo różnią się po obu stronach, a dla różniących się wymienia, co się zmieniło: nazwę, adres, protokół i położenie z obiema wartościami, pozostałe dane jako nazwy (np. hasło, opcje połączenia, notatki), bez ich treści. Osobno podaje różnice w ustawieniach domyślnych drzewa, zaufanych kluczach i ustawieniach programu. Lista jest tylko do oglądania: synchronizacja nadal dotyczy całego pliku. Gdy plik w folderze ma inne hasło główne, porównanie nie jest możliwe i program to mówi.

### Pakiety

- `multiremotemanager_0.1.1-rc2_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.1.1-rc2_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.1-rc1 - 2026-11-20

Wydanie wstępne, kandydat do wersji 0.1.1: pakiety są niepodpisane.

### Zmiany

- Eksport i import hostów (Ustawienia, kategoria "Import i eksport"; eksport jednego katalogu także z jego menu). Eksport zapisuje katalogi i hosty do osobnego pliku `.mrmx`, zaszyfrowanego hasłem podanym przy eksporcie (ten sam szyfr co plik z hostami). Przy eksporcie wybierasz, które dane trafiają do pliku, a przy imporcie, które z niego bierzesz: nazwy użytkowników i domeny, hasła, klucze prywatne SSH, ścieżki plików kluczy, opcje połączenia, polecenie po zalogowaniu, notatki, zaufane klucze hostów. Hasła, klucze i ścieżki kluczy są domyślnie odznaczone, a przy imporcie także polecenie po zalogowaniu i zaufane klucze. Import pokazuje najpierw podgląd (ile hostów i katalogów jest nowych, a ile już masz) i scala po identyfikatorach: nowe elementy dodaje w tej samej strukturze katalogów, istniejące pomija albo aktualizuje, zmieniając tylko zaznaczone dane, więc własne loginy i hasła zostają. Ponowny import tego samego pliku nie tworzy duplikatów. Ustawienia programu nie są przenoszone.

### Pakiety

- `multiremotemanager_0.1.1-rc1_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.1.1-rc1_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.1.0 - 2026-11-20

Pierwsze zwykłe wydanie. Pakiety nadal są niepodpisane. Wcześniejsze wydania wstępne zostały przenumerowane z 0.1.0-0.1.5 na 0.0.0-0.0.5 (tagi, tytuły, opisy i nazwy plików); same ich instalatory nadal zgłaszają dawne numery. Na systemie z zainstalowanym wydaniem wstępnym o dawnym numerze wyższym niż 0.1.0 (np. 0.1.5) menedżer pakietów potraktuje instalację jako cofnięcie wersji.

### Zmiany

- SSH: logowanie kluczem prywatnym. Klucz można wkleić albo wczytać z pliku do pliku hostów (wtedy jest odszyfrowywany przy imporcie, więc hasło klucza podajesz raz i nie jest zapisywane) albo wskazać ścieżką do pliku czytanego przy łączeniu (zaszyfrowany klucz wymaga wtedy hasła przy każdym połączeniu). Obie możliwości dziedziczą się z katalogu na host; obsługiwane formaty to OpenSSH, PKCS#8, PEM i PuTTY .ppk, limit 64 KiB. Kolejność prób: klucz z pliku hostów, plik klucza, agent SSH, zapisane hasło, na końcu pytanie o hasło; liczba prób na przystanek jest ograniczona do 5.
- Budowa ze źródeł na Windows nie wymaga już asemblera NASM (`.cargo/config.toml`).
- Zależności zaktualizowane do najnowszych zgodnych wersji.
- SSH dla starych serwerów (zgłoszenie #12): pole "Typ terminala (SSH)" ustawia nazwę wysyłaną serwerowi jako TERM (np. `vt100`, `vt220`, `aixterm` zamiast domyślnego `xterm-256color`), a pole "Starsze algorytmy SSH" dopuszcza wymianę kluczy i skróty oparte na SHA-1 oraz szyfry CBC dla serwerów, które nie znają nowych algorytmów. Oba pola są dla hosta albo katalogu, dziedziczone i domyślnie niczego nie zmieniają. Bez Telnetu i bez emulacji terminali innych niż zgodne z xterm.
- Bezpieczeństwo RDP: aplikacja sprawdza podpis w uzgadnianiu TLS. Wcześniej zapamiętany odcisk certyfikatu nie dowodził, że serwer ma klucz prywatny z tego certyfikatu, więc pośrednik w sieci mógł przedstawić cudzy certyfikat i zostać przyjęty bez pytania. Serwer, który nie przejdzie tej kontroli, jest odrzucany z komunikatem o możliwym podsłuchu.
- Konserwacja: plik z hostami, jego kopie i plik w folderze synchronizacji są zapisywane przez plik tymczasowy o unikalnej nazwie i z uprawnieniami tylko dla właściciela (Unix: 0600); wcześniej stała nazwa pliku tymczasowego pozwalała dowiązaniu w folderze synchronizacji przekierować zapis. Zdalny plik z niepoprawnymi parametrami KDF nie jest już pobierany.
- Konserwacja: linki `ssh://` i `rdp://` odrzucają znaki formatujące Unicode i zakodowane znaki struktury adresu; pytanie o klucz hosta nie przechodzi do interfejsu po jego przeładowaniu ani po zablokowaniu pliku; zamknięcie sesji RDP nie zawiesza się na procesie, który przestał czytać; drobne poprawki tekstów interfejsu.
- Nowy układ ustawień: okno Ustawienia ma listę kategorii (Wygląd, Terminal, RDP, Sesje, Bezpieczeństwo, Synchronizacja, Skróty, Narzędzia) i jeden przycisk Zapisz, a synchronizacja i skróty są kategoriami zamiast osobnych okien. Okna hosta i katalogu mają zakładki Ogólne, Logowanie, Połączenie, Terminal i Przekierowania, a błąd zapisu jest widoczny w każdej zakładce i wskazuje tę, w której leży pole. Zakładki i lista kategorii obsługują strzałki.
- Nowe opcje: krój czcionki, kształt i miganie kursora, historia przewijania, kopiowanie po zaznaczeniu, wklejanie prawym przyciskiem i domyślny TERM (terminal); pytanie przed zamknięciem karty i programu oraz odstęp podtrzymywania SSH (sesje); automatyczna blokada po bezczynności i liczba kopii zapasowych (bezpieczeństwo); dla hosta i katalogu rozmiar czcionki terminala i polecenie po zalogowaniu (SSH, tylko cel połączenia). Domyślnie program działa jak dotąd, a stare pliki z hostami czytają się bez zmian.
- Karty sesji można przestawiać: przeciąganiem na pasku kart (kreska przy krawędzi karty pokazuje miejsce wstawienia, upuszczenie na wolnym miejscu paska przenosi na koniec), pozycjami Przesuń w lewo i Przesuń w prawo w menu karty oraz dwiema nowymi akcjami skrótów (bez domyślnych kombinacji, do przypisania w Ustawieniach). Przestawienie nie przerywa sesji.

### Pakiety

- `multiremotemanager_0.1.0_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.1.0_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.5 - 2026-11-17

Wydanie nadal wstępne: pakiety są niepodpisane.

### Zmiany

- Windows: sesje RDP nie urywają się już czasami błędem "Pokrywająca się operacja We/Wy jest w toku (os error 997)".
- Drzewo hostów: podczas przeciągania hosta albo katalogu lista przewija się sama, gdy wskaźnik jest przy jej górnej albo dolnej krawędzi.
- RDP na Windows: przekierowanie czytników kart inteligentnych do zdalnego pulpitu (zgłoszenie #3), włączane dla hosta albo katalogu polem "Karty inteligentne (RDP)", domyślnie wyłączone. Zdalny system widzi czytniki tego komputera, także klucz sprzętowy z interfejsem kart (np. YubiKey z włączonym CCID): certyfikaty PIV, logowanie kartą. Wariant "pod neutralnymi nazwami" jest dla programów, które pomijają czytniki z "YubiKey" w nazwie (KeePassXC). Serwer z włączonym przekierowaniem może wysyłać do karty dowolne polecenia, więc funkcja jest dla zaufanych serwerów. Nie była jeszcze sprawdzona z prawdziwym czytnikiem i serwerem; nie wiadomo, czy klucz podłączony po USB odpowie tą drogą na wyzwanie KeePassXC.
- Skróty klawiszowe: nowe akcje do przypisania (połącz ponownie, duplikuj kartę, szukaj hosta, przejście do karty 1-9), edytowalny skrót kopiowania w terminalu SSH oraz możliwość wyłączenia skrótu. Nowe akcje nie mają skrótów domyślnych.

### Pakiety

- `multiremotemanager_0.0.5_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.0.5_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.4 - 2026-11-17

Wydanie poprawkowe, nadal wstępne: pakiety są niepodpisane.

### Zmiany

- Terminal SSH: po zakończeniu sesji (np. po `exit`) przyciski "Połącz ponownie" i "Zamknij kartę" znowu reagują na kliknięcia; wcześniej kliknięcie trafiało w terminal pod spodem.
- Windows: przechwytywanie klawiszy w sesji RDP (Alt+Tab, klawisz Windows) działa od wersji 0.0.3, co potwierdził test na prawdziwej maszynie.
- Windows: w trybie przechwytywania klawiszy prawy Shift działa w sesji RDP; wcześniej trafiał do sesji jako inny klawisz, więc np. prawy Shift+1 dawał 1.
- Prawy przycisk myszy nie pokazuje już menu przeglądarki (Wstecz, Odśwież, Drukuj); zostaje ono w polach tekstowych i w terminalu, gdzie daje kopiowanie i wklejanie.
- Karty sesji mają własne menu pod prawym przyciskiem myszy: połącz ponownie, duplikuj kartę, zamknij kartę, zamknij pozostałe, zamknij wszystkie.
- Pasek kart przy wielu sesjach nie dostaje suwaków: karty zwężają się, a gdy się nie mieszczą, pasek przewija się kółkiem myszy.
- Terminal SSH: Ctrl+Shift+C kopiuje zaznaczenie.
- RDP na Windows: przekierowanie kluczy bezpieczeństwa FIDO2/WebAuthn (np. YubiKey) do zdalnego pulpitu, włączane dla hosta albo katalogu polem "Klucze bezpieczeństwa FIDO2 (RDP)", domyślnie wyłączone. Każde użycie klucza potwierdza się w oknie systemu. Funkcja nie była jeszcze sprawdzona z prawdziwym kluczem i serwerem.

### Pakiety

- `multiremotemanager_0.0.4_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.0.4_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.3 - 2026-11-17

Wydanie poprawkowe, nadal wstępne: pakiety są niepodpisane.

### Zmiany

- Windows: aplikacja nie rejestruje już surowego wejścia klawiatury i myszy. Liczniki z wersji 0.0.2 pokazały, że system w ogóle nie wołał haka klawiatury w trybie przechwytywania; przyczyną jest ta rejestracja, którą biblioteka okna robi domyślnie i przy której system pomija hak własnego procesu, gdy jego okno jest aktywne.

### Pakiety

- `multiremotemanager_0.0.3_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.0.3_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.2 - 2026-11-17

Wydanie diagnostyczne, nadal wstępne: pakiety są niepodpisane. Poprawka haka z wersji 0.0.1 nie pomogła: na Windows w trybie przechwytywania Alt+Tab dalej działa lokalnie, a przyczyna nie jest jeszcze znana.

### Zmiany

- Dziennik diagnostyczny dostaje przy zdjęciu haka wpis `RDP: klawisze systemowe: liczniki haka: ...` (wywołań, zatrzymanych, przepuszczonych, bez scancodu, wstrzykniętych; bez treści klawiszy). Zero wywołań oznacza, że system nie woła funkcji haka.
- Windows: klawisz, który przychodzi bez scancodu (wstrzyknięty przez program samym kodem wirtualnym), dostaje scancode z układu klawiatury i trafia do sesji; wcześniej hak przepuszczał go do systemu.

### Pakiety

- `multiremotemanager_0.0.2_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.0.2_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.1 - 2026-11-17

Wydanie poprawkowe, nadal wstępne: pakiety są niepodpisane. Lista rzeczy niesprawdzonych w działaniu z wersji 0.0.0 pozostaje aktualna.

### Zmiany

- Panel z przyciskami w widoku RDP można przesunąć uchwytem po jego lewej stronie; wcześniej zasłaniał elementy zdalnego pulpitu. Położenie jest wspólne dla kart i zapamiętane na danej maszynie, a dwukrotne kliknięcie uchwytu przywraca miejsce domyślne.
- Windows: hak klawiatury trybu przechwytywania działa we własnym wątku. To poprawka do zgłoszenia, że w tym trybie Alt+Tab działał lokalnie, a klawisz Windows po obu stronach naraz. Nie została jeszcze potwierdzona na Windows.
- Dziennik diagnostyczny ma wpisy `RDP: klawisze systemowe: ...` (hak założony, zwolniony z powodem, zdjęty), bez treści klawiszy.

### Pakiety

- `multiremotemanager_0.0.1_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity).
- `multiremotemanager_0.0.1_amd64.deb` - pakiet dla Debiana i Ubuntu.

## 0.0.0 - 2026-11-16

Pierwsze wydanie wstępne. Wczesna wersja rozwojowa: pakiety są niepodpisane i nie były dotąd uruchamiane poza środowiskiem budowania, a część funkcji czeka na sprawdzenie w działaniu (lista niżej).

### Pakiety

- `multiremotemanager_0.0.0_x64-setup.exe` - instalator dla Windows (NSIS, 64 bity). Windows SmartScreen pokaże ostrzeżenie, bo plik nie jest podpisany. Wymaga WebView2 (wbudowany w Windows 10 od wersji 1803 i w Windows 11).
- `multiremotemanager_0.0.0_amd64.deb` - pakiet dla Debiana i Ubuntu, zbudowany na Ubuntu 24.04.

Oba pakiety zawierają proces RDP jako osobny plik obok aplikacji.

### Możliwości

- Drzewo hostów z katalogami, ulubionymi, wyszukiwaniem i przeciąganiem; port, użytkownik, domena, hasło, bastion, schemat terminala i profil łącza RDP dziedziczą się z katalogu.
- Zaszyfrowany plik hostów (Argon2id i XChaCha20-Poly1305), zapis atomowy, rotowane kopie zapasowe z przywracaniem. Hasła nie trafiają do warstwy interfejsu.
- SSH: terminal w karcie z rendererem WebGL, agent SSH albo hasło, bastiony (także łańcuchy), zapamiętywanie kluczy hostów, opcjonalny dziennik sesji.
- RDP: pulpit w karcie z NLA (CredSSP), rozdzielczość podążająca za oknem, pełny ekran, Ctrl+Alt+Del, schowek w obie strony (tekst, HTML, obrazy, pliki i katalogi), kształty kursora z serwera, profil łącza (szybkie albo wolne), przechwytywanie klawiszy z ustawieniem i przyciskiem, także klawiszy systemowych (Windows oraz Linux na Waylandzie).
- Szybkie łączenie (Ctrl+Shift+K) i linki `ssh://` oraz `rdp://`.
- Synchronizacja zaszyfrowanego pliku przez folder z wykrywaniem konfliktów.
- Ikona w zasobniku, blokada pliku, edytowalne skróty, motyw jasny i ciemny, dziennik diagnostyczny bez sekretów.

### Niesprawdzone w działaniu

- Aplikacja na Windows: dotąd tylko kompilacja i testy w CI.
- Hak klawiatury na Windows i przejęcie klawiszy na Waylandzie.
- Kształty kursora i profil wolny z serwerem Windows.
- Renderer WebGL w WebKitGTK i WebView2.
- Kerberos z prawdziwym KDC.

### Znane ograniczenia

- Rejestracja linków `ssh://` i `rdp://` działa tylko w pakiecie deb; na Windows jej nie ma.
- Na X11 tryb przechwytywania obejmuje same skróty aplikacji, bez klawiszy systemowych.
- Brak wielu monitorów w RDP, listy ostatnio używanych hostów i aktualizacji.
