# Lista kontrolna przed wydaniem

Rzeczy, których nie sprawdzają testy automatyczne: działanie w prawdziwym oknie programu, z prawdziwymi serwerami, na Linuksie i na Windows. Testy w repozytorium używają atrapy interfejsu i lokalnych serwerów testowych, więc każdy punkt tej listy ktoś musi przejść ręcznie.

## Jak korzystać

- Przejdź listę na zainstalowanym pakiecie wydania, nie na budowie ze źródeł: sprawdzasz też instalator.
- Przejdź ją na obu systemach. Punkt oznaczony tylko jednym systemem dotyczy tylko jego.
- Pracuj na osobnym pliku z hostami, żeby nie ryzykować własnego. Na Linuksie: `env XDG_DATA_HOME=<pusty katalog> keja`. Na Windows zrób przed testem kopię pliku z hostami; gdyby coś poszło źle, poprzednią wersję przywrócisz też w Ustawieniach (Narzędzia, Kopie zapasowe).
- Przy każdym punkcie zapisz wynik: działa, nie działa (z opisem) albo pominięte (z powodem). Punkt, który nie działa, to zgłoszenie.
- Dopisek "Potwierdzone" mówi, kiedy punkt ostatnio przeszedł w prawdziwym programie. Punkt bez dopisku nie był jeszcze potwierdzony nigdy.
- Nowa funkcja dopisuje tu swoje punkty w tym samym PR, w którym powstaje.

## Instalacja i start

- [ ] Windows: instalator uruchamia się i instaluje program (SmartScreen ostrzega, bo pakiet jest niepodpisany). Potwierdzone: instalator 0.0.x.
- [ ] Linux: pakiet deb instaluje się (`sudo apt install ./keja_<wersja>_amd64.deb`), program jest w menu jako Keja i uruchamia się poleceniem `keja`.
- [ ] Linux: pakiet deb z wydania instaluje się i uruchamia na Debianie 12 albo Ubuntu 22.04 (najstarsze systemy z WebKitGTK 4.1; pakiet budowany na 22.04 wymaga glibc 2.35).
- [ ] Windows: na czystym systemie bez "Microsoft Visual C++ Redistributable" (np. świeża maszyna wirtualna) łączy się sesja RDP (proces RDP nie wymaga VCRUNTIME140.dll).
- [ ] Pobrane pliki wydania zgadzają się z `SHA256SUMS` (`sha256sum -c --ignore-missing SHA256SUMS`), a `gh attestation verify <plik> --repo KazmirBO/keja` potwierdza pochodzenie.
- [ ] Instalacja na starszą wersję zachowuje plik z hostami i ustawienia.
- [ ] Przejście z "Menedżera sesji" na Keję: po instalacji Keja otwiera dotychczasowy plik z hostami i ma dotychczasowe ustawienia. Windows: stary "Menedżer sesji" odinstalowany ręcznie, bez zaznaczania usuwania danych programu.
- [ ] Pierwsze uruchomienie: utworzenie pliku z hasłem głównym (za krótkie hasło jest odrzucane).
- [ ] Pierwsze uruchomienie z istniejącym plikiem: "Mam już plik z hostami..." i wskazanie `hosts.mrm` z innego komputera pokazuje ekran odblokowania, a hasło główne z tamtego komputera otwiera hosty (plik z kluczem sprzętowym albo kodami pyta o nie jak zwykle). Wskazany plik zostaje bez zmian. Plik innego rodzaju (np. eksport `.mrmx`, dowolny tekst) jest odrzucany z komunikatem i nic nie powstaje w katalogu danych.
- [ ] Pierwsze uruchomienie z istniejącym plikiem, złe hasło: "To nie ten plik" wraca do pierwszego uruchomienia, a w katalogu danych zostaje `hosts.mrm.odrzucony-<czas>`; potem da się wskazać inny plik albo utworzyć nowy. Po udanym odblokowaniu i blokadzie pliku przycisku już nie ma.
- [ ] Puste drzewo po utworzeniu pliku: wskazówka o katalogach i przyciski "Nowy host", "Nowy katalog" i "Importuj hosty..." (ten otwiera Ustawienia na imporcie); obszar sesji podpowiada dodanie pierwszego hosta. W oknie węższym niż 900 px zostają same ikony przycisków.
- [ ] Drugie uruchomienie programu nie otwiera drugiego okna, tylko pokazuje pierwsze.
- [ ] Ikona w zasobniku zmienia się zależnie od blokady i liczby otwartych sesji.
- [ ] Okno 640 x 480: wszystko jest dostępne, poniżej 900 px pasek boczny zwija się do ikon.

## Plik z hostami i blokada

- [ ] Odblokowanie dobrym hasłem działa, złe hasło daje czytelny błąd.
- [ ] Blokada pliku (przycisk i skrót) zamyka sesje i chowa drzewo hostów.
- [ ] Blokada przy połączonej sesji i włączonym pytaniu przed zamknięciem karty: przycisk i skrót pytają, Enter albo ponowny skrót blokuje, "Anuluj" zostawia sesje. Bez połączonych sesji, przy wyłączonej opcji, z zasobnika i po bezczynności blokada jest natychmiastowa. Podpowiedź przycisku blokady podaje liczbę połączonych sesji.
- [ ] Zmiana hasła głównego: stare hasło przestaje działać, nowe działa po ponownym uruchomieniu.
- [ ] Automatyczna blokada po bezczynności blokuje po ustawionym czasie, także gdy fokus ma sesja.
- [ ] Kody jednorazowe (TOTP): włączenie z prawdziwą aplikacją uwierzytelniającą (sekret wpisany ręcznie i przez adres konfiguracji), potem odblokowanie wymaga hasła i kodu; zły kod nie odblokowuje, a po 5 błędach program wraca do hasła. Potwierdzone: 30.11.2026.
- [ ] Kod zapasowy odblokowuje plik raz; wyłączenie kodów wymaga kodu.
- [ ] Plik z włączonymi kodami: starsza wersja programu (np. 0.1.1-rc1) odmawia otwarcia z błędem o wersji formatu; po wyłączeniu kodów znowu go otwiera.
- [ ] Synchronizacja pliku z włączonymi kodami między dwoma komputerami z tą wersją programu działa; "Pokaż różnice" zgłasza różnicę w wymogu dodatkowego składnika.
- [ ] Klucz sprzętowy (FIDO2), Linux: dodanie klucza z PIN-em (trzy dotknięcia), potem odblokowanie wymaga hasła, PIN-u i dotknięcia; zły PIN podaje liczbę pozostałych prób, a złe hasło wychodzi po użyciu klucza.
- [ ] Klucz sprzętowy, Windows: to samo, o PIN i dotknięcie pyta okno systemu. Potwierdzone: Windows 11 Pro, dodanie i odblokowanie, 30.11.2026 (zgłoszenie #17).
- [ ] Klucz zarejestrowany na Linuksie otwiera ten sam plik na Windows i odwrotnie ("Sprawdź klucz" mówi, że pasuje).
- [ ] Drugi klucz: po dodaniu każdy z dwóch otwiera plik; usunięcie jednego wymaga dwóch dotknięć drugiego, a usunięty klucz pliku już nie otwiera. Usunięcie ostatniego klucza (z jego dotknięciem) wraca do samego hasła.
- [ ] Klucz bez ustawionego PIN-u i klucz bez hmac-secret są odrzucane z czytelnym komunikatem; brak klucza w gnieździe też.
- [ ] Plik z kluczem: zmiana hasła głównego działa bez dotykania klucza; przywrócenie kopii zapasowej z tą samą listą kluczy działa; starsza wersja programu (np. 0.1.1-rc2) odmawia otwarcia.
- [ ] Synchronizacja pliku z kluczem: po dodaniu klucza na jednym komputerze drugi pobiera plik i otwiera go hasłem z kluczem.
- [ ] Klucz razem z kodami jednorazowymi: kolejność to hasło, klucz, kod.
- [ ] Kopie zapasowe: lista pokazuje kopie, przywrócenie kopii (z jej hasłem) przywraca poprzedni stan.
- [ ] Liczba kopii zapasowych: po zmniejszeniu starsze kopie znikają z dysku.
- [ ] Brak pliku przy kopiach: po zmianie nazwy `hosts.mrm` (program zamknięty) ekran startowy proponuje przywrócenie kopii z datą; po przywróceniu plik odblokowuje hasło tej kopii (także z kluczem sprzętowym, jeśli kopia go miała).
- [ ] Uszkodzony plik: po zastąpieniu `hosts.mrm` kilkoma bajtami (program zamknięty) ekran odblokowania proponuje przywrócenie kopii, a uszkodzony plik zostaje obok jako `hosts.mrm.uszkodzony-<czas>`. Złe hasło przy zdrowym pliku nie daje takiej propozycji, tylko komunikat ze ścieżką najnowszej kopii. Plik zapisany przez nowszą wersję programu (np. po instalacji starszego wydania) też nie daje propozycji, tylko komunikat o nieobsługiwanej wersji.
- [ ] Windows: plik z hostami otwarty w innym programie bez współdzielenia usuwania (np. podgląd w edytorze binarnym) - kilka nieudanych zapisów hosta, potem zamknięcie tamtego programu i udany zapis: kopie `.bak2` i dalsze nadal zawierają starsze wersje (lista kopii w Ustawieniach pokazuje różne daty).

## Drzewo hostów

- [ ] Dodanie, edycja i usunięcie hosta oraz katalogu.
- [ ] Przeciąganie hosta i katalogu do innego katalogu, także z przewijaniem listy przy krawędzi. Windows: przeciąganie w ogóle działa.
- [ ] Dziedziczenie: pole ustawione w katalogu jest widoczne w hoście jako odziedziczone, a własna wartość hosta je nadpisuje.
- [ ] Ulubione, wyszukiwanie i kopiowanie adresu z menu hosta.
- [ ] Duplikowanie hosta z menu: okno ma dane źródła, a kopia po zapisie łączy się z tym samym zapisanym hasłem albo kluczem; usunięcie hasła w oknie kopii nie zmienia źródła. Potwierdzone częściowo: działanie kopii, 4.12.2026 (zgłoszenie #26).
- [ ] Notatka hosta: ikona przy hoście z notatką, okienko z notatką po najechaniu myszą i po przejściu klawiaturą; znika po zjechaniu, przy przewijaniu i przy otwarciu menu. Potwierdzone: 4.12.2026 (zgłoszenie #27).
- [ ] Zakładki okna hosta i katalogu: przełączanie myszą i strzałkami, błąd zapisu wskazuje właściwą zakładkę.

## SSH

- [ ] Połączenie hasłem i przez agenta SSH. Potwierdzone: Linux.
- [ ] Pierwsze połączenie pyta o klucz hosta; zapamiętany klucz nie pyta drugi raz; zmieniony klucz ostrzega.
- [ ] Połączenie przez bastion i przez łańcuch bastionów. Potwierdzone: Linux.
- [ ] Klucz prywatny zapisany w pliku z hostami: import klucza bez hasła i z hasłem (OpenSSH, PEM, PuTTY .ppk), potem połączenie. Pole "Hasło klucza" jest widoczne od razu po wklejeniu klucza. Potwierdzone: pole hasła klucza widoczne od razu, 30.11.2026 (0.1.1-rc5, zgłoszenie #23).
- [ ] Klucz ze ścieżki pliku: połączenie; klucz zaszyfrowany pyta o hasło klucza przy łączeniu.
- [ ] Kolejność prób: klucz z pliku z hostami, plik klucza, agent, zapisane hasło, pytanie o hasło.
- [ ] Typ terminala (np. `vt100`) dociera do serwera (`echo $TERM`).
- [ ] Starsze algorytmy SSH: połączenie ze starym serwerem (np. AIX) udaje się tylko z włączonym polem.
- [ ] Serwer oferujący tylko `ecdh-sha2-nistp256` albo `-nistp384` (np. urządzenie sieciowe): połączenie bez opcji starszych algorytmów.
- [ ] Stare urządzenie, które z wymian kluczy zna tylko `diffie-hellman-group-exchange-sha1` i `diffie-hellman-group1-sha1` (np. starszy przełącznik): bez starszych algorytmów komunikat mówi, żeby je włączyć; z nimi połączenie się udaje (dotąd "Key exchange init failed"), a dziennik diagnostyczny podaje, że wymiana group-exchange zawiodła i połączono ze stałą grupą DH. Drugie połączenie w tym samym uruchomieniu pomija group-exchange od razu.
- [ ] Windows bez agenta OpenSSH i bez Pageanta, host bez zapisanego hasła: dziennik diagnostyczny zamiast "early eof" mówi, że agent nie odpowiedział i że program pyta o hasło; po podaniu hasła połączenie się udaje.
- [ ] Pytanie o klucz hosta: dziennik diagnostyczny zapisuje pytanie i jego wynik (zaufano, odrzucono w oknie, brak odpowiedzi, przerwane).
- [ ] Switch przyjmujący tylko hasło, przy agencie SSH z kluczami: logowanie hasłem się udaje; złe hasło daje komunikat z nazwą użytkownika i metodami serwera.
- [ ] Urządzenie przyjmujące hasło tylko przez keyboard-interactive (np. `PasswordAuthentication no` i `KbdInteractiveAuthentication yes` z PAM w OpenSSH): zapisane albo podane hasło loguje; serwer z samymi kluczami nie pyta o hasło po nieudanym logowaniu.
- [ ] Kod jednorazowy po haśle (OpenSSH z PAM, np. `auth required pam_google_authenticator.so` po `@include common-auth`, `KbdInteractiveAuthentication yes`, `PasswordAuthentication no`): host z zapisanym hasłem pyta tylko o kod w oknie "Pytanie serwera przy logowaniu" i łączy się; zły kod daje błąd logowania bez pytania o hasło; Anuluj i Escape kończą łączenie komunikatem o przerwanym logowaniu. Dziennik diagnostyczny ma wpisy o pytaniu serwera bez jego treści i bez odpowiedzi.
- [ ] Klucz i kod (`AuthenticationMethods publickey,keyboard-interactive`): po kluczu (z pliku z hostami, z pliku albo z agenta) pojawia się pytanie serwera o kod, a zapisane hasło hosta nie jest do niego wysyłane. To samo przez bastion: okno podaje adres przystanku, który pyta.
- [ ] Host bez zapisanego hasła na serwerze przyjmującym tylko keyboard-interactive: zamiast pytania programu o hasło pojawia się pytanie serwera ("Password:"), a po nim ewentualne pytanie o kod.
- [ ] Pytanie serwera bez odpowiedzi przez 2 minuty: okno znika samo, a karta pokazuje przerwane logowanie. Blokada pliku w trakcie pytania zamyka okno.
- [ ] Serwer z `MaxAuthTries 2` i agent z kilkoma niepasującymi kluczami: komunikat o nieudanym logowaniu ("serwer zerwał połączenie po nieudanych próbach") i pytanie o hasło, które potem działa.
- [ ] Certyfikat użytkownika w agencie (`ssh-keygen -s ca`, serwer z `TrustedUserCAKeys`): logowanie certyfikatem, dziennik diagnostyczny podaje "(certyfikat)" przy algorytmie.
- [ ] Lista zaufanych kluczy (Ustawienia, Bezpieczeństwo, "Pokaż i usuń..."): po połączeniach z zapamiętaniem lista ma wpisy SSH i RDP z odciskami zgodnymi z oknem zaufania, a liczba przy przycisku zgadza się z listą. Wyszukiwanie zawęża listę, "Usuń zaznaczone" usuwa wybrane wpisy, otwarta sesja z tym hostem działa dalej, a następne połączenie znów pyta o klucz jak przy pierwszym. Po usunięciu plik synchronizuje się jak po każdej zmianie.
- [ ] Zmiana algorytmu klucza hosta (np. serwer z samym RSA, potem z samym Ed25519): ostrzeżenie o zmianie, a po akceptacji z zapamiętaniem lista zaufanych kluczy w ustawieniach ma tylko nowy klucz tego hosta.
- [ ] Terminal: szybkie drobne wyjście (np. `yes`, `top` z krótkim odstępem, `cat` dużego pliku) wyświetla się płynnie, a echo pisanych znaków nie ma zauważalnego opóźnienia; po `exit` karta pokazuje kod wyjścia.
- [ ] Polecenie po zalogowaniu wykonuje się po otwarciu powłoki.
- [ ] Terminal: polskie znaki, kolory, zmiana rozmiaru okna, przewijanie historii, duże wyjście (np. `cat` dużego pliku) bez zawieszenia.
- [ ] Opcje terminala: krój i rozmiar czcionki (także ustawiony dla hosta), kształt i miganie kursora, kopiowanie po zaznaczeniu, wklejanie prawym przyciskiem.
- [ ] Renderer WebGL: terminal rysuje się poprawnie w oknie programu na obu systemach.
- [ ] Schemat "Kolorowy": `ls --color`, `git diff` i `vim` z podświetlaniem są czytelne w motywie ciemnym i jasnym; zmiana schematu działa w otwartej karcie.
- [ ] Podtrzymywanie połączenia: bezczynna sesja nie zrywa się po kilkunastu minutach.
- [ ] Dziennik sesji: po włączeniu powstaje plik z wyjściem serwera.
- [ ] Zerwanie połączenia (np. wyłączenie sieci) daje czytelny stan karty, a "Połącz ponownie" działa.
- [ ] Wysyłanie plików: przeciągnięcie kilku plików z menedżera plików na terminal otwiera okno wysyłania (nakładka przy przeciąganiu), a "Wyślij pliki..." w menu karty otwiera systemowy wybór plików. Na obu systemach.
- [ ] Wysyłanie plików: domyślny katalog to katalog domowy, `~/podkatalog` działa, nieistniejący katalog daje czytelny błąd; istniejący plik: zastąp, zastąp wszystkie, pomiń, przerwij.
- [ ] Wysyłanie plików: duży plik (np. 1 GiB) idzie z rozsądną szybkością, pasek postępu się przesuwa, terminal w tym czasie odpowiada, a przerwanie nie zostawia na serwerze pliku `.keja-*.part`.
- [ ] Wysyłanie plików przez bastion i do serwera bez SFTP (czytelny komunikat zamiast wysyłki).
- [ ] Wysyłanie plików: zamknięcie karty, blokada pliku i zakończenie programu w trakcie wysyłki dużego pliku nie zostawiają na serwerze pliku `.keja-*.part` (`ls -a` w katalogu docelowym).
- [ ] Blokada pliku przy sesji SSH, której serwer przestał odbierać dane (np. `kill -STOP` procesu `sshd` tej sesji na serwerze testowym, potem wklejenie kilku MB do terminala): ekran blokady pojawia się po kilku sekundach, a pozostałe sesje są zamknięte.
- [ ] Upuszczenie pliku albo linku z przeglądarki na rozłączoną kartę, pulpit RDP, ekran odblokowania, pasek kart albo okno ustawień nic nie robi: okno zostaje, sesje w innych kartach działają (Linux i Windows). Tekst przeciągnięty na pole formularza nadal się wstawia.
- [ ] Wklejanie do terminala (prawy przycisk, Ctrl+Shift+V, na Linuksie środkowy przycisk) tekstu z ESC, np. skopiowanego z `printf 'echo a\033[201~echo b\n'` w innym terminalu: w bash wkleja się bez ESC i nic nie wykonuje się samo; zwykły tekst wielowierszowy i polskie znaki wklejają się bez zmian.
- [ ] Szukanie w terminalu: przycisk lupy w rogu terminala i "Szukaj w terminalu" w menu karty otwierają pasek z fokusem w polu; wpisany tekst zaznacza najnowsze wystąpienie i przewija do niego bufor, Enter idzie do starszych, Shift+Enter do nowszych, "Aa" włącza wielkość liter, brak trafień daje "Brak wyników", Esc zamyka pasek i oddaje fokus terminalowi. Zaznaczony wcześniej fragment wiersza staje się szukanym tekstem.
- [ ] Szukanie w terminalu ze skrótem przypisanym w Ustawieniach (np. Ctrl+Shift+F): skrót otwiera i zamyka pasek, także z fokusem w polu szukania; w karcie RDP nic nie robi. Z otwartym panelem plików pasek stoi obok panelu, a w wąskim panelu podziału ekranu nie wychodzi na sąsiedni panel.
- [ ] Odnośniki w terminalu: `echo https://example.com/a?b=1` oraz odnośnik OSC 8 (`printf '\033]8;;https://example.org/cel\033\\tekst\033]8;;\033\\\n'`): najechanie podkreśla adres i pokazuje go w pasku na dole (dla OSC 8 prawdziwy adres, nie tekst), zwykłe kliknięcie nic nie robi, Ctrl+klik kopiuje adres do schowka z komunikatem. Program nie otwiera przeglądarki ani okna z pytaniem (Linux i Windows).
- [ ] Panel plików: przycisk w rogu terminala i "Pliki na serwerze" w menu karty otwierają panel, terminal się zwęża i serwer dostaje nowy rozmiar (`stty size`); zamknięcie przywraca szerokość.
- [ ] Panel plików: po `cd` w terminalu przycisk "Pokaż bieżący katalog terminala" rozwija drzewo do nowego katalogu; tak samo w podpowłoce, po `sudo -i` (katalog powłoki użytkownika) i w powłoce fish albo zsh. Serwer z innym systemem niż Linux pokazuje katalog domowy z powiadomieniem.
- [ ] Panel plików: katalog bez uprawnień pokazuje błąd w drzewie, dowiązanie do katalogu się rozwija, duży katalog (np. `/usr/bin`) wczytuje się w rozsądnym czasie.
- [ ] Panel plików: upuszczenie plików z menedżera plików na katalog w drzewie wysyła je tam (Linux i Windows), a katalog odświeża się po wysyłce.
- [ ] Panel plików: plik o nazwie z U+202E (`touch "$(printf 'faktura\u202efdp.exe')"`) i z końcem wiersza w nazwie: panel i okno pobierania pokazują `\u202E` i `\u000A`, pobrany plik ma w tym miejscu `_`, a "Kopiuj ścieżkę" na pliku z końcem wiersza daje komunikat zamiast kopiowania.
- [ ] Pobieranie: "Pobierz..." na pliku i na katalogu (z podkatalogami) zapisuje je w folderze Pobrane; zawartość zgadza się z serwerem (np. `sha256sum`). Na obu systemach, także ścieżka Windows z ukośnikami wstecznymi.
- [ ] Pobieranie: zajęta ścieżka daje błąd w oknie, propozycja wolnej nazwy działa, przerwanie dużego pobierania nie zostawia plików `.keja-*.part`.
- [ ] Panel plików i pobieranie na serwerze z `MaxSessions 3` w `sshd_config` (terminal, kanał wysyłania i kanał katalogów): drzewo się wczytuje i pobieranie działa. Przy `MaxSessions 2` wysyłanie działa, a panel pokazuje czytelny błąd o drugim kanale SFTP.
- [ ] Panel plików: katalog z plikami nazwanymi w ISO-8859-2 (`touch "$(printf 'raport_\xb1.txt')" "$(printf 'raport_\xea.txt')"`) pokazuje jedną pozycję i dopisek "i 1 inna pozycja", a panel dalej się odświeża.
- [ ] Pobieranie: zakończenie programu z zasobnika w trakcie pobierania dużego pliku nie zostawia w katalogu docelowym pliku `.keja-*.part` (`ls -a`); przerwanie pobierania z serwera zatrzymanego `kill -STOP` (proces `sftp-server` tej sesji) kończy pasek od razu.
- [ ] Wysyłanie: nadpisanie pliku 0600 (np. `~/.pgpass`) - w trakcie wysyłki dużego pliku `ls -l ~/.keja-*.part` pokazuje `-rw-------`, po końcu plik ma nadal 0600. Windows z OpenSSH jako serwer: wysyłka pliku o nazwie z `\` jest odrzucana komunikatem.
- [ ] Pobieranie na Windows katalogu z nazwami z dwukropkiem albo `con.txt`: pliki powstają pod bezpiecznymi nazwami, a powiadomienie podaje liczbę zmienionych nazw.

## RDP

Od 9.12.2026 proces RDP działa na nowszym stosie IronRDP. Dopiski "Potwierdzone" w tej sekcji pochodzą sprzed tej zmiany, więc całą sekcję trzeba przejść ponownie.

- [ ] Połączenie z serwerem Windows z NLA; pytanie o certyfikat przy pierwszym połączeniu. Potwierdzone: Linux i Windows (0.0.4).
- [ ] Stary serwer (Windows Server 2012 R2 lub starszy), z Windows i z Linuksa: połączenie się udaje, pytanie o certyfikat pada raz, a dziennik diagnostyczny ma wpisy "TLS: uzgadnianie nie powiodło się ... druga próba przez Schannel" (na Linuksie "OpenSSL") i "TLS: połączono biblioteką systemową". Dłuższa sesja (obraz, schowek, zmiana rozmiaru okna) działa jak z nowym serwerem.
- [ ] Nowy serwer (Windows Server 2016 lub nowszy) łączy się jak dotąd: w dzienniku nie ma wpisów "TLS: ...".
- [ ] Hasło na jedną sesję, gdy host nie ma zapisanego hasła.
- [ ] Rozdzielczość pulpitu podąża za rozmiarem okna. Potwierdzone: 14.11.2026.
- [ ] Schowek w obie strony: tekst, obraz, plik i katalog. Potwierdzone: 14.11.2026.
- [ ] Pełny ekran i Ctrl+Alt+Del z paska sesji.
- [ ] Lokalny kursor: kształt zmienia się nad polem tekstowym i krawędzią okna zdalnego.
- [ ] Lokalny kursor: animowany kursor oczekiwania (np. przy uruchamianiu programu) nadal się zmienia, a szybkie przesuwanie nad linkami i polami tekstowymi zmienia kształt bez widocznego opóźnienia (kształt idzie najwyżej co 50 ms).
- [ ] Schowek: skopiować na serwerze duży obraz i od razu przejść do innego programu, zanim dane dotrą: schowek lokalny się nie zmienia, pojawia się powiadomienie, a po powrocie do sesji obraz trafia do schowka od razu (bez ponownego pobierania).
- [ ] Schowek: skopiować na serwerze duży katalog (kilkaset MiB) i od razu przejść do lokalnego menedżera plików: po zakończeniu pobierania pojawia się powiadomienie, a po powrocie do sesji pliki są w schowku od razu, bez drugiego pobierania (dziennik diagnostyczny pokazuje jedno pobieranie). Jeśli przed powrotem skopiowano coś lokalnie, po powrocie zostaje lokalna zawartość.
- [ ] Schowek: skopiować lokalnie katalog z kilkoma tysiącami plików (najlepiej z udziału sieciowego) i kliknąć w sesję: obraz i mysz działają w trakcie, a wklejenie na serwerze daje pliki.
- [ ] Schowek: wklejanie w zdalnym programie, który pyta o kilka formatów po kolei (np. Word, Paint), działa jak wcześniej.
- [ ] Linux: po skopiowaniu pliku ze zdalnego pulpitu `ls -ld ~/.local/share/dev.multiremotemanager.client/clip` pokazuje `drwx------`, a pliki w środku `-rw-------`.
- [ ] Windows, przechwytywanie klawiszy w trybie "zawsze": Win+L, odblokowanie, kliknięcie w pulpit i naciśnięcie `e` wpisuje literę zamiast otwierać Eksplorator; to samo po Ctrl+Alt+Del i Esc (litery bez AltGr).
- [ ] Profil łącza wolny: pulpit bez tapety i animacji.
- [ ] Przechwytywanie klawiszy: Alt+Tab i klawisz Windows trafiają do zdalnego pulpitu, a Ctrl+Shift+F12 zwalnia klawisze. Potwierdzone: Windows (0.0.4). Linux: tylko Wayland.
- [ ] Serwer z cudzym albo zmienionym certyfikatem jest odrzucany albo pyta ponownie (kontrola podpisu TLS).
- [ ] Windows: przekierowanie czytników kart inteligentnych - zdalny system widzi czytnik. Potwierdzone częściowo: czytnik widoczny, KeePassXC z kluczem po USB odrzuca wyzwanie.
- [ ] Windows: przekierowanie kluczy bezpieczeństwa (WebAuthn) działa w przeglądarce na zdalnym pulpicie.
- [ ] Kerberos z prawdziwym KDC.
- [ ] Długa sesja (godzina pracy) bez zerwania i bez rosnącego zużycia pamięci.
- [ ] Zakończenie programu przy otwartej sesji RDP (także w trakcie łączenia, zaraz po akceptacji certyfikatu): po kilku sekundach nie ma procesu `keja-rdp-worker` (Linux: `pgrep -f rdp-worker`, Windows: Menedżer zadań).
- [ ] Po zmianie stosu IronRDP: serwer z rolą usług pulpitu zdalnego (RDS, licencjonowanie) łączy się bez błędu w fazie licencji.
- [ ] Po zmianie stosu IronRDP: obraz bez artefaktów przy przewijaniu, odtwarzaniu filmu i przeciąganiu okien, także po zmianie rozmiaru okna i po zablokowaniu oraz odblokowaniu zdalnej sesji (serwer może używać kodeka RemoteFX).
- [ ] Po zmianie stosu IronRDP: dziennik diagnostyczny po godzinie pracy nie ma wpisów `obraz: odrzucono wadliwą bitmapę`.

## Karty i skróty

- [ ] Kilka sesji naraz, przełączanie kart myszą i skrótami, zamykanie karty, pozostałych i wszystkich.
- [ ] Środkowy przycisk myszy na karcie zamyka ją i nie włącza przy tym przewijania ani wklejania (Windows i Linux). Potwierdzone: 30.11.2026 (0.1.1-rc5, zgłoszenie #24).
- [ ] Przestawianie kart: przeciąganie na pasku (kreska pokazuje miejsce), pozycje menu "Przesuń w lewo" i "Przesuń w prawo". Sesja po przestawieniu działa dalej.
- [ ] Pytanie przed zamknięciem karty i przed zamknięciem programu z otwartymi sesjami: w nowym pliku z hostami włączone od początku, w pliku utworzonym wcześniej zostaje dotychczasowe ustawienie; wyłączenie w Ustawieniach (Sesje) działa.
- [ ] Skróty: zmiana skrótu w Ustawieniach działa; klawisz przypisany do skrótu nie trafia do sesji, a nieprzypisany trafia.
- [ ] Skróty: zajęta kombinacja daje komunikat w ramce pod edytowanym wierszem, akcja z tym skrótem jest obramowana, a "Pokaż" przewija do niej.
- [ ] Szybkie łączenie (domyślnie Ctrl+Shift+K) otwiera sesję z wpisanego adresu.
- [ ] Szybkie łączenie bez wpisanego tekstu zaczyna listę od ostatnio używanych hostów (ikona zegara), od najnowszego; lista zostaje po ponownym uruchomieniu programu, a usunięty host z niej znika.

## Podział ekranu

- [ ] Bez podziału wszystko jak w poprzedniej wersji: przełączanie kart, fokus po przełączeniu karty i po zamknięciu okna modalnego, skróty w terminalu i w sesji RDP.
- [ ] Menu karty: "Podziel w prawo" i "Podziel w dół" z kartami SSH i RDP, "Usuń z podziału", "Zakończ podział"; cztery panele naraz, piąty podział jest odrzucany komunikatem.
- [ ] Przeciąganie karty na krawędź i na środek panelu: Linux (WebKitGTK) i Windows (WebView2), nad terminalem i nad pulpitem RDP. Podgląd pokazuje miejsce, strefa niedostępna (4 panele, za mały panel) ma obrys przerywany, a upuszczenie tam nic nie robi. Przestawianie kart na pasku działa dalej.
- [ ] Przeciąganie pliku z menedżera plików na terminal w panelu wysyła go na serwer tego panelu, także gdy w drugim panelu trwa wysyłka; przeciąganie karty w trakcie wysyłki nie przerywa wysyłki.
- [ ] Kilka widocznych terminali: pisanie trafia tylko do panelu z fokusem, kliknięcie w panel przenosi fokus, `htop` albo `vim` w każdym panelu ma właściwy rozmiar po przesunięciu granicy i po zmianie rozmiaru okna.
- [ ] RDP w panelu: po przesunięciu granicy rozdzielczość pulpitu dopasowuje się do panelu (po chwili spokoju), schowek działa tylko w panelu z fokusem, pełny ekran najpierw powiększa panel, a wyjście przywraca układ.
- [ ] Przechwytywanie klawiszy RDP w panelu: Linux na Waylandzie i hak na Windows. Alt+Tab trafia do pulpitu tylko wtedy, gdy panel RDP ma fokus; po kliknięciu w panel terminala klawisze wracają do aplikacji i do terminala.
- [ ] Skróty podziału przypisane w Ustawieniach (następny i poprzedni panel, powiększenie, zakończenie podziału) działają z terminala i z sesji RDP poza trybem przechwytywania.
- [ ] Blokada pliku w podziale (przycisk, skrót, zasobnik, automatyczna): sesje się zamykają, a po odblokowaniu jest zwykły widok bez paneli i bez pustych miejsc.
- [ ] Przełączenie skrótem (następna i poprzednia karta, następny panel, numer karty, podział ze skrótu, duplikat karty RDP) z terminala albo z połączonego pulpitu RDP na panel RDP w stanie łączenia albo błędu: obramowanie przechodzi na panel RDP, a wpisany tekst, wklejanie i Enter nie trafiają do poprzedniego panelu (fokus wraca na stronę). Poprzedni pulpit RDP przestaje ogłaszać schowek.
- [ ] Ponowne łączenie sesji RDP w pełnym ekranie (menu karty albo nakładka po zerwaniu połączenia): okno wychodzi z pełnego ekranu, a układ paneli wraca (pasek stanu bez "jeden powiększony").
- [ ] Wąski panel (granica przy minimum, okno 640 x 480): panel plików na serwerze, nakładka stanu sesji i paski transferów nie wychodzą na sąsiedni panel; bez podziału panel plików ma jak dotąd 300 px.
- [ ] Obramowanie panelu z fokusem widać w motywie ciemnym i jasnym nad jasnym (zmaksymalizowany Notatnik albo Eksplorator) i nad ciemnym (tapeta, pasek zadań) pulpitem RDP.
- [ ] Uchwyt granicy leży w szczelinie między panelami: kliknięcie przy brzegu pulpitu RDP (pasek przewijania zdalnej aplikacji) i w pasek przewijania terminala trafia do sesji, a nie do uchwytu.

## Konsola CLI (Windows)

Serwer: Windows z włączonym OpenSSH Server (Windows Server 2025: Server Manager, Local Server, Remote SSH Access albo `Start-Service sshd`), port 22 otwarty w zaporze.

- [ ] "Połącz do CLI" w menu hosta RDP z kontem domenowym (domena w polu hosta albo katalogu) i zapisanym hasłem: pytanie o klucz hosta, potem `PS C:\Users\...>` bez pytania o hasło.
- [ ] Host bez zapisanego hasła: program pyta o hasło na tę sesję i go nie zapisuje.
- [ ] Każda powłoka z pola "Powłoka konsoli CLI": Windows PowerShell, PowerShell 7 (jeśli zainstalowany; bez niego czytelny komunikat zamiast wiszącej karty), wiersz polecenia, domyślna powłoka serwera.
- [ ] Polskie znaki w wyniku poleceń (`Get-ChildItem` w katalogu z polskimi nazwami) i przy pisaniu, zmiana rozmiaru okna i panelu (`$Host.UI.RawUI.WindowSize`), kolory PowerShell, Ctrl+C przerywa `ping -t`.
- [ ] Port CLI inny niż 22 ustawiony w katalogu działa dla hostów w tym katalogu; port RDP się nie zmienia.
- [ ] Bastion ustawiony dla hosta RDP albo katalogu: konsola CLI idzie przez bastion, a połączenie RDP dalej łączy się bezpośrednio.
- [ ] Wysyłanie pliku przeciągnięciem na konsolę i "Wyślij pliki...": plik trafia do katalogu domowego na Windows. Panel plików na serwerze: co pokazuje `/`, czy da się przejść do dysku C:, czy pobieranie działa.
- [ ] Karta CLI i karta RDP tego samego hosta naraz, także w podziale ekranu; ponowne łączenie karty CLI otwiera znowu konsolę, a nie pulpit.

## Ustawienia

- [ ] Każda kategoria otwiera się, a "Zapisz" zapisuje zmiany z wielu kategorii naraz.
- [ ] Motyw jasny, ciemny i systemowy.
- [ ] Język: zmiana na angielski w Ustawieniach (Wygląd) i na ekranie odblokowania działa od razu, zostaje po ponownym uruchomieniu i nie zmienia języka na drugim komputerze z tym samym plikiem. Okno 640 x 480 po angielsku mieści wszystkie teksty.
- [ ] Błędna wartość (np. rozmiar czcionki 200) daje błąd i przenosi do właściwej kategorii.
- [ ] Dziennik diagnostyczny pokazuje wpisy i nie zawiera haseł.
- [ ] Windows: przykłady ścieżek w polach (folder synchronizacji, plik eksportu, plik klucza SSH) mają postać `C:\...`, na Linuksie `/...`.
- [ ] Wydanie wstępne (rc): Ustawienia, Narzędzia mówią pod opcją wydań wstępnych, że program informuje o kolejnych wydaniach wstępnych niezależnie od niej; w wydaniu stabilnym tej uwagi nie ma.
- [ ] Nowa wersja: program starszy od najnowszego wydania pokazuje po uruchomieniu powiadomienie, a "O programie" podaje numer; przycisk "Strona wydań" otwiera przeglądarkę. Po wyłączeniu w Ustawieniach (Narzędzia) powiadomienia nie ma. Zapytanie idzie na `api.github.com/repos/KazmirBO/keja`, a "Strona wydań" otwiera `github.com/KazmirBO/keja/releases`; sprawdzić w WebView2 i WebKitGTK, że polityka treści przepuszcza zapytanie.

## Synchronizacja

- [ ] Ustawienie folderu i pierwsza synchronizacja wysyła plik.
- [ ] Przycisk z folderem obok pola "Folder synchronizacji" otwiera systemowe okno wyboru folderu (Linux: GTK, Windows: okno systemu); wskazany folder trafia do pola, a zamknięcie okna bez wyboru nic nie zmienia. Okno zaczyna w folderze wpisanym w polu, jeśli istnieje. Drugie kliknięcie przy otwartym oknie nie otwiera drugiego.
- [ ] Zmiana na jednym komputerze pojawia się jako "zmiany zdalne" na drugim; pobranie blokuje plik i wymaga hasła głównego.
- [ ] Zmiana po obu stronach daje konflikt; wybór wersji zostawia drugą jako kopię konfliktu.
- [ ] Windows: synchronizacja przez folder OneDrive z plikami na żądanie działa (stan, wysyłka, pobranie); program odmawia tylko dowiązań, potoków i urządzeń w miejscu pliku.
- [ ] "Pokaż różnice" przy zmianach lokalnych, zdalnych i w konflikcie pokazuje właściwe hosty i katalogi oraz to, co się w nich zmieniło.
- [ ] Zmiana hasła głównego na jednym komputerze: drugi po pobraniu wymaga nowego hasła, a "Pokaż różnice" mówi, że porównanie wymaga pobrania.
- [ ] Folder synchronizacji na udziale sieciowym (NFS albo sshfs), po czym odcięcie sieci do serwera plików: zmiana hosta zapisuje się po kilku sekundach, okno synchronizacji pokazuje "Folder synchronizacji nie odpowiada", a blokada z zasobnika, automatyczna blokada i zamknięcie programu działają. Po powrocie sieci stan wraca do normy, a kolejna zmiana jest wysyłana albo widać "zmiany lokalne".
- [ ] Plik z kluczem sprzętowym: po wstawieniu do folderu wersji sprzed dodania klucza (np. z historii wersji chmury) "Synchronizuj" odmawia pobrania z komunikatem o kluczu sprzętowym; po usunięciu klucza na drugim komputerze pierwszy też odmawia, dopóki klucza nie usunie się i u niego (wtedy konflikt i wybór wersji zdalnej). To samo z kodami jednorazowymi.
- [ ] Wpisanie względnej ścieżki folderu (np. `Sync`) daje błąd "Ścieżka folderu musi być bezwzględna."; ścieżka bezwzględna działa jak wcześniej (Linux i Windows, także ścieżka z literą dysku).

## Import i eksport

- [ ] Import pliku `.mrmx`: wybór pliku, hasło, podgląd, import; hosty pojawiają się w drzewie. Potwierdzone: 20.11.2026 (131 hostów).
- [ ] Ponowny import tego samego pliku niczego nie dubluje; "Zaktualizuj" zmienia tylko zaznaczone dane.
- [ ] Eksport całej listy i jednego katalogu (z menu katalogu) zapisuje plik pod wskazaną ścieżką; istniejący plik nie jest nadpisywany. Windows: ścieżka z literą dysku.
- [ ] Okno wyboru przy pozostałych ścieżkach: plik eksportu i "Zapisz jako" przy pobieraniu z serwera (wskazany folder zastępuje katalog w polu, nazwa pliku zostaje), ścieżka klucza SSH w oknie hosta (wskazany plik trafia do pola). Linux i Windows; ścieżka z polskimi znakami i spacjami przechodzi bez zmian.
- [ ] Eksport bez haseł, import u innej osoby: hasła nie przechodzą, a z zaznaczonymi hasłami przechodzą.
- [ ] Złe hasło pliku, plik z hostami zamiast pliku eksportu i zwykły plik tekstowy dają czytelne błędy.
- [ ] Sprawdź aktualizacje (Ustawienia, Narzędzia): w oknie programu odpowiedź z api.github.com przechodzi (polityka treści), wersja stabilna nie widzi rc, po zaznaczeniu wydań wstępnych widzi; bez sieci czytelny błąd.
- [ ] Okno importu nad ustawieniami: fokus w polu hasła, Enter przechodzi dalej, Tab nie ucieka do okna ustawień, Esc zamyka tylko okno importu.
- [ ] Import listy CSV (kolumny `nazwa`, `adres`, `protokol`, `katalog`): bez pytania o hasło, hosty trafiają do katalogów z listy; ponowny import odświeżonej listy z "Zaktualizuj" nie dubluje hostów.
- [ ] Windows: komenda PowerShell z README zapisuje listę komputerów z jednostki Active Directory do CSV, który program importuje.
- [ ] Windows: import pliku `.mrmx` z hostem, którego ścieżka klucza to `\\serwer\udział\id`, przy zaznaczonych ścieżkach kluczy: host nie ma ścieżki klucza, a łączenie z nim nie otwiera połączenia SMB (np. brak wpisu w `net use` ani ruchu na port 445 do tego serwera).
- [ ] Import z "Zaktualizuj" pliku, w którym zapisany host ma inny adres: wynik importu mówi o usuniętych hasłach i kluczach, a host pyta o hasło przy łączeniu.
- [ ] To samo dla hosta w katalogu z zapisanym hasłem (hasło tylko na katalogu, import bez haseł z pliku): wynik importu mówi, że host został przy dotychczasowym adresie, a host ma nadal stary adres.
- [ ] Windows: import pliku z hostem, którego ścieżka klucza to `~/\\serwer\udział\id`: host nie ma ścieżki klucza i łączenie nie otwiera połączenia SMB.
- [ ] Eksport z zaufanymi kluczami hosta, który ma zapamiętane dwa klucze (np. RSA i Ed25519), i import do pustego pliku: oba klucze są w zaufanych, a pierwsze połączenie nie pyta o klucz.

## Linki

- [ ] Linux: kliknięcie linku `ssh://` albo `rdp://` w innym programie otwiera host albo formularz nowego hosta; link nigdy nie łączy sam.
- [ ] Link przekazany przy zablokowanym pliku czeka na odblokowanie.
- [ ] Link przekazany przy otwartym oknie (formularz hosta, Ustawienia) nie zamyka okna; po jego zamknięciu otwiera się host albo formularz nowego hosta.
- [ ] Windows: linki nie są rejestrowane (znany brak).
