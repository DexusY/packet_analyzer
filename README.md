<p align="center">
  <strong>tcpwatch</strong><br>
  <em>Real-time TCP intrusion detection system written in C99</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-C99-blue?style=flat-square" alt="C99">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square" alt="Linux">
  <img src="https://img.shields.io/badge/detectors-11-orange?style=flat-square" alt="11 detectors">
  <img src="https://img.shields.io/badge/dependencies-none-green?style=flat-square" alt="no deps">
</p>

---

## Spis tresci

- [Czym jest tcpwatch](#czym-jest-tcpwatch)
- [Szybki start](#szybki-start)
- [Docker](#-docker)
- [Konfiguracja progow detekcji](#-konfiguracja-progow-detekcji)
- [Parsowanie ramek: Ethernet - IP - TCP](#-parsowanie-ramek-ethernet--ip--tcp)
- [Glowna petla programu](#-glowna-petla-programu)
- [Moduly wspomagajace](#-moduly-wspomagajace)
- [Moduly detekcji atakow](#-moduly-detekcji-atakow)
  - [SYN Flood](#1-syn-flood)
  - [Port Scan](#2-port-scan)
  - [FIN Scan](#3-fin-scan)
  - [XMAS Scan](#4-xmas-scan)
  - [ACK Scan](#5-ack-scan)
  - [SYN-ACK Flood](#6-syn-ack-flood)
  - [ACK Flood](#7-ack-flood)
  - [RST Injection](#8-rst-injection)
  - [FIN Injection](#9-fin-injection)
  - [Session Hijack](#10-session-hijack)
  - [Sockstress](#11-sockstress)
- [Struktura katalogow](#-struktura-katalogow)
- [Logi i profile atakujacych](#-logi-i-profile-atakujacych)
- [Testy penetracyjne](#-testy-penetracyjne)

---

## Czym jest tcpwatch

`tcpwatch` to daemon IDS (Intrusion Detection System) dzialajacy w terminalu.
Przechwytuje surowe ramki Ethernet z interfejsu sieciowego, parsuje je
reczne az do warstwy TCP, a nastepnie przepuszcza kazdy segment przez
**11 modulow detekcji** szukajacych znanych wzorcow atakow.

Caly parsing protokolow (Ethernet, IPv4, TCP) jest napisany od zera — bez
zewnetrznych bibliotek.

---

## Szybki start

```bash
# Kompilacja
make

# Uruchomienie (wymaga root lub CAP_NET_RAW)
sudo ./tcpwatch -i eno1

# Uruchomienie z plikiem konfiguracyjnym progow
sudo ./tcpwatch -i eno1 -c conf/thresholds.conf

# Tryb verbose — wypisuje kazdy pakiet TCP
sudo ./tcpwatch -i eno1 -v

# Pomoc
./tcpwatch --help
```

### Opcje CLI

| Flaga | Opis |
|-------|------|
| `-i`, `--interface <name>` | Interfejs sieciowy do nasluchu (domyslnie: `eno1`) |
| `-c`, `--config <path>` | Sciezka do pliku konfiguracyjnego progow detekcji |
| `-v`, `--verbose` | Wyswietla kazdy segment TCP (nie tylko alerty) |
| `-h`, `--help` | Wyswietla pomoc |

---

## 🐳 Docker

Projekt zawiera Dockerfile umozliwiajacy uruchomienie tcpwatch na dowolnym
urzadzeniu (np. macOS) bez koniecznosci kompilacji na hoscie.

### Budowanie obrazu

```bash
# Z katalogu glownego projektu
docker build -f Docker/Dockerfile -t tcpwatch .
```

### Uruchomienie

```bash
# Nasluchwanie na interfejsie hosta
docker run --rm -it --net=host --cap-add=NET_RAW tcpwatch -i eth0

# Z plikiem konfiguracyjnym
docker run --rm -it --net=host --cap-add=NET_RAW \
    -v $(pwd)/conf:/app/conf \
    tcpwatch -i eth0 -c conf/thresholds.conf
```

| Flaga Docker | Dlaczego |
|-------------|----------|
| `--net=host` | Dostep do interfejsow sieciowych hosta (wymagane do przechwytywania ramek) |
| `--cap-add=NET_RAW` | Uprawnienie do otwierania raw socketa bez pelnego roota |
| `-v $(pwd)/conf:/app/conf` | Montowanie katalogu konfiguracji z hosta |

> **Uwaga (macOS):** Docker Desktop na macOS uruchamia kontenery w lekkiej maszynie
> wirtualnej Linux. Flaga `--net=host` daje dostep do interfejsow tej VM (np. `eth0`),
> nie bezposrednio do interfejsow macOS. Ruch przechodzacy przez siec Docker bedzie
> widoczny.

---

## 🔧 Konfiguracja progow detekcji

Progi detekcji moga byc wczytane z pliku konfiguracyjnego w formacie INI.
Domyslny plik znajduje sie w `conf/thresholds.conf`.

### Format pliku

```ini
# Komentarze zaczynaja sie od #
# Kazdy modul ma wlasna sekcje [nazwa_modulu]

[syn_flood]
enabled=1
threshold=200
window_seconds=1
completion_ratio=0.2
ban_duration=300

[port_scan]
enabled=1
threshold=20
window_seconds=5
completion_ratio=0.0
ban_duration=600
```

### Dostepne parametry

| Parametr | Typ | Opis |
|----------|-----|------|
| `enabled` | 0/1 | Wlacz/wylacz modul |
| `threshold` | uint32 | Prog wyzwalania — znaczenie zalezy od modulu (liczba pakietow, unikalne porty, wynik punktowy) |
| `threshold` | uint32 | Prog wyzwalania — znaczenie zalezy od modulu (liczba pakietow, unikalne porty, wynik punktowy) |
| `window_seconds` | uint32 | Okno czasowe detekcji w sekundach |
| `completion_ratio` | float | Stosunek uzywany przez `syn_flood` (ACK/SYN) i `sockstress` (zero-win/total) |
| `ban_duration` | uint32 | Czas bana w sekundach (jeszcze nie zaimplementowany) |

### Zachowanie domyslne

Jezeli flaga `-c` nie zostanie podana, tcpwatch uzywa domyslnych wartosci
wkompilowanych w kod. Jezeli plik konfiguracyjny zostanie podany, ale
dana sekcja lub klucz jest pominiety — wartosc domyslna pozostaje bez zmian.

### Domyslne wartosci progow

| Modul | threshold | window_seconds | completion_ratio | ban_duration |
|-------|-----------|----------------|------------------|--------------|
| `syn_flood` | 200 | 1 | 0.2 | 300 |
| `port_scan` | 20 | 5 | — | 600 |
| `fin_scan` | 20 | 5 | — | 600 |
| `xmas_scan` | 20 | 5 | — | 600 |
| `ack_scan` | 20 | 5 | — | 600 |
| `synack_flood` | 200 | 1 | — | 300 |
| `ack_flood` | 1000 | 1 | — | 300 |
| `rst_injection` | 5 | 3 | — | 600 |
| `fin_injection` | 5 | 3 | — | 600 |
| `session_hijack` | 8 | 10 | — | 600 |
| `sockstress` | 20 | 5 | 0.8 | 600 |

---

## 📦 Parsowanie ramek: Ethernet → IP → TCP

Kazda ramka przechodzi przez trzy warstwy parsowania w `parser.c`.
Ponizej dokladny schemat co i skad jest wyciagane:

### Etap 1 — Ramka Ethernet (14 bajtow)

```
 Bajty:   0        5  6       11  12  13
        ┌──────────┬──────────┬────────┐
        │ DST MAC  │ SRC MAC  │  TYPE  │
        │ 6 bajtow │ 6 bajtow │2 bajty │
        └──────────┴──────────┴────────┘
                                  │
                                  ▼
                          0x0800 = IPv4 ✓
                          inne   = odrzuc ✗
```

> **Co sprawdzamy:** Pole `ether_type`. Jezeli nie jest rowne `0x0800` (IPv4),
> ramka jest ignorowana — tcpwatch analizuje wylacznie ruch IPv4.

### Etap 2 — Naglowek IPv4 (min. 20 bajtow)

```
 Bajty:  14       15    16-17    18-19     20     21
        ┌────────┬─────┬────────┬────────┬──────┬──────────┐
        │VER+IHL │DSCP │TOTAL   │IDENT   │ TTL  │PROTOCOL  │ ...
        │        │     │LENGTH  │        │      │          │
        └────────┴─────┴────────┴────────┴──────┴──────────┘
           │                                │        │
           ▼                                ▼        ▼
     IHL × 4 = dlugosc              zachowany   6 = TCP ✓
     naglowka IP                    do profilu  inne = odrzuc ✗
     (min 20 bajtow)                atakujacego

 Bajty:  26-29       30-33
        ┌───────────┬───────────┐
        │  SRC IP   │  DST IP   │
        │ 4 bajty   │ 4 bajty   │
        └───────────┴───────────┘
              │            │
              ▼            ▼
         ntohl() →    ntohl() →
         host order   host order
```

> **Co sprawdzamy:** Pole `protocol` musi byc `6` (TCP). Pole `version_ihl`
> daje nam dlugosc naglowka IP (moze byc wieksza niz 20 przy opcjach IP).
> `TTL` jest zachowywany do fingerprinting OS atakujacego.

### Etap 3 — Naglowek TCP (min. 20 bajtow)

```
 Offset od poczatku IP:
        ┌──────────┬──────────┬──────────┬──────────┐
        │ SRC PORT │ DST PORT │ SEQ NUM  │ ACK NUM  │
        │ 2 bajty  │ 2 bajty  │ 4 bajty  │ 4 bajty  │
        └──────────┴──────────┴──────────┴──────────┘

        ┌──────────┬──────────┬──────────┐
        │DATA OFF  │  FLAGS   │ WINDOW   │
        │+ reserved│ 1 bajt   │  SIZE    │
        └──────────┴──────────┴──────────┘
              │         │          │
              ▼         ▼          ▼
         dlugosc    bitmaska:   rozmiar okna
         naglowka   SYN ACK    (kluczowy dla
         TCP        RST FIN    sockstress)
                    PSH URG
                    ECE CWR
```

> **Flagi TCP — to sa glowne dane, na ktorych operuja detektory:**
>
> | Flaga | Wartosc | Znaczenie |
> |-------|---------|-----------|
> | `SYN` | `0x02`  | Zadanie nowego polaczenia |
> | `ACK` | `0x10`  | Potwierdzenie odbioru |
> | `RST` | `0x04`  | Natychmiastowe zerwanie polaczenia |
> | `FIN` | `0x01`  | Zakonczenie polaczenia |
> | `PSH` | `0x08`  | Natychmiastowe dostarczenie danych |
> | `URG` | `0x20`  | Dane pilne |

### Wynik parsowania — struktura `tcp_segment_t`

```c
typedef struct {
    uint32_t src_ip;         // IP zrodlowy (host order)
    uint32_t dst_ip;         // IP docelowy (host order)
    uint16_t src_port;       // port zrodlowy
    uint16_t dst_port;       // port docelowy
    uint32_t seq_num;        // numer sekwencyjny
    uint32_t ack_num;        // numer potwierdzenia
    uint8_t  flags;          // flagi TCP (SYN, ACK, RST, ...)
    uint16_t window_size;    // rozmiar okna TCP
    uint8_t  ttl;            // TTL z naglowka IP
    const uint8_t *payload;  // wskaznik na dane uzytkownika
    uint16_t payload_len;    // dlugosc danych
} tcp_segment_t;
```

Ta struktura jest przekazywana do kazdego detektora. Kazdy modul
analizuje inne kombinacje tych pol.

---

## 🔄 Glowna petla programu

```
         main()
           │
           ├── parse_args()           parsowanie CLI (--interface, --config, --verbose)
           ├── install_signal_handlers()  SIGINT/SIGTERM → g_running = 0
           ├── log_open()             otwarcie logs/<interface>.log
           ├── config_load()          wczytanie progow z pliku (opcjonalne)
           ├── ap_init()              inicjalizacja profili atakujacych
           ├── register_detectors()   rejestracja 11 modulow detekcji
           ├── capture_init()         otwarcie raw socketa
           │
           ├── capture_loop() ◄────── GLOWNA PETLA
           │       │
           │       │   recvfrom() → surowa ramka Ethernet
           │       │         │
           │       ▼         ▼
           │     on_frame(data, len)
           │       │
           │       ├── parser_parse()      Ethernet→IP→TCP → tcp_segment_t
           │       │      (odrzuca jesli nie IPv4/TCP)
           │       │
           │       ├── ap_feed_packet()    aktualizacja profilu IP (TTL, okno, licznik pkt)
           │       │
           │       ├── for each detector:
           │       │      detector.feed(segment, &alert)
           │       │        │
           │       │        ├── return 0    brak anomalii → nic
           │       │        └── return 1    ALERT!
           │       │              ├── printf()        → terminal
           │       │              ├── log_write()     → plik .log
           │       │              └── ap_record_alert() → profil atakujacego
           │       │
           │       └── tick()  (co 1s) → czyszczenie wygaslych wpisow w tabelach
           │
           ├── capture_destroy()      zamkniecie socketa
           ├── ap_dump_all()          zapis profili do logs/ip/*.profile
           ├── config_free()          zwolnienie konfiguracji
           ├── cleanup detektorow
           ├── log_close()
           └── exit
```

### Kluczowa zasada

`main.c` **nie wie nic** o logice konkretnych atakow. Zna tylko interfejs
`detector_t` i iteruje po tablicy detektorow. Rejestracja detektorow jest
sterowana tabela definicji — kazdy wiersz zawiera nazwe, konstruktor i domyslne
progi. Dodanie nowego typu ataku = nowy plik w `modules/` + nowy wiersz w tabeli
`register_detectors()`.

---

## 🧩 Moduly wspomagajace

### `capture_impl.c` — przechwytywanie ramek

| Aspekt | Opis |
|--------|------|
| **Jak dziala** | Otwiera surowy socket `AF_PACKET` + `SOCK_RAW` z protokolem `ETH_P_ALL` |
| **Tryb** | Wlacza tryb **promiscuous** (`IFF_PROMISC`) — karta sieciowa odbiera *wszystkie* ramki, nie tylko te adresowane do niej |
| **Petla** | `recvfrom()` w petli → callback `on_frame()` przy kazdej ramce |
| **Bufor** | 65536 bajtow — miesci maksymalny rozmiar ramki Ethernet + jumbo frames |
| **Zakonczenie** | Sprawdza flage `g_running` (ustawiana na 0 przez `SIGINT`/`SIGTERM`) |
| **Cleanup** | Wylacza promiscuous mode i zamyka socket |

### `parser.c` — parsowanie Ethernet → IP → TCP

| Aspekt | Opis |
|--------|------|
| **Wejscie** | Surowe bajty ramki + dlugosc |
| **Wyjscie** | Wypelniona struktura `tcp_segment_t` lub `-1` jesli nie TCP/IPv4 |
| **Walidacja** | Sprawdza minimalna dlugosc na kazdym etapie (14B Eth, 20B IP, 20B TCP) |
| **Byte order** | Konwertuje `ntohs()`/`ntohl()` — siec uzywa big-endian, CPU little-endian |
| **Pomocnicze** | `parser_ip_to_str()` — IP na string, `parser_flags_to_str()` — flagi na "SYN\|ACK" |

### `attacker_profile.c` — profilowanie atakujacych IP

| Aspekt | Opis |
|--------|------|
| **Trigger** | Kazdy pakiet → `ap_feed_packet()`, kazdy alert → `ap_record_alert()` |
| **Zbiera** | OS fingerprint (TTL → Linux/Windows/macOS), klasyfikacja IP (prywatny/publiczny/zarezerwowany/loopback), timeline, typy atakow, celowane porty/uslugi |
| **Wyjscie** | Pliki `logs/ip/<adres>.profile` z pelnym raportem |
| **Analiza** | Automatycznie okresla cel ataku (Web/Database/SSH/...) i wzorzec (focused/wide scan/multi-vector) |

### `config_parser.c` — parser konfiguracji INI

| Aspekt | Opis |
|--------|------|
| **Format** | Sekcje `[nazwa]`, pary `klucz=wartosc`, komentarze `#` |
| **API** | `config_load(path)` → wczytanie pliku, `config_get(section, &cfg)` → pobranie ustawien sekcji, `config_free()` → zwolnienie |
| **Zachowanie** | Pola nieobecne w pliku pozostaja nietkniente — mozna nadpisac tylko wybrane progi |
| **Limity** | Maks. 32 sekcje, 8 kluczy na sekcje — wystarczajace dla wszystkich detektorow |

### `hash_utils.h` — wspolne funkcje hashujace

| Aspekt | Opis |
|--------|------|
| **Typ** | Header-only (`static inline`) — brak pliku `.c`, brak dodatkowej kompilacji |
| **Funkcje** | `ip_hash()` — hash adresu IPv4, `flow_hash()` — hash 3-krotki (src, dst, port), `port_set_add()` — bitset 65536 portow |
| **Uzycie** | Wspoldzielony przez 8 detektorow zamiast duplikacji kodu w kazdym module |

---

## 🛡 Moduly detekcji atakow

Kazdy modul implementuje ten sam interfejs:

```c
typedef struct {
    const char *name;
    int   (*init)(const detector_config_t *cfg);
    int   (*feed)(const tcp_segment_t *seg, alert_t *out);  // 0=nic, 1=alert
    void  (*tick)(void);     // czyszczenie co 1s
    void  (*reset)(void);
    void  (*cleanup)(void);
} detector_t;
```

---

### 1. SYN Flood

```
Atakujacy                          Serwer (ofiara)
    │                                  │
    ├── SYN ──────────────────────────►│
    ├── SYN ──────────────────────────►│  ← serwer alokuje zasoby
    ├── SYN ──────────────────────────►│    na kazdy SYN, czeka
    ├── SYN ──────────────────────────►│    na ACK ktory nigdy
    ├── SYN ──────────────────────────►│    nie przyjdzie
    :   (setki/sekundę)                :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety `SYN` (bez ACK), `SYN+ACK` i czyste `ACK` |
| **Klucz** | IP docelowy + port docelowy (endpoint atakowany) |
| **Mechanizm** | Liczy stosunek `ACK/SYN` — w normalnym ruchu kazdy SYN dostaje ACK. Podczas flood'u wiekszosc SYN nigdy nie jest zakonczona |
| **Warunek alertu** | `syn_count >= 200/s` **ORAZ** `ack_count / syn_count < 0.2` |
| **Okno czasowe** | 1 sekunda |

---

### 2. Port Scan

```
Atakujacy                          Cel
    │                                │
    ├── SYN → port 22 ──────────────►│
    ├── SYN → port 80 ──────────────►│  ← rozne porty
    ├── SYN → port 443 ─────────────►│    z jednego IP
    ├── SYN → port 3306 ────────────►│
    ├── SYN → port 8080 ────────────►│
    :   (skanowanie)                 :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety `SYN` (bez ACK) — typowe dla proby polaczenia |
| **Klucz** | IP zrodlowy (atakujacy) |
| **Mechanizm** | **Bitset 65536 bitow** (jeden bit na kazdy port TCP). Zlicza unikalne porty docelowe |
| **Warunek alertu** | `unikalne_porty >= 20` w ciagu 5 sekund z jednego IP |
| **Okno czasowe** | 5 sekund |

---

### 3. FIN Scan

```
Atakujacy                          Cel
    │                                │
    ├── FIN → port 22 ──────────────►│ → brak odpowiedzi = port otwarty
    ├── FIN → port 80 ──────────────►│ → RST = port zamkniety
    ├── FIN → port 443 ─────────────►│
    :                                :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: szuka pakietow z **wylacznie** flaga `FIN` (zadne inne flagi nie sa ustawione) |
| **Klucz** | IP zrodlowy |
| **Mechanizm** | Bitset portow — identyczny jak port_scan, ale filtruje na inne flagi |
| **Warunek alertu** | `unikalne_porty >= 20` w ciagu 5 sekund |
| **Dlaczego to atak** | Normalny ruch TCP nigdy nie wysyla golego FIN do portu z ktorym nie ma polaczenia |

---

### 4. XMAS Scan

```
Atakujacy                          Cel
    │                                │
    ├── FIN+PSH+URG → port 22 ─────►│  ← "choinka" — wszystkie
    ├── FIN+PSH+URG → port 80 ─────►│    trzy flagi zapalane
    ├── FIN+PSH+URG → port 443 ────►│    jednoczesnie
    :                                :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: szuka kombinacji `FIN + PSH + URG` **bez** SYN/ACK/RST |
| **Klucz** | IP zrodlowy |
| **Mechanizm** | Bitset portow jak port_scan/fin_scan |
| **Warunek alertu** | `unikalne_porty >= 20` w ciagu 5 sekund |
| **Dlaczego to atak** | Kombinacja FIN+PSH+URG nie wystepuje w normalnej komunikacji TCP. Pakiet taki pozwala ominac proste firewalle |

---

### 5. ACK Scan

```
Atakujacy                          Cel
    │                                │
    ├── ACK → port 22 ──────────────►│ → RST = port niefiltrowany
    ├── ACK → port 80 ──────────────►│ → brak odp = port filtrowany
    ├── ACK → port 443 ─────────────►│
    :                                :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: szuka pakietow z **wylacznie** flaga `ACK` (zadne inne) |
| **Klucz** | IP zrodlowy |
| **Mechanizm** | Bitset portow — zlicza unikalne porty docelowe |
| **Warunek alertu** | `unikalne_porty >= 20` w ciagu 5 sekund |
| **Dlaczego to atak** | Sluzy do mapowania regul firewalla. Goly ACK bez wczesniejszego handshake'u nie powinien isc do wielu roznych portow |

---

### 6. SYN-ACK Flood

```
Atakujacy        Wiele serwerow           Ofiara
    │                 │                      │
    ├─ SYN ──────────►│                      │  (spoofed src = ofiara)
    │                 ├── SYN+ACK ──────────►│
    ├─ SYN ──────────►│                      │
    │                 ├── SYN+ACK ──────────►│  ← reflection attack
    :                 :                      :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety z flagami `SYN + ACK` |
| **Klucz** | IP **docelowy** (ofiara odbijania) |
| **Mechanizm** | Liczy SYN+ACK przychodzace na jeden IP docelowy — normalny host nie dostaje setek SYN+ACK bez wysylania SYN |
| **Warunek alertu** | `synack_count >= 200` w ciagu 1 sekundy |
| **Okno czasowe** | 1 sekunda |

---

### 7. ACK Flood

```
Atakujacy                          Serwer (ofiara)
    │                                  │
    ├── ACK ──────────────────────────►│ port 80
    ├── ACK ──────────────────────────►│ port 80
    ├── ACK ──────────────────────────►│ port 80  ← ten sam port,
    ├── ACK ──────────────────────────►│ port 80    duza ilosc
    :   (setki/sekundę)                :
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety z **wylacznie** flaga `ACK` |
| **Klucz** | IP docelowy + port docelowy (endpoint) |
| **Roznica od ACK Scan** | ACK Scan = wiele **roznych** portow (rekonesans). ACK Flood = **ten sam** port, duza ilosc (DoS) |
| **Warunek alertu** | `ack_count >= 1000` na jeden endpoint w ciagu 1 sekundy |
| **Okno czasowe** | 1 sekunda |

---

### 8. RST Injection

```
Host A ◄────── ustanowione polaczenie ──────► Host B
                        │
               Atakujacy│(spoofuje IP hosta A)
                        │
                        ├── RST ──────────────► Host B
                        ├── RST ──────────────► Host B  ← zrywanie
                        ├── RST ──────────────► Host B    polaczenia
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety z flaga `RST` ustawiona (RST moze pojawic sie z ACK) |
| **Klucz** | (IP zrodlowy, IP docelowy, port docelowy) — konkretne polaczenie |
| **Mechanizm** | Normalne zerwanie polaczenia = **1 RST**. Wiele RST do tego samego flow = injection |
| **Warunek alertu** | `rst_count >= 5` dla tego samego polaczenia w ciagu 3 sekund |
| **Okno czasowe** | 3 sekundy |

---

### 9. FIN Injection

```
Host A ◄────── ustanowione polaczenie ──────► Host B
                        │
               Atakujacy│(spoofuje IP hosta A)
                        │
                        ├── FIN ──────────────► Host B
                        ├── FIN+ACK ──────────► Host B  ← wymuszanie
                        ├── FIN ──────────────► Host B    zamkniecia
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: zlicza pakiety z flaga `FIN` (FIN, FIN+ACK, FIN+PSH+ACK) — wyklucza SYN i RST |
| **Klucz** | (IP zrodlowy, IP docelowy, port docelowy) — konkretne polaczenie |
| **Roznica od FIN Scan** | FIN Scan = goly FIN do **wielu portow** (rekonesans). FIN Injection = wiele FIN do **tego samego** polaczenia (disruption) |
| **Warunek alertu** | `fin_count >= 5` dla tego samego polaczenia w ciagu 3 sekund |
| **Okno czasowe** | 3 sekundy |

---

### 10. Session Hijack

```
Host A ◄────── ustanowione polaczenie ──────► Host B
                        │
               Atakujacy│(podszywa sie pod hosta A)
                        │
                        ├── ACK + dane ──────► Host B
                        │   TTL = 47 (!)         ← nagle inny TTL
                        │   window = 8192 (!)     ← inne okno TCP
                        │   SEQ = cofniety (!)    ← numer sekwencyjny poza zakresem
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Wiele pol jednoczesnie: `TTL`, `window_size`, `seq_num` — porownuje z baseline'm polaczenia |
| **Klucz** | Pelna 4-krotka: (src_ip, src_port, dst_ip, dst_port) |
| **Mechanizm punktowy** | Kazda anomalia dodaje punkty podejrzenia: |

| Anomalia | Warunek | Punkty |
|----------|---------|--------|
| **Zmiana TTL** | Roznica > 3 hopy od baseline | +3 |
| **Zmiana okna** | Zmiana 4x lub wiecej | +2 |
| **SEQ wstecz** | Numer sekwencyjny cofnal sie za high-water mark | +4 |
| **SEQ daleki skok** | SEQ skoczyl o > 200KB do przodu | +3 |

| | |
|---|---|
| **Warunek alertu** | `suma_punktow >= 8` w ciagu 10 sekund (= min. 2 silne anomalie) |
| **Okno czasowe** | 10 sekund |
| **Dlaczego to dziala** | Prawdziwy host utrzymuje stabilne TTL, okno i sekwencyjne SEQ. Atakujacy z innej maszyny ma inne TTL (inna trasa), inne okno (inny OS/konfiguracja) i musi zgadywac SEQ |

---

### 11. Sockstress

```
Atakujacy                          Serwer (ofiara)
    │                                  │
    ├── SYN ──────────────────────────►│
    │◄──────────────────── SYN+ACK ────┤
    ├── ACK (window=0) ──────────────►│  ← handshake OK, ale okno = 0
    │                                  │    serwer trzyma polaczenie
    │         (powtorz setki razy)     │    i czeka na otwarcie okna
    │                                  │    ktore nigdy nie przyjdzie
    :                                  :    → wyczerpanie zasobow
```

| | Szczegoly |
|---|---|
| **Co analizuje** | Flagi TCP: szuka czystych `ACK` + pole `window_size` |
| **Klucz** | (IP zrodlowy → IP docelowy, port docelowy) |
| **Mechanizm** | Zlicza ACK z `window_size <= 4` (praktycznie zero). Liczy stosunek zero-window ACK do wszystkich ACK |
| **Warunek alertu** | `zero_window_ack >= 20` **ORAZ** `zero_window / total_ack >= 80%` |
| **Okno czasowe** | 5 sekund |
| **Dlaczego to dziala** | Normalny host prawie nigdy nie wysyla window=0 (tylko pod ekstremalnym brakiem pamieci — rzadko i krotkotrwale). Ciagle zero-window ACK do jednej uslugi = sockstress |

---

## Podsumowanie modulow

```
                   ┌─────────────────────────────────────────────────┐
                   │           KATEGORIA: SKANOWANIE                 │
                   │                                                 │
                   │  port_scan    SYN → wiele portow                │
                   │  fin_scan     FIN → wiele portow                │
                   │  xmas_scan    FIN+PSH+URG → wiele portow        │
                   │  ack_scan     ACK → wiele portow                │
                   └─────────────────────────────────────────────────┘
                   ┌─────────────────────────────────────────────────┐
                   │           KATEGORIA: FLOOD (DoS)                │
                   │                                                 │
                   │  syn_flood      SYN → jeden endpoint, masa      │
                   │  synack_flood   SYN+ACK → reflection na ofiare  │
                   │  ack_flood      ACK → jeden endpoint, masa      │
                   │  sockstress     ACK(win=0) → wyczerpanie TCB    │
                   └─────────────────────────────────────────────────┘
                   ┌─────────────────────────────────────────────────┐
                   │           KATEGORIA: INJECTION                  │
                   │                                                 │
                   │  rst_injection   wiele RST → to samo polaczenie │
                   │  fin_injection   wiele FIN → to samo polaczenie │
                   └─────────────────────────────────────────────────┘
                   ┌─────────────────────────────────────────────────┐
                   │           KATEGORIA: PRZEJECIE SESJI            │
                   │                                                 │
                   │  session_hijack  TTL + okno + SEQ anomalie      │
                   └─────────────────────────────────────────────────┘
```

---

## 📁 Struktura katalogow

```
tcpwatch/
├── src/
│   ├── main.c                  # punkt wejscia, CLI, glowna petla, rejestracja detektorow
│   ├── capture_impl.c          # raw socket AF_PACKET, promiscuous mode
│   ├── capture.h               # interfejs capture
│   ├── parser.c                # Ethernet→IP→TCP parser (reczny, od zera)
│   ├── parser.h                # struktury naglowkow + tcp_segment_t
│   ├── config_parser.c         # parser pliku konfiguracyjnego INI
│   ├── config_parser.h         # interfejs config_load/get/free
│   ├── attacker_profile.c      # profilowanie atakujacych IP
│   └── attacker_profile.h
│
├── modules/
│   ├── detector.h              # wspolny interfejs detector_t + alert_t
│   ├── detector.c              # helper (alert_level_str)
│   ├── hash_utils.h            # wspolne funkcje hashujace (header-only)
│   ├── syn_flood/              # detekcja SYN flood
│   ├── port_scan/              # detekcja skanowania portow
│   ├── fin_scan/               # detekcja FIN scan
│   ├── xmas_scan/              # detekcja XMAS scan
│   ├── ack_scan/               # detekcja ACK scan
│   ├── synack_flood/           # detekcja SYN-ACK flood (reflection)
│   ├── ack_flood/              # detekcja ACK flood
│   ├── rst_injection/          # detekcja RST injection
│   ├── fin_injection/          # detekcja FIN injection
│   ├── session_hijack/         # detekcja przejecia sesji TCP
│   └── sockstress/             # detekcja ataku sockstress
│
├── conf/
│   └── thresholds.conf         # progi detekcji (format INI)
│
├── Docker/
│   └── Dockerfile              # obraz produkcyjny (multi-stage build)
│
├── test/
│   ├── automated/              # testy automatyczne (pytest)
│   │   ├── conftest.py         # fixtures: budowanie, kontenery, tcpwatch runner
│   │   ├── requirements.txt    # zaleznosci Pythona (pytest)
│   │   ├── test_flood_detectors.py
│   │   └── test_scan_detectors.py
│   ├── manual/                 # testy reczne (skrypty atakow)
│   │   ├── start_containers.sh
│   │   └── attacks/            # skrypty generujace ataki (hping3, nmap, scapy)
│   │       ├── syn_flood.sh
│   │       ├── syn_scan.sh
│   │       ├── fin_scan.sh
│   │       ├── xmas_scan.sh
│   │       ├── ack_scan.sh
│   │       ├── ack_flood.sh
│   │       ├── synack_flood.sh
│   │       ├── rst_injection.sh
│   │       ├── fin_injection.sh
│   │       ├── sockstress.sh
│   │       └── session_hijack.sh
│   └── docker/                 # Docker dla srodowiska testowego
│       ├── Dockerfile          # obraz atakujacego (Kali Linux + narzedzia)
│       └── docker-compose.yml  # siec testowa (attacker + target)
│
├── logs/                       # (tworzony automatycznie)
│   ├── eno1.log                # logi alertow per interfejs
│   └── ip/
│       └── 10.0.0.5.profile    # profil atakujacego IP
│
├── Makefile
├── compile_commands.json
└── README.md
```

---

## 📊 Logi i profile atakujacych

### Log alertow — `logs/<interface>.log`

```
[2026-03-22 18:30:45] tcpwatch started on interface: eno1
[2026-03-22 18:30:47] [ALERT] [HIGH] [syn_flood] SYN flood detected: 420 SYN ...  src=10.0.0.5  dst=192.168.1.1:80
[2026-03-22 18:30:48] [ALERT] [MEDIUM] [port_scan] Port scan detected: 25 unique ports ...  src=10.0.0.5  dst=0.0.0.0:0
[2026-03-22 18:31:02] tcpwatch stopped cleanly
```

### Profil atakujacego — `logs/ip/<adres>.profile`

```
======================================================
  ATTACKER PROFILE: 10.0.0.5
======================================================

[IP Information]
  Address        : 10.0.0.5
  Classification : Private (10.0.0.0/8)

[OS Fingerprint]
  TTL observed   : 55
  TTL initial    : 64 (estimated)
  Hops estimated : 9
  Window size    : 29200
  OS guess       : Linux

[Timeline]
  First seen     : 2026-03-22 18:30:45
  Last seen      : 2026-03-22 18:31:02
  Duration       : 17 seconds
  Total packets  : 4820
  Total alerts   : 156
  Alert frequency: 9.18 alerts/sec

[Attack Types]
  syn_flood        : 120 alerts
  port_scan        : 36 alerts

[Targeted Services]
  port 80     HTTP              [Web]             hits: 84
  port 22     SSH               [Remote-access]   hits: 36
  port 3306   MySQL             [Database]        hits: 36

[Likely Attack Goal]
  Primary target category: Web
  Assessment: targeting web servers (HTTP/HTTPS)

[Attack Pattern Analysis]
  Pattern: Full reconnaissance — multiple methods and targets
  Intensity: High (>10 alerts/sec) — likely scripted attack
```

---

## 🧪 Testy penetracyjne

Katalog `test/` zawiera testy integracyjne w dwoch wariantach: **automatyczne**
(pytest) i **reczne** (skrypty bash). Oba korzystaja z izolowanego srodowiska
Docker do generowania prawdziwych atakow sieciowych.

### Wymagania

- **Docker** i **Docker Compose** zainstalowane na hoscie
- **Python 3** z `pytest` (`pip install -r test/automated/requirements.txt`)
- **sudo** bez hasla (tcpwatch wymaga `CAP_NET_RAW` do otwarcia raw socketa)
- Kompilator C (GCC) — testy automatycznie wykonuja `make` przed uruchomieniem

### Architektura testow

Testy korzystaja z dwoch kontenerow Docker polaczonych mostem sieciowym (`172.28.0.0/16`):

| Kontener | IP | Rola |
|----------|-----|------|
| `tcpwatch_attacker` | `172.28.0.10` | Kali Linux z nmap, hping3, scapy — generuje ataki |
| `tcpwatch_target` | `172.28.0.20` | Ubuntu — cel atakow |

tcpwatch dziala na hoscie i nasluchuje na interfejsie mostowym (`br-<id>`),
przechwytujac ruch miedzy kontenerami.

### Testy automatyczne (pytest)

```bash
# Zainstaluj pytest
pip install -r test/automated/requirements.txt

# Uruchom wszystkie testy
sudo pytest test/automated/ -v

# Tylko testy skanowania
sudo pytest test/automated/test_scan_detectors.py -v

# Tylko testy flood/injection
sudo pytest test/automated/test_flood_detectors.py -v

# Konkretny test
sudo pytest test/automated/test_scan_detectors.py::TestPortScan -v
```

### Testy reczne

```bash
# Uruchom kontenery testowe
cd test/manual && bash start_containers.sh

# Wykonaj atak reczne w kontenerze
docker exec tcpwatch_attacker bash /attacks/syn_flood.sh
```

### Co sie dzieje po uruchomieniu (pytest)

1. `pytest` automatycznie kompiluje tcpwatch (`make clean && make`)
2. Buduje i uruchamia kontenery Docker (`docker compose up -d`)
3. Dla kazdego testu:
   - Uruchamia tcpwatch na interfejsie mostowym
   - Wykonuje skrypt ataku w kontenerze atakujacego (np. `hping3`, `nmap`, `scapy`)
   - Czeka na przetworzenie ruchu
   - Zatrzymuje tcpwatch (`SIGINT`) i parsuje logi
   - Sprawdza, czy odpowiedni modul detekcji wygenerował alert
4. Po zakonczeniu testow konteneryzowane srodowisko jest niszczone (`docker compose down -v`)

### Dostepne testy

| Plik | Testowane moduly | Narzedzie ataku |
|------|------------------|-----------------|
| `test_scan_detectors.py` | port_scan, fin_scan, xmas_scan, ack_scan | nmap (`-sS`, `-sF`, `-sX`, `-sA`) |
| `test_flood_detectors.py` | syn_flood, ack_flood, synack_flood, rst_injection, fin_injection, sockstress, session_hijack | hping3, scapy |

### Skrypty atakow

Skrypty w `test/manual/attacks/` sa kopiowane do kontenera atakujacego i wykonywane
przez `docker exec`. Kazdy skrypt generuje okreslony wzorzec ruchu:

| Skrypt | Atak |
|--------|------|
| `syn_flood.sh` | SYN flood (hping3) |
| `syn_scan.sh` | SYN scan (nmap -sS) |
| `fin_scan.sh` | FIN scan (nmap -sF) |
| `xmas_scan.sh` | XMAS scan (nmap -sX) |
| `ack_scan.sh` | ACK scan (nmap -sA) |
| `ack_flood.sh` | ACK flood (hping3) |
| `synack_flood.sh` | SYN+ACK reflection (scapy) |
| `rst_injection.sh` | RST injection (scapy) |
| `fin_injection.sh` | FIN injection (scapy) |
| `sockstress.sh` | Sockstress zero-window (scapy) |
| `session_hijack.sh` | TTL/window/SEQ anomalie (scapy) |

### Rozwiazywanie problemow

- **"Bridge interface not found"** — Docker nie utworzyl jeszcze interfejsu mostowego. Sprawdz, czy kontenery dzialaja: `docker ps`
- **Brak alertow w logach** — sprawdz, czy tcpwatch ma uprawnienia (`sudo`). Sprawdz `logs/<interface>.log`
- **Timeout na kontenerach** — Docker moze potrzebowac wiecej czasu na pobranie obrazow. Uruchom recznie: `docker compose -f test/docker/docker-compose.yml up -d`
- **pytest nie znaleziony** — zainstaluj: `pip install -r test/automated/requirements.txt`

---

<p align="center">
  <strong>tcpwatch</strong> — educational IDS written from scratch in C99<br>
  No external libraries for protocol parsing. No magic. Just bytes.
</p>
