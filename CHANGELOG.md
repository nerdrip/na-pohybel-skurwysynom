# Zmiany w NPS

## 0.1.0 · w przygotowaniu

- Dodano agenta dla Linuksa, lokalne CLI i odtwarzanie kontraktu v1 z danych syntetycznych. Sprawa może otrzymać wyższą wagę po potwierdzeniu odbioru.
- Wprowadzono stan źródeł, trwałe kolejki, powiadomienia i projekcję dla administratora Plesk. Katalog rozróżnia wskazówki instalacji od aktywnego czytnika.
- Przygotowano osobne paczki do prób instalacji oraz mechanizm kontroli aktualizacji NPS.
- Dodano oddzielny Hub z mTLS, historią, kontrolą utraty kontaktu i testami offline. Opcjonalny analizator działa na jawne żądanie po zatwierdzeniu zakresu i kosztów.
- Dodano lokalny skan sekretów, zestawienie składników, skróty i rejestr pochodzenia artefaktów.
- Instalator odmawia przejęcia zwykłego konta o nazwie zarezerwowanej dla NPS. Odwołanie zgody na wcześniejsze miejsce dostawy blokuje przekazanie zaległych alarmów nowemu odbiorcy.
- Pakiety zawierają licencję Apache-2.0, a RPM i DEB także informacje o bibliotekach. GitHub Actions sprawdza powtarzalność kompilacji.

Wyniki testów i warunki wydania podaje [STATUS.md](STATUS.md). Przed rozpoczęciem prób przeczytaj [SECURITY.md](SECURITY.md).
