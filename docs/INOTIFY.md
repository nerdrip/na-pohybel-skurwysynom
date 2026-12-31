# Obserwacja zmian plików w Linuksie

Wykrywanie opiera się na porównaniu treści podczas kontrolowanego odczytu FIM. Powiadomienie [inotify](https://man7.org/linux/man-pages/man7/inotify.7.html) przyspiesza ten odczyt. Sam sygnał modyfikacji pliku nie ustala sprawcy ani zakresu zmiany.

## Zakres i uprawnienia

`Root.Watch` tworzy nieblokującą instancję dla list `protected` i `watchDirs` z kodu agenta. Obejmuje istniejące pliki regularne, wskazane katalogi oraz ich przodków. Przy obserwacji katalogu nadrzędnego liczą się nazwy przewidziane w konfiguracji. Pliki nieistniejące w momencie startu można wykryć po utworzeniu w obserwowanym katalogu. Zdarzenie nie może dodać ścieżki do listy ani dostarczyć ścieżki do otwarcia.

Otwarcie kolejnych składników odbywa się przez deskryptory z `O_NOFOLLOW`. Obserwacja używa wyłącznie dowiązania jądra `/proc/self/fd/N` do przypiętego obiektu. Wymagany jest odczyt w kontekście istniejącego konta usługi. Przy odmowie przez SELinux, brakujących ACL lub dowiązaniu na ścieżce czujnik zgłasza częściowe pokrycie. Nie zmieniaj globalnych limitów i praw systemu, by usunąć taki komunikat.

## Ciągłość

- `Changes` sprawdza gotowe dane, bez osobnej gorutyny i oczekiwania na następny zapis. Jedna runda odczytuje najwyżej cztery bufory po 16 KiB. Modyfikacja, zapis, zmiana atrybutów i wymiana obiektu powodują oznaczenie danych FIM do ponownego odczytu.
- Po podmianie, usunięciu lub utracie obserwowanego obiektu czujnik zakłada nowy komplet obserwacji. Dopiero wtedy zamyka poprzednią instancję. Po nieudanej inicjalizacji zestawu ponawia próbę przy następnym sprawdzeniu.
- Przepełnienie, odmontowanie, nieznany deskryptor, błąd formatu lub wyczerpanie budżetu oznaczają lukę i wymuszają odczyt. Licznik `lost` mierzy wykryte przerwy. Faktyczna liczba niezarejestrowanych operacji może być większa. Porównanie po wznowieniu pokazuje aktualny stan, bez odtwarzania stanów pośrednich.
- Kontrole okresowe są potrzebne również przy sprawnym czujniku. Jądro może scalać identyczne zdarzenia. Zapis przez mapowanie pamięci, zdalny system plików, zmiana punktu montowania albo szybka seria zapisu i przywrócenia danych mogą umknąć kontroli.

## Próby

```sh
go test -race -count=5 -run TestWatch ./internal/source
go test ./internal/source -run '^$' -fuzz FuzzWatchEvent -fuzztime 15s -parallel 2
```

Testy używają rzeczywistego interfejsu inotify wyłącznie wewnątrz katalogów tymczasowych z danymi fikcyjnymi. Obejmują utworzenie brakujących katalogów, wymianę pliku i katalogu, późniejsze zmiany nowego obiektu, odmowę śledzenia dowiązania oraz ponowne objęcie ścieżki obserwacją. Przepełnienie, odmontowanie i uszkodzone ramki zostały podstawione w parserze. Na jednorazowej VM sprawdź osobno uprawnienia docelowego UID, SELinux enforcing, rzeczywistą presję kolejki oraz zachowanie po restarcie i awarii bazy danych.
