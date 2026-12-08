# Napadi ponavljanjem i zaštita biometrijskog API-ja

## Projekt iz kolegija Biometrijski sustavi
* Izradili: * Ivan Cimerman i Laura Kronast

Studentski prototip za biometrijsku provjeru identiteta na temelju fotografije lica. Aplikacija uspoređuje četiri varijante lokalnog API-ja nad istim fotografijama iz skupa AT&T/ORL i pri istom pragu odluke. Mjeri koliko često sustav ispravno prihvaća korisnika, koliko traje prijava i kako pojedine varijante obrađuju ponovljene zahtjeve.

Praktični dio ovog projekta je prototip za biometrijsku provjeru identiteta na temelju fotografije lica. Aplikacija uspoređuje četiri varijante lokalnog API-ja nad istim fotografijama iz skupa AT&T/ORL i pri istom pragu odluke. Mjeri koliko često sustav ispravno prihvaća korisnika, koliko traje prijava i kako pojedine varijante obrađuju ponovljene zahtjeve.

| Varijanta | Obrada zahtjeva |
| --- | --- |
| API bez zaštite | Lokalni HTTP i provjera lica. |
| TLS + autentifikacija | TLS 1.3 s autentifikacijom poslužitelja i klijenta certifikatima. |
| Challenge–Response | Uz uzajamni TLS, klijent šalje jednokratni izazov koji je izdao poslužitelj. |
| Nonce + vremenska oznaka | Uz uzajamni TLS, klijent šalje vlastitu jednokratnu vrijednost i vrijeme nastanka zahtjeva. |

## Pokretanje

1. Instaliraj Python 3.14 s podrškom za Tkinter. Naredba `python -m tkinter` treba otvoriti probni prozor.
2. Preuzmi ZIP skupa AT&T/ORL i raspakiraj mape `s1` do `s40` u `datasets/att-orl/images/`. Prva fotografija treba biti na putanji `datasets/att-orl/images/s1/1.pgm`. Zasluge za fotografije pripadaju AT&T Laboratories Cambridge i Olivetti Research Laboratory. [Preuzmi ZIP](https://www.cl.cam.ac.uk/research/dtg/attarchive/pub/data/att_faces.zip) · [Službena stranica skupa AT&T/ORL](https://www.cl.cam.ac.uk/research/dtg/attarchive/facedatabase.html)
3. Iz korijenske mape pokreni sljedeće naredbe.

   ```powershell
   python -m pip install -r requirements.txt
   python -m python_code
   ```

Evaluacija se pokreće pri otvaranju aplikacije. U kartici **Provjera lica** odaberi `s11` kao traženi identitet i kao osobu na fotografiji, odaberi fotografiju `4` i klikni **Provjeri**. Pri kalibriranom pragu sve četiri varijante prihvaćaju uzorak. Zatim promijeni traženi identitet u `s12` i ponovi provjeru za primjer odbijanja.

U kartici **Zaštita zahtjeva** možeš pokrenuti demonstraciju jednokratnih vrijednosti. Kartica **Rezultati** prikazuje tablice, grafove i primjere pogrešaka. **Otvori CSV** otvara lokalnu datoteku `rezultati.csv`.

## Referentna mjerenja

Na testnom dijelu skupa ORL svaka varijanta prihvatila je 182 od 210 usporedbi fotografija iste osobe (86,67 %) i 9 od 210 usporedbi različitih osoba (4,29 %). Stopa lažnog odbijanja bila je 13,33 %. Tablica prikazuje latenciju prijave u jednom lokalnom mjerenju na sustavu Windows.

| Varijanta | Prosjek (ms) | Medijan (ms) | 95. percentil (ms) |
| --- | ---: | ---: | ---: |
| API bez zaštite | 6,364 | 3,632 | 23,242 |
| TLS + autentifikacija | 13,279 | 11,482 | 26,141 |
| Challenge–Response | 15,672 | 13,081 | 31,004 |
| Nonce + vremenska oznaka | 14,227 | 11,874 | 30,560 |

CSV sadrži 1.680 biometrijskih mjerenja i 390 provjera očekivanih odbijanja. Rezultati točnosti vrijede za korištene ORL uzorke i pravilo uparivanja. [Referentni CSV](code_docs/results/mjerenja.csv)

## Testovi

Nakon pripreme skupa ORL iz korijenske mape pokreni:

```powershell
python -m unittest python_code.test_prototype -v
```
