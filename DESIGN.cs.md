# Návrh

English: [DESIGN.md](DESIGN.md)

## Rozhodnutí

- Vlastní služba místo ntfy nebo Firebase. Běží v odděleném kontejneru za proxy s HTTPS.
- Odesílá jen Sentinel, i z více instancí.
- Přísně jednosměrně, ze Sentinelu do telefonu. Zpět nejde nic: žádná akce, žádné potvrzení zprávy, žádná zpráva o tom, co
  člověk dělá.
- Jedna výjimka od 2026.12.004 na přání vlastníka: zdroj si smí přečíst počty a časy o svých telefonech (připojení, čekající,
  doručené, vypršelé, zpoždění), které vidí superadmin Sentinelu. Nic se podle nich neřídí, záložní cesta se kvůli nim nepoužije.
  Čísla po telefonech a hodinách se drží 8 dní.
- Jen Android.
- Jedna událost, jedno upozornění: hlavní cesta a záložní cesta, které si uživatel volí v Commanderu.

## Části

| Část | Má | Smí |
|---|---|---|
| Zdroj (jeden pro každý Sentinel) | klíč zdroje, veřejné klíče svých telefonů | odesílat svým telefonům, párovat a odpojovat je |
| Telefon | klíč telefonu a soukromý klíč, který ho nikdy neopustí | číst své zprávy a nechat je smazat |
| Správce | příkazový řádek kontejneru | zakládat a rušit klíče zdrojů; ze sítě to nejde |

Klíče jsou uložené jen jako otisky. Každá instance páruje telefon zvlášť, klíče dvou instancí se nikdy nemíchají.

## Párování

1. Přihlášený uživatel si v Commanderu vyžádá QR kód: adresa služby, jednorázový kód s platností několika minut a veřejný
   podpisový klíč zdroje.
2. Aplikace vytvoří pár klíčů, s jednorázovým kódem pošle veřejný klíč a dostane klíč telefonu.
3. Commander ukáže otisk telefonu a uživatel potvrdí, že je stejný jako na telefonu. Bez toho by služba mohla podstrčit
   vlastní klíč a zprávy číst.
4. Telefon se odpojí v Commanderu jedním kliknutím; jeho klíč a čekající zprávy se hned smažou.

## Zpráva

- Obsah zašifruje zdroj pro každý telefon (sealed box, X25519) a podepíše ho. Služba ho nemůže přečíst ani podvrhnout. Vidí
  zdroj, příjemce, čas a zaokrouhlenou velikost.
- Mimo šifrovanou část: číslo zprávy, platnost, spěchá ano/ne. Podle náhodného čísla události nahradí pozdější zpráva
  dřívější (vyřešený nález).
- Šifrování obstarají existující udržované knihovny (libsodium), nic vlastního.

## Doručení

- Aplikace drží jeden WebSocket a po obnovení spojení dočte, co zmeškala. Službě řekne, které zprávy už má, a ta je
  smaže; nepřečtená se smaže po vypršení platnosti.
- O zprávě se zdroj dozví jen to, jestli ji služba převzala (má ji na disku), nebo ne. Když ne, použije Commander záložní cestu
  uživatele (například e-mail).
- Každý zdroj posílá známku života. Když přestane, řekne telefonům sama služba, že tento Sentinel mlčí.
- Commander hlásí tuto službu, když neodpovídá.

## Meze

- Počet požadavků, velikost zprávy a délka fronty jsou omezené pro každý klíč i adresu; špatný klíč dostane odpověď pomalu a
  počítá se.
- Neběží pod rootem, zapisovat smí jen do svých dat, z kontejneru se nedostane do vnitřní sítě.
- Žádné webové rozhraní, žádná registrace, seznam telefonů vidí jen jejich zdroj.
- V logu nejsou klíče ani obsah.
- Zdroj má kvótu čekajících bajtů a počet zdrojů i spojení má strop, takže jeden nezabere disk ani paměť ostatním.
- Služba se dál nikam nepřipojuje: správce varuje `status --check` spuštěný strojem a metriky jsou jen na loopbacku.
- Automatická denní záloha neobsahuje čekající zprávy: po dnech nemají cenu a smazaná v ní nesmí přežívat.
- Odkud chodí klíč zdroje, se zaznamenává (poslední adresa, solené otisky sítí), aby se poznal únik; o telefonech nic takového.
- Kód prošel dvěma revizemi s útoky proti běžící instanci; co našly, je opravené a má test. Objednaný penetrační test
  neproběhl.

## Známé slabiny

- Když vypadne síť, ve které služba běží, nepřijde nic, ani z ostatních instancí. Proto je důležitá záložní cesta.
- Spotřeba baterie a doručování zatím nebyly dlouhodobě změřené na skutečném telefonu.
- Aplikace potřebuje trvalou ikonu v liště a výjimku z úspory baterie; některé telefony ji přesto ukončí.
- Služba zprávu nepřečte ani nepodvrhne, ale může ji zdržet, zahodit nebo změnit pořadí a nikdo to nepozná.
- Protože je cesta jednosměrná, Sentinel neví o vypnutém nebo ztraceném telefonu: zprávu, kterou služba převzala a telefon si ji
  nevyzvedl, záložní cestou nepošle. Na to, co vám nesmí uniknout, nespoléhejte jen na aplikaci.
