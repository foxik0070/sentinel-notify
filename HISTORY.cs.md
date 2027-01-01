# Historie změn

## 2027.01.001

### Opravy

- Řádky služby jsou v deníku pod `sentinel-notify` (byly pod `python3`), takže `journalctl -t sentinel-notify` ukáže i párování
  a potvrzení.
- Jeden hlučný zdroj nebo zařízení už v logu nepotlačí řádky o ostatních.

## 2026.12.004

### Nové

- Statistiky pro zdroj o jeho telefonech (`GET /v1/stats`): připojení teď a naposledy, čekající, doručené, vypršelé a zahozené
  zprávy za 24 hodin a 7 dní, medián a nejhorší zpoždění, odmítnuté požadavky. Sentinel 2026.12.203 je ukazuje superadminovi.

### Změny

- Zdroj se nově dozví počty a časy o svých telefonech; dřív o nich nevěděl nic. Čísla po telefonech a hodinách se drží 8 dní,
  bez obsahu, klíčů, adres a historie zpráv (viz tabulka o soukromí v README).

## 2026.12.003

### Vylepšení

- `source rename` změní jméno zdroje; klíč i telefony zůstávají.
- `source list --json` pro monitoring a skripty.
- V terminálu jsou výpisy zarovnané a u poslední známky života je její stáří; výstup do roury zůstává oddělený tabulátory.
- `--version`.
- Úklid zapisuje do databáze, jen když něco vypršelo.

## 2026.12.002

### Zabezpečení

- Párování, potvrzení a odebrání telefonů i přidání, změna a zrušení zdrojů se zapisují do journalu (jen ID).
- Klíč zdroje lze svázat s adresami: `source add --from`, u existujícího zdroje `source from JMÉNO SÍŤ`.
- Příklad pro nginx omezuje souběžná spojení, počítá IPv6 klienta po /64, posílá HSTS, neprozrazuje verzi, dává pomalému
  požadavku méně času a přesměrovává port 80. Kvůli tomu ho zkopírujte znovu.
- Požadavky bez platného klíče držené najednou mají strop přes všechny adresy.
- Hlavička `Server` už neprozrazuje verze Pythonu a aiohttp.
- Veřejná adresa v `listen` se odmítne; `check-config` varuje před adresou, která vede mimo stroj bez proxy.
- Příklady pro stroj s proxy a hostitele kontejneru: omezení spojení v nftables, filtr pro fail2ban a pravidla, která
  zavírají cestu do vnitřní sítě.

### Změny

- Když na disku zbývá méně než 100 MB, nové zprávy se nepřijímají (zdroj je pošle znovu).
- Zdroj, který se do hodiny od přidání neozval, se ukazuje jako mlčící.

### Vylepšení

- Nové příkazy: `status`, `device list`, `device remove`, `source rotate` (nový klíč, telefony zůstanou), `backup` a
  `restore`.
- Spěchající zprávy se doručují před ostatními.
- `status` ukazuje součty bez identit: přijaté, zahozené plnou frontou, vypršelé, odmítnuté.
- Log říká, proč se požadavky odmítly: špatný klíč, limit adresy, nebo limit klíče (s jeho ID).
- Služba hlásí systemd, že je připravená, a když přestane odpovídat, restartuje se (`Type=notify`, watchdog).
- Databázi umí novější verze převést; lock závislostí pro Python 3.14; aiohttp je omezené na ověřenou řadu.
- `source revoke` se nejdřív zeptá; skripty musí přidat `--yes`.

### Opravy

- `/v1/health` selže, když do databáze nejde zapsat nebo je disk téměř plný.
- Zpráva, která nespěchá, už z plné fronty nevytlačí spěchající.

## 2026.12.001

První veřejné vydání.

### Změny

- Nosí upozornění ze Sentinel Commanderu do aplikace Sentinel App v telefonu, kterému stačí internet, bez VPN a bez služeb
  jiné firmy.
- Telefon se páruje QR kódem a porovnáním otisků. Každý Sentinel má vlastní klíč.
- Novější zpráva o stejném nálezu nahradí starší. Na telefon zprávy čekají až 7 dní.
- Telefon dostane i dny, kdy má jeho uživatel službu, podle rozpisu služeb v Commanderu.
- Když se některý Sentinel přestane hlásit, služba to jeho telefonům řekne.
- Balíčky pro Debian, Ubuntu, RHEL a odvozené.

### Zabezpečení

- Zprávy jsou zašifrované pro každý telefon a podepsané Sentinelem: služba je nemůže přečíst ani změnit.
- Přísně jednosměrně: z telefonu zpět do Sentinelu nejde nic.
- Omezení pro každý klíč i adresu, klíče uložené jen jako otisky, v logu žádné klíče ani obsah, neběží pod rootem.
