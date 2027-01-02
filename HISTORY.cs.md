# Historie změn

## 2027.01.002

### Zabezpečení

- Klíč zdroje může mít dobu platnosti (`source add --expires`, `source expires`); `status` varuje 14 dní předem.
- Druhý klíč zdroje s omezeným rozsahem (`source key`), například jen statistiky pro monitoring.
- Řádek v logu, když klíč zdroje přijde ze sítě (/24, /64), odkud ještě nepřišel; `source list` ukazuje odmítnutí
  z nepovolených adres; `source from JMÉNO` ukáže omezení a poslední adresu.
- Neúspěšná párování se počítají a logují zvlášť; párovací kód může platit kratší dobu a otevřené párování jde zrušit.
- Příklad nginx umí pustit požadavky zdrojů jen z adres Sentinelu.
- Pomalé párovací požadavky už nezablokují párování všem: jedna adresa drží nejvýš 2, tělo má 5 sekund a příklad pro
  Caddy ho načte dřív než služba (`request_buffers`).
- Ukázková pravidla firewallu pro kontejner pouštějí k proxy jen odpovědi (spojení z portu 5058 se dostalo na kterýkoli
  její port) a mají místo pro vnitřní prefix IPv6. Změnu si přeneste do svých pravidel.

### Odolnost

- Chybné nastavení nebo poškozená databáze končí kódem 78 a služba se nespouští dokola; databáze se při startu kontroluje.
- Denní záloha do `data_dir/backups` bez čekajících zpráv.
- Meze: zdroje (50), připojené telefony (400), čekající megabajty zdroje (200), vlastní meze zdroje.
- Na databázi drženou jiným procesem se počká a odpoví 429 místo 500; končící služba odpoví na nové požadavky 503 a telefonům
  řekne, jak dlouho počkat; plný disk řekne, kdy přijít znovu.

### Nové

- `status --json` a `--check` (návratový kód pro monitoring), `check-config --json`, metriky na loopbacku (`metrics_port`).
- `source pause` a `resume`; `device list --source`, `--pending`, `--json` a poslední spojení; `device remove --unseen 90d`.
- `restore` před dotazem ukáže zálohu proti současné databázi; `backup` připomene šifrování.
- `tools/pair-check` ověří instalaci zvenku.
- Dokumentace: auditní řádky, hlídání z jiného stroje, obnova po kompromitaci, soukromí majitelů telefonů.

### Poznámky

- Nová nastavení mají výchozí hodnoty; nic se měnit nemusí. Starší program databázi otevře, ale po návratu na něj neplatí
  doba platnosti, pozastavení, meze ani druhý klíč zdroje.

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
