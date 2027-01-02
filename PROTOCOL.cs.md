# Protokol, verze 1

English: [PROTOCOL.md](PROTOCOL.md) (platí anglické znění)

Dohoda mezi službou, zdrojem (Sentinelem) a telefonem. Důvody jsou v [DESIGN.cs.md](DESIGN.cs.md).
Cesta je přísně jednosměrná: od zdroje k telefonu. Zdroj se nikdy nedozví, co člověk dělá, ani nic o jednotlivé zprávě
poté, co ji služba převzala. O svých telefonech se může zeptat jen na počty a časy (`GET /v1/stats`).
Všechny binární hodnoty jsou base64url bez výplně, všechny časy sekundy od roku 1970, všechna těla JSON v UTF-8.
Neznámá pole se přeskočí, neznámé `v` se odmítne.

## Klíče

| Klíč | Vytvoří | Zná |
|---|---|---|
| Klíč zdroje `src_<id>_<secret>` | správce služby | zdroj; služba má SHA-256 tajné části |
| Klíč telefonu `dev_<id>_<secret>` | služba při párování | telefon; služba má SHA-256 tajné části |
| Podpisový pár (Ed25519) | zdroj | soukromý: jen zdroj; veřejný: telefony, z QR kódu |
| Šifrovací pár (X25519) | telefon, pro každé párování jiný | soukromý: jen telefon; veřejný: zdroj |

Tajná část je 32 náhodných bajtů. Klíč se posílá jen v `Authorization: Bearer <klíč>`, nikdy v adrese, a porovnává se za
stále stejný čas.

## Párování

1. Zdroj zavolá `POST /v1/pairings` a dostane `{"pairing", "code", "expires"}`. Kód má 128 náhodných bitů, funguje jednou a
   nejvýš 10 minut (`expires` říká dokdy). Zdroj ukáže QR kód:
   `sentinel-notify:1?u=<https adresa služby>&c=<kód>&k=<veřejný podpisový klíč>&n=<jméno instance>`
2. Telefon zavolá `POST /v1/pair` s `{"code", "public_key", "name"}` a dostane `{"device", "key"}`. Telefon *čeká na
   potvrzení*: může se připojit, ale nic mu nejde poslat.
3. Telefon a Commander ukážou stejný otisk: SHA-256 z `"sentinel-notify-fp-v1" || veřejný podpisový klíč || veřejný šifrovací
   klíč`, prvních 10 bajtů jako pět skupin po čtyřech šestnáctkových číslicích. Veřejný šifrovací klíč vezme zdroj
   z `GET /v1/devices`.
4. Uživatel potvrdí, že jsou stejné. Zdroj **si uloží veřejný šifrovací klíč, který ukázal**, a zavolá
   `POST /v1/devices/<id>/confirm`. Od té chvíle používá jen uložený klíč, ať služba odpoví cokoli.

Nepotvrzený telefon se po 30 minutách smaže. Zdroj má nejvýš 5 otevřených párování a 50 telefonů.

## Zpráva

Zdroj posílá `{"device", "head", "box"}`.

- `head` je **řetězec**, ve kterém je JSON: `{"v":1,"id","dev","iat","exp","urgent","event"}`. `id` a `event` je 32
  šestnáctkových číslic. Službě nic neříkají: jsou náhodné, nebo
  vytvořené podpisovým klíčem zdroje. `dev` je telefon. `exp` je nejvýš 7 dní po `iat`. Podepisuje se přesně tento řetězec, nikdo ho
  neskládá znovu.
- `text` je obsah v JSON (níže), doplněný pomocí `sodium_pad` na násobek 1024 bajtů.
- `sig` = podpis Ed25519 zdroje pro `"sentinel-notify-msg-v1" || veřejný šifrovací klíč || SHA-256(head) || text`.
- `box` = `crypto_box_seal(sig || text, veřejný šifrovací klíč)`, před base64 nejvýš 16 KiB.

Telefon `box` otevře, ověří podpis klíčem z QR kódu nad **svým vlastním** veřejným klíčem a nad `head` tak, jak přišel,
zkontroluje `v`, `dev` a `exp` a odmítne `id`, které už viděl (pamatuje si je do `exp`). Zpráva, která některou kontrolou
neprojde, se neukáže; telefon ji započítá a počet ukáže v nastavení.

Obsah: `{"v":1,"kind","title","text","severity","host","key","at"}`

| Pole | Význam |
|---|---|
| `kind` | `finding`, `resolved`, `digest`, `report`, `test` |
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `host`, `key` | stroj a klíč nálezu, pro odkaz uvnitř aplikace; mohou být prázdné |
| `at` | kdy se to stalo |

Zpráva se stejným `event` nahradí dřívější: ve frontě služby i mezi upozorněními v telefonu. Která je novější, rozhoduje
`iat`; když je stejné, vyhraje ta, která přišla později.

### Zprávy o službě (pohotovosti)

Nepovinné pole `what` říká, že zpráva je víc než text. Telefon, který jeho hodnotu nezná, zachází se zprávou, jako by tam pole
nebylo, a zprávu bez `title` a `text` neukáže.

`"what": "duty"`: dny, kdy má člověk službu. Bez `kind`, `title` a `text`; **telefon nic neukáže.**

`{"v":1,"at","what":"duty","event":"duty","severity":"info","days":[{"from","to","level"}],"until"}`

| Pole | Význam |
|---|---|
| `days` | služby tohoto člověka v tomto měsíci, a když je naplánovaný, i v příštím. `from` a `to` jsou ISO 8601 s posunem, `to` už do služby nepatří a může být na další den. `level` je `L1` nebo `L2`. Prázdný seznam = žádná služba |
| `until` | poslední den, který seznam pokrývá, `2027-01-31` |

- Nahradí všechno, co telefon o službách tohoto zdroje věděl. `head.event` je pro každou takovou zprávu jednoho člověka stejný,
  takže se čekající starší zpráva nahradí; `iat` s každou zprávou roste a starší se odmítne jako u každé události.
- Posílá se při změně dnů, novému telefonu a nejpozději po 6 dnech znovu, protože zpráva čeká nejvýš 7 dní.
- Během služby L2 telefon zvoní na kritické zprávy tohoto zdroje bez ohledu na vlastní rozvrh.

`"what": "duty_start"`: kritické nálezy, které jsou otevřené na začátku služby. Nejvýš jedna zpráva pro člověka a den.

`{"v":1,"at","what":"duty_start","kind":"digest","title","text","severity":"critical","host":"","key":""}`

- Telefon na ni zvoní jako na kritický nález, ne jako na běžný `digest`.
- Vlastní souhrn na začátku aktivní doby vynechá, když ten začátek připadne na 15 minut před začátkem služby nebo po něm, aby
  zvonil jen jeden z nich. Platí ten, který přijde první; druhý se ukáže bez zvuku.
- Když není otevřené nic kritického, nepřijde. Telefon na ni proto nesmí čekat: svůj souhrn naplánuje jako obvykle a zruší
  ho, až zpráva dorazí.
- Telefon, který zná jen `kind`, ukáže běžný souhrn.

## Požadavky zdroje

| Požadavek | Co dělá |
|---|---|
| `POST /v1/pairings` | otevře párování |
| `DELETE /v1/pairings/<id>` | zruší otevřené párování zdroje, jeho kód přestane platit (od 2027.01.002) |
| `GET /v1/devices` | jeho telefony: jen to, co potřebuje párování: `id, name, public_key, state (pending/active), pairing`; `pairing` je id z `POST /v1/pairings`, ze kterého telefon vznikl |
| `POST /v1/devices/<id>/confirm` | potvrdí telefon |
| `DELETE /v1/devices/<id>` | smaže telefon, jeho klíč a zprávy a zavře jeho spojení |
| `POST /v1/messages` `{"messages": [...]}` | nejvýš 50; odpoví `{"results": [{"id", "ok", "error"}]}` ve stejném pořadí, viz níže |
| `POST /v1/alive` `{"next": sekundy}` | známka života; zdroj mlčí, když se další opozdí o víc než polovinu |
| `GET /v1/stats` | počty a časy jeho aktivních telefonů, viz níže (od 2026.12.004; starší služba odpoví 404) |

### Statistiky

```
{"now", "kept_days": 8,
 "phones": [{"id", "connected", "seen", "waiting", "day": W, "week": W}],
 "total": {"connected", "waiting", "day": W, "week": W},
 "hours": [[začátek hodiny, doručeno, nedoručeno]]}
W = {"delivered", "expired", "dropped", "refused", "median", "worst"}
```

`seen` je, kdy byl telefon naposledy připojený nebo četl zprávy, `null`, když nikdy. `day` pokrývá posledních 24 hodinových
období a `week` posledních 168 včetně běžícího; `hours` obsahuje jen hodiny týdne, ve kterých něco je. Zpoždění jsou sekundy od
převzetí zprávy po její potvrzení; `median` je horní mez třídy, pod kterou se vešla polovina doručení (1, 2, 5, 10, 30, 60, 120,
300, 600, 1800, 3600, 21600, 86400, 604800), nikdy víc než `worst`; obojí je `null` bez doručení. `total` počítá i požadavky
odmítnuté klíči samotného zdroje.

### Co znamená odpověď na zprávu

- `ok: true`: služba zprávu **převzala**. Před odpovědí ji zapsala na disk, takže přežije restart i výpadek proudu. Neznamená
  to, že ji má telefon, a zdroj se o této zprávě od nikoho nic nedozví.
- Také `ok: true`, ale nic nového se neuloží: stejné `id` ještě čeká, nebo čeká novější zpráva stejné události.
- `ok: false`: nepřevzala. `error` je `bad_request` (chybná nebo už neplatná), `not_found` (není to telefon tohoto zdroje),
  `conflict` (telefon ještě nebyl potvrzen), `too_large` nebo `full` (čekající zprávy zdroje zabraly všechno místo, které
  má; od 2027.01.002).
- Jiná odpověď než 200 nebo žádná: nic nepovažovat za převzaté a poslat znovu se stejným `id`. Opakovat je vždy bezpečné:
  telefon každé `id` ukáže jen jednou.
- **Plnou frontu zdroj nepozná.** Odpověď je jako vždy `ok: true`. Služba nejdřív smaže nejstarší čekající zprávu, která
  nespěchá. Když spěchají všechny, nová spěchající nahradí nejstarší z nich a nová, která nespěchá, se neuloží.
- Zpráva, kterou si nikdo nevyzvedl, se po vypršení platnosti smaže. Zdroj se to nedozví.

## Požadavky telefonu

| Požadavek | Co dělá |
|---|---|
| `GET /v1/ws` (WebSocket) | pošle všechny čekající zprávy, potom nové; spěchající dřív, jinak v pořadí, jak přišly |
| `GET /v1/messages` | všechny čekající zprávy, `{"messages": [{"head", "box"}]}`, bez trvalého spojení, ve stejném pořadí |
| `POST /v1/ack` `{"id"}` | „mám ji“; odpoví `{"ok": true}`, i když už zpráva nečeká |
| `GET /v1/device` | `state`, jméno telefonu, stav zdroje |
| `DELETE /v1/device` | telefon se odpojí sám |

Rámce od služby: `{"t":"msg","head","box"}`, `{"t":"state","device":"pending|active","source":"ok|silent","since"}`.
Rámec od telefonu: `{"t":"ack","id"}` („mám ji“); služba zprávu smaže a jen ji započítá. Služba každé 4 minuty pošle WebSocket ping a spojení,
které neodpoví, zavře. Telefon má jedno spojení: nové zavře staré (kód 4000). Kód 4001 znamená, že telefon už neexistuje:
aplikace párování smaže. Když služba končí, zavře spojení kódem 1001 s důvodem `retry=<sekundy>` (5 až 60): telefon má tak
dlouho počkat, než se připojí znovu.

Zdroj může mít od správce druhý klíč s omezeným rozsahem; požadavek mimo rozsah dostane `unauthorized`.

Stav zdroje říká služba, ne zdroj: telefon to tak i napíše.

## Pravidla pro telefon

- **401 při připojení:** přestat, požádat o nové spárování a párování do rozhodnutí uživatele ponechat. Smaže ho jen kód ukončení 4001.
- **Znovu doručená zpráva, která už byla přijatá:** nezobrazí se, jen se znovu potvrdí (první odpověď ke službě nedošla nebo zdroj zprávu zopakoval).
- **Zpráva, která neprojde kontrolou:** nikdy se nepotvrzuje a pro každé `id` se počítá jednou; chodí znovu, dokud nevyprší.
- **Starší zpráva stejné události** (menší `iat`): potvrdí se, ale novější nenahradí.
- **Kód ukončení 4000:** počkat aspoň 5 minut nebo do otevření aplikace, jinak by se dvě kopie navzájem odpojovaly.

## Odpovědi a meze

Chyby: `{"error": "<slovo>"}` s kódem 400 `bad_request`, 401 `unauthorized`, 404 `not_found`, 409 `conflict`, 413 `too_large`,
429 `slow_down` (s `Retry-After`; také když správce zdroj pozastavil, když už nesmí být připojen další telefon nebo databázi
drží jiný proces), 503 `unavailable` (s `Retry-After`: služba končí, z požadavku se neprovedlo nic). Cizí telefon je `not_found`, stejně jako ten, který neexistuje.
500 `internal` je chyba služby (například plný disk): z požadavku se neprovedlo nic.

| Mez | Hodnota |
|---|---|
| Tělo | 2 MiB pro `/v1/messages`, jinde 8 KiB |
| Zprávy čekající na telefon | 500; první se zahodí nejstarší, která nespěchá |
| Čtení | `GET /v1/messages` nejvýš 2 minuty a pro telefon 2 zároveň |
| Spojení | ping, pong a zbytečné rámce telefonu se počítají jako požadavky jeho klíče; nad mez se spojení zavře (kód 1008), stejně jako když telefon pošle za minutu víc než 1 MiB |
| `head` | 1024 bajtů |
| Požadavky | 120 za minutu pro klíč, 10 za minutu pro adresu bez platného klíče, 60 za minutu pro adresu na `GET /v1/health` |
| Komprimované požadavky | odmítají se: požadavek s `Content-Encoding` dostane 400 `bad_request` |

`GET /v1/health` odpoví `{"ok": true}` a nic jiného, nebo 500 `internal`, když do databáze nejde zapsat nebo je disk téměř
plný (zjišťuje se nejvýš jednou za 10 sekund). Při méně než 100 MB volného místa tak odpoví i `POST /v1/messages`; čtení
a potvrzování fungují dál.

Zdroj, který do hodiny od přidání (a od startu služby) neposlal žádnou známku života, je `silent`. Na 429 `slow_down` se
odpovídá i tehdy, když se najednou drží příliš mnoho požadavků bez platného klíče.
