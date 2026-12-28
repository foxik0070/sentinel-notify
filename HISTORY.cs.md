# Historie změn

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
