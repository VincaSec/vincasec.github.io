---
title: "Napredni ClickFix wallet drainer na sajtu škole - analiza i dekripcija malvera"
date: 2026-11-14 00:00:00 +0100
categories: [infostealer]
tags: [infostealer, deobfuscation]

image:
  path: /assets/2026/clickfix/rs33.png
  alt: "ClickFix malware analysis"

description: "Detaljna analiza malvera iz ClickFix kampanje otkrivene na kompromitovanom sajtu politehničke škole u Srbiji, koja otkriva sopstveni enkriptovani JavaScript loader, wallet drainer funkcionalnost i lažnu Cloudflare CAPTCHA proveru."

---

## Sažetak
Kompromitovan je sajt politehničke škole u Srbiji i na njemu je otkriven JavaScript fajl koji sprovodi ClickFix napad. To je tehnika u kojoj se žrtvi prikazuje lažna CAPTCHA provera koja u clipboard ubacuje PowerShell komandu, a žrtva je zatim sama izvršava. Kada žrtva pokrene komandu, malver se u pozadini povezuje sa C2 serverom, sa njega preuzima infostealer i pokreće ga na mašini žrtve. Kada se aktivira, infostealer prikuplja i krade osetljive podatke iz web pregledača, uključujući podatke o kriptovalutama, NFT-ove, sačuvane lozinke i informacije o aktivnim korisničkim sesijama.

## Uvod
Na sajt politehničke škole u Srbiji naišao sam preko servisa [whiteintel.io](https://whiteintel.io), platforme za praćenje procurelih podataka i, između ostalog, otkrivanje indikatora kompromitacije (IOC). Kompromitovani sajt se koristi za distribuciju malvera tipa infostealer, čija je svrha krađa osetljivih podataka iz web pregledača, uključujući sačuvane lozinke, podatke o kripto novčanicima, NFT-ove i informacije o aktivnim korisničkim sesijama.

Da bih proverio da li servis [Sucuri SiteCheck](https://sitecheck.sucuri.net/) može da otkrije maliciozni sadržaj, skenirao sam sajt. Servis je pronašao malver na određenoj putanji na sajtu. Odlučio sam da tu putanju dodatno istražim, a tamo me je dočekala lažna CAPTCHA provera.

![Sucuri](/assets/2026/clickfix/sucuri.png)
[sitecheck.sucuri.net](https://sitecheck.sucuri.net/)

![clickfix](/assets/2026/clickfix/rs33.png)

Zanimalo me je kako ceo proces funkcioniše, pa sam odlučio da detaljnije istražim napad i pokušam da identifikujem maliciozne skripte koje se učitavaju kada se pristupi sajtu.

Lažna CAPTCHA traži od korisnika da kopira sadržaj u clipboard, a zatim da ga nalepi u Windows Run dijalog i izvrši. Tako korisnik nesvesno pokreće PowerShell komandu koja započinje infekciju računara infostealer malverom, čiji je cilj krađa sačuvanih podataka iz web pregledača.

Prema servisu [urlscan.io](https://urlscan.io/), odmah nakon otvaranja sajta škole uočena je komunikacija sa nepoznatim i potencijalno sumnjivim domenom.

[https://urlscan.io/result/01a15c72-e06b-7471-b3af-6ef8b877081c](https://urlscan.io/result/01a15c72-e06b-7471-b3af-6ef8b877081c/)

![clickfix](/assets/2026/clickfix/rs2.png)

Pored otkrivanja putanje malicioznog sadržaja, servis mi je prikazao i izvorni kod JavaScript fajla. Primetio sam da je JavaScript jako maskiran, pa njegovo ponašanje nije moglo da se protumači običnim pregledom izvornog koda. Da bih lakše razumeo njegovu strukturu i funkcionalnost, u analizi sam kao pomoć koristio DeepSeek AI.

![clickfix](/assets/2026/clickfix/rs5.png)

Utvrđeno je da skripta koristi `String.fromCharCode()` unutar petlje, što je ukazivalo na upotrebu XOR operacije za dekodiranje sadržaja. Zatim su sledili `atob()` za Base64 dekodiranje, još jedan XOR sloj i na kraju `new Function()` za dinamičko izvršavanje rekonstruisanog koda.

Dodatni problem su predstavljali ključevi `_22fac` i `_d00fc`, čija svrha i vrednosti u tom trenutku nisu bile poznate, što je otežavalo potpuno razumevanje mehanizma dekodiranja.

Pokušao sam da preuzmem sadržaj sajta komandom wget, ali bez uspeha. Zato sam odlučio da uz pomoć DeepSeek-a napišem sopstvenu Python skriptu, [capture_js.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/capture_js.py), koja koristi Playwright.

Cilj je bio da pomoću Playwright-a otvorim sajt u Chrome pregledaču i presretnem svaki JavaScript odgovor koji se učita tokom pregledanja stranice. Želeo sam da prikupim originalne JavaScript resurse i sačuvam ih za dalju analizu.

---
## Playwright skripta

Skripta je otvorila sajt u headless Chrome pregledaču, presrela svaki HTTP odgovor čiji je content-type bio JavaScript, sačuvala eksterne `.js` fajlove i inline `<script>` blokove, a zatim svaki sačuvani fajl skenirala na 17 obrazaca potencijalno malicioznog koda, grupisanih na sledeći način:
```python
SUSPICIOUS_PATTERNS = [
    (r"atob\s*\(",                         "base64 decode (atob)"),
    (r"String\.fromCharCode\s*\(",         "fromCharCode"),
    (r"eval\s*\(",                         "eval()"),
    (r"unescape\s*\(",                     "unescape()"),
    (r"\\\\x[0-9a-f]{2}",                  "hex escape (\\xNN)"),
    (r"new\s+Function\s*\(",               "new Function()"),
    (r"\[\s*\]\s*\[\s*['\"]filter['\"]\s*\]", "filter.constructor trick"),
    (r"document\.write\s*\(",              "document.write"),
    (r"window\.location\s*=",              "location redirect"),
    (r"[A-Za-z0-9+/]{300,}={0,2}",         "long base64 blob"),
    (r"coin(hive|imp|miner)",              "cryptominer keyword"),
    (r"__cf_chl|sucuri|404javascript",     "scanner marker"),
    (r"XMLHttpRequest|fetch\s*\(",         "network request"),
    (r"document\.cookie",                  "cookie access"),
    (r"localStorage|sessionStorage",       "storage access"),
    (r"\\x[0-9a-fA-F]{2}",                 "raw \\xNN escape"),
    (r"\\u[0-9a-fA-F]{4}",                 "raw \\uNNNN escape"),
]
```
Kada je analiza završena, skripta je napravila izveštaj sa pronađenim sumnjivim fajlovima. U folderu js_capture/ pronađen je fajl `028_758e36ad_api.js`, preuzet sa URL-a:

```bash
https://interseq(.)at/ae8ouxb9gx/api?_v=29890845
```


Analiza domena na [VirusTotal](https://www.virustotal.com/gui/domain/interseq.at/detection)

## Analiza obfuskacije
Pokušao sam da dekriptujem JS fajl `028_758e36ad_api.js` na nekoliko različitih načina, ali sam uglavnom dobijao nečitljiv binarni sadržaj.

![clickfix](/assets/2026/clickfix/file.png)

### Base64 dekodiranje

`Base64` je način da se binarni podaci predstave kao tekst (slova i brojevi), pa je skripta [decode.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decode.py) prvo pokušala da ga dekodira. Skripta prolazi kroz ceo JavaScript fajl, pronalazi sve stringove duže od `100` karaktera koji liče na `base64`, pokušava da ih dekodira i za svaki rezultat čuva poseban `.txt` fajl sa prvih `200` karaktera. U fajlu je pronađeno pet velikih `base64` stringova, takozvanih `blobs`. U ovom kontekstu `blob` je naziv za jedan veliki, neprekinuti `base64` string koji sadrži enkriptovani deo payload-a; malver često deli payload na više `blobs` delova da bi ga sakrio i otežao analizu. Kada je skripta dekodirala svih pet, dobio sam nečitljiv binarni sadržaj.

![clickfix](/assets/2026/clickfix/base64.png)

### XOR brute-force

`XOR` je jednostavna operacija koja menja bajtove pomoću ključa. Ako znaš ispravan ključ, možeš da vratiš originalni čitljivi tekst. U kodu sam identifikovao sledeće moguće ključeve: `[4, 19, 31, 35]`. Međutim, nijedan od njih nije dao smislen rezultat, što je pokazalo da ovo nije uobičajena jednobajtna `XOR` implementacija.

![clickfix](/assets/2026/clickfix/xor.png)

**Skripta:** [xor.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/xor.py)

**Članak:** [SANS – Tools for Examining XOR Obfuscation for Malware Analysis](https://www.sans.org/blog/tools-for-examining-xor-obfuscation-for-malware-analysis)

### RC4 brute-force

`RC4` je starija stream šifra koja koristi relativno kratak ključ, obično jednu reč ili nekoliko bajtova. Testirao sam `57` mogućih ključeva pronađenih u kodu, ali nijedan nije dao uspešan rezultat. To je pokazalo da payload ne koristi standardnu `RC4` implementaciju.

![clickfix](/assets/2026/clickfix/rc4.png)

**Skripta:** [rc4.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/rc4.py)

**Članak:** [Bugtraq – RC4](https://seclists.org/bugtraq/1995/Mar/156)

### Analiza entropije

`Entropy` (entropija) meri koliko su podaci nasumični. Što je vrednost entropije veća, veća je verovatnoća da su podaci enkriptovani ili kompresovani. Najveća moguća vrednost je `8.0`. Moja analiza je dala vrednost entropije `7.995`, što je skoro maksimum. Međutim, udeo čitljivih karaktera od `38%` bio je previsok za ono što bih očekivao od čiste `AES` enkripcije (oko `12%`). Zato sam posumnjao da su podaci možda dvaput `Base64` enkodirani.

![clickfix](/assets/2026/clickfix/entropy.png)

Skripta: [entropy.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/entropy.py)

**Članak:** [Crypto Stack Exchange – Entropy](https://crypto.stackexchange.com/revisions/786b163c-3fdc-4a45-a2fd-74eb660e512f/view-source)

### Dupli Base64

`Double Base64` znači da su podaci dvaput enkodirani pomoću `Base64`. Prvi pokušaj dekodiranja trebalo bi da otkrije još jedan `Base64` enkodiran string, koji zatim može ponovo da se dekodira. Međutim, alat je vratio sledeću grešku:

`Only base64 data is allowed`

To je pokazalo da drugi sloj nisu ispravni `Base64` podaci.

![clickfix](/assets/2026/clickfix/double64.png)

Skripta: [double_b64.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/double_b64.py)

### Hex-XOR dekoder

Kod je sadržao brojne male obfuskovane stringove u sledećem formatu:

`(function(){var sXXXX=KEY,h="HEX",...})()`

Ovi stringovi su sadržali heksadecimalne podatke transformisane pomoću jednog numeričkog `XOR` ključa.

Pomoću skripte `hex.py`, koja traži ove obrasce i izdvaja enkodirane stringove, dobio sam `39` čitljivih stringova.

Među dekodiranim rezultatima bili su Ethereum adresa i nekoliko zanimljivih ključnih reči:

- `setApprovalForAll`
- `signTypedData`
- `seaport`
- `permitTypehash`

Ovo je bio prvi jak znak da JavaScript sadrži wallet-drainer funkcionalnost, iako još uvek nisam imao pojma šta se krije u enkriptovanim blob-ovima.

**Skripta:** [hex.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/hex.py)

**Članak:** [Microsoft Learn – How AMSI Helps](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps)

![clickfix](/assets/2026/clickfix/hex.png)

---

## Pronalaženje algoritma za enkripciju

Skripta `decode.py` je pokazala da su blob-ovi enkriptovani; sledeći korak je bio da otkrijem koji algoritam je korišćen. Analizom koda fajla `028_758e36ad_api.js` primetio sam zanimljiv deo na samom dnu, za koji se ispostavilo da je implementacija algoritma za enkripciju.

![clickfix](/assets/2026/clickfix/algoritam.png)

```js
(function(_935b8481) {
    var _6a355c0c = ["<BLOB>", ...],           // 5 blobs
        _c8e56d7a = [2, 3, 0, 1, 4],           // merge order
        ...
    var _d70d874f = [(248^35), (264/6), ...],  // 16-byte key
        _512d1c1b = _3005c75d.slice(0, 8),     // first 8 = IV
        _63ed71e3 = _3005c75d.slice(8);        // remainder = encrypted
    for (...) {
        // custom stream cipher
        _80c97777 = i*69 + e + ((cb<<1)&255) + ivb;
        ...
    }
})(globalThis);
```

Iz ovog koda se vidi nekoliko ključnih stvari:

- Pet blob-ova se spaja redosledom `[2, 3, 0, 1, 4]`, a ne redom, što je dodatna obfuskacija.
- `16-byte` ključ je sakriven kroz aritmetičke izraze kao što su `(248^35)`, `(264/6)`, `0x8d`, gde se svaki bajt ključa izračunava umesto da bude direktno napisan.
- Prvih `8 bytes` spojenog stringa su `IV` (inicijalizacioni vektor), a ostatak je enkriptovani payload.
- Petlja koristi `i*69`, rotaciju, `+167` i `XOR` sa ključem, što znači da je u pitanju sopstvena stream šifra — nije `AES`, nije `RC4`, nije `ChaCha20`.

Problem je bio što na prvi pogled nije bilo jasno kako se računaju izrazi kao što je `(248^35)`, da li je to `XOR`, deljenje ili nešto drugo, ali sam proverio da su svi izrazi konstante i da mogu ručno da se izračunaju.

```python
key = [
    (248 ^ 35),   # 219
    (264 // 6),   # 44
    0x8d,         # 141
    (1424 // 8),  # 178
    (245 // 5),   # 49
    (436 // 4),   # 109
    0x4,          # 4
    (840 // 4),   # 210
    (636 // 6),   # 106
    (98 ^ 19),    # 113
    (61 ^ 4),     # 57
    (2178 // 9),  # 242
    (169 ^ 31),   # 150
    0x3a,         # 58
    (107 - 65),   # 42
    0xf1          # 241
]
```

Dakle, ključ je `[219, 44, 141, 178, 49, 109, 4, 210, 106, 113, 57, 242, 150, 58, 42, 241]`.

![clickfix](/assets/2026/clickfix/key.png)

Srce algoritma - sopstvena stream šifra

Petlja generiše tok ključa bajt po bajt i primenjuje XOR sa enkriptovanim podacima.

---

## Dekripcija malver loader-a

Originalni fajl `028_758e36ad_api.js` je zapravo malver loader čiji je zadatak da dekriptuje pet `Base64` blob-ova iz promenljive `_6a355c0c` i izvrši dobijeni payload. Pomoću skripte `decrypt_final.py` dekriptor pronalazi svih pet blob-ova, spaja ih određenim redosledom `[2, 3, 0, 1, 4]`, zatim radi `Base64` dekodiranje, uzima prvih osam bajtova kao `IV`, primenjuje algoritam sopstvene stream šifre sa `16-byte` ključem i na kraju čuva dekriptovani sadržaj.

**Skripta:** [decrypt_final.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decrypt_final.py)

![clickfix](/assets/2026/clickfix/decrypt.png)

**Članak:** [Wikipedia – Initialization Vector](https://en.wikipedia.org/wiki/Initialization_vector)

**Članak:** [Crypto StackExchange – Key vs IV vs Nonce](https://crypto.stackexchange.com/questions/3965/what-is-the-main-difference-between-a-key-an-iv-and-a-nonce)

---

## Šta smo pronašli u dekriptovanom payload-u

![clickfix](/assets/2026/clickfix/suprise.png)

### "Anti-drainer" zaštita

Maliciozni JS fajl je podeljen na dva bloka:

- **"Anti-drainer"** - prepoznaje i uklanja maliciozne elemente pre nego što se izvrše i otkriva wallet drainer-e konkurentskog malvera, kako bi sprečio da budu ubačeni u sajt.

- **Malver loader** - spaja pet enkriptovanih `Base64` blob-ova, dekriptuje ih sopstvenom stream šifrom i izvršava dobijeni payload preko `Function()` konstruktora, čime na stranici pokreće lažnu CAPTCHA proveru koja navodi žrtvu da kopira PowerShell komandu i sama izvrši infekciju.

![clickfix](/assets/2026/clickfix/anti.png)

Prepoznavanje wallet drainer-a:

![clickfix](/assets/2026/clickfix/wallet.png)

Uklanjanje elemenata

`cut(n)` uklanja `<script>`, briše njegov sadržaj, menja tip u `text/blocked` i uklanja ga iz DOM-a. `cutIframe(n)` radi isto za `<iframe>`.

![clickfix](/assets/2026/clickfix/elements.png)

Presretanje insertBefore i MutationObserver

Presreće svako ubacivanje `<script>` i `<iframe>` elemenata u DOM. Ako je element maliciozan, ne ubacuje ga (`return n`) ili ga uklanja (`cut(n)`).

![clickfix](/assets/2026/clickfix/capture.png)

![clickfix](/assets/2026/clickfix/capture1.png)

U enkriptovanom JS fajlu postoje delovi koda koji nisu enkriptovani.

Blok `blockEthBody` blokira Ethereum transakcije koje sadrže metode kao što su `eth_call`, `setApprovalForAll` ili `signTypedData`, uključujući Ethereum adresu, a čija adresa nije napadačeva. Moja pretpostavka je da je napadač to namerno napravio kako bi zaštitio svoju ETH adresu i istovremeno blokirao konkurenciju.

- `eth_call` - pozivanje funkcije pametnog ugovora.
- `setApprovalForAll` - davanje dozvole za trošenje svih NFT-ova.
- `signTypedData` - potpisivanje transakcije.


- [ERC-6464](https://ercs.ethereum.org/ERCS/erc-6464)
- [PhishDestroy – Crypto Drainer Anatomy](https://phishdestroy.io/crypto-drainer-anatomy)
- [OneKey – ETH Provider](https://developer.onekey.so/en/connect-to-software/provider/eth/reference/)


![clickfix](/assets/2026/clickfix/smart.png)

Uzima heksadecimalni string, na svaki bajt primenjuje XOR sa ključem `16` i vraća dekodiranu Ethereum adresu:
`0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2`

![clickfix](/assets/2026/clickfix/eth.png)

![clickfix](/assets/2026/clickfix/eth1.png)

**Ethereum adresa:** [Etherscan](https://etherscan.io/address/0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2)

U vreme moje istrage nije imala nijednu transakciju niti stanje na računu.

Funkcija `strip(html)` uklanja maliciozne `<script>` i `<iframe>` elemente iz HTML stringa pre nego što se ubace preko `innerHTML` ili `document.write`.

![clickfix](/assets/2026/clickfix/no_scripts.png)

### Lažna Cloudflare CAPTCHA

Promenljiva `_S` je veliki objekat koji sadrži prevode lažne CAPTCHA provere na `50+` jezika. Svaki ključ (`kbd_order`, `press`, `not_robot`, `cf_checking` itd.) predstavlja jednu poruku, a u njemu su prevodi za sve jezike, od ruskog, ukrajinskog i nemačkog do kineskog, japanskog, arapskog…

![clickfix](/assets/2026/clickfix/languages.png)

![clickfix](/assets/2026/clickfix/langs.png)

Ovde se prevodi ceo HTML lažne CAPTCHA provere. Prolazi se kroz listu parova (engleski string, ključ) i za svaki par engleski string se zamenjuje prevedenim.

![clickfix](/assets/2026/clickfix/tricks.png)

Skripta otkriva operativni sistem žrtve preko `navigator.userAgent`, `navigator.platform`, `navigator.oscpu`, `navigator.userAgentData` i `navigator.maxTouchPoints`. Zatim `_classifyOS()` vraća `'windows'`, `'macos'`, `'linux'`, `'mobile'` ili `'unknown'`. To znači da napad cilja samo Windows i macOS, a ne Linux.

![clickfix](/assets/2026/clickfix/os.png)

Skripta razlikuje Windows 11, 10 i 8 preko `userAgent` i `platformVersion`:

- **Windows 11** ima `Terminal`.
- **Windows 10** ima `Windows PowerShell`.
- **Windows 8** ima `Command Prompt`.

Lažna CAPTCHA prikazuje tačan naziv za verziju koju žrtva koristi, što je čini uverljivijom.

![clickfix](/assets/2026/clickfix/os1.png)

![clickfix](/assets/2026/clickfix/os2.png)

Skripta prikazuje tri koraka:

1. "In the menu that opens, select Terminal or press I" (u meniju koji se otvori izaberi Terminal ili pritisni I)
2. "In the terminal verification, press Ctrl+V" (u terminalu pritisni Ctrl+V)
3. "Press Enter to complete" (pritisni Enter da završiš)

![clickfix](/assets/2026/clickfix/press.png)

![clickfix](/assets/2026/clickfix/press1.png)

![clickfix](/assets/2026/clickfix/press2.png)

Funkcija `detectOSNow()` prikuplja pet izvora podataka o operativnom sistemu žrtve: `navigator.userAgent`, `navigator.platform`, `navigator.oscpu`, `navigator.maxTouchPoints` i `navigator.userAgentData.platform`, i sve ih prosleđuje funkciji `classifyOS()`. Cilj je da se tačan OS utvrdi iz što više nezavisnih izvora, jer pojedinačni podaci mogu da budu lažirani ili zastareli.
![clickfix](/assets/2026/clickfix/os3.png)

Funkcija `classifyOS()` na osnovu prikupljenih podataka svrstava OS u jednu od pet kategorija: `windows`, `macos`, `linux`, `mobile` ili `unknown`. Provera ide ovim redom:

1. Mobilni Windows
2. Windows (kroz četiri nezavisna uslova)
3. Android/iOS
4. macOS (uz posebnu proveru za iPad sa Mac user-agent-om)
5. Chrome OS
6. Linux

Ako nijedan uslov nije ispunjen, vraća `unknown`. Malver na osnovu ovog rezultata prikazuje tačnu komandu za sistem žrtve: `PowerShell` za Windows, `Bash` za macOS, dok Linux i mobilni uređaji ne dobijaju ništa jer nisu meta.

![clickfix](/assets/2026/clickfix/os5.png)

Atribut `data-hd510c3` je jedinstvena oznaka koju malver stavlja na svoje elemente. Samo ovaj malver po tom atributu prepoznaje svoje elemente; drugi malver na istom sajtu neće imati istu oznaku.

![clickfix](/assets/2026/clickfix/header.png)

Šalje događaje C2 serveru; beleži se svaki korak žrtve.

![clickfix](/assets/2026/clickfix/c2.png)

Glavno pokretanje malvera izvršava se čim se skripta učita i inicijalizuje ceo napad.

![clickfix](/assets/2026/clickfix/boot.png)

---

## Prevencija

ClickFix napad ne koristi ranjivost u pregledaču ili sistemu, već prevari korisnika da sam izvrši malicioznu komandu. Zato klasičan antivirus često ne može da ga blokira, a prevencija se svodi na edukaciju korisnika i tehničke mere na nivou pregledača i sistema.

Ako sajt traži da pritisneš `Win+R`, `Win+X`, otvoriš `Terminal` ili nalepiš komandu u `PowerShell` kako bi "potvrdio da si čovek", to nije legitimna provera. Prava CAPTCHA nikada ne traži pristup terminalu, clipboard-u ili sistemskim komandama.

### Tehničke mere za korisnike

- **Promeni lozinke na čistom uređaju** - Ako sumnjaš na infekciju, promeni lozinke sa drugog uređaja uz `2FA`; infostealer presreće sve što kucaš na zaraženoj mašini.

- **Proveri reputaciju domena** - Koristi servise kao što su [VirusTotal](https://www.virustotal.com/), [MXToolbox](https://mxtoolbox.com/) i [Hybrid Analysis](https://www.hybrid-analysis.com/).

- **Hardverski novčanik + BIP-39 passphrase** - Passphrase se pamti, ne čuva se digitalno; to je razlika između gubitka seed-a i gubitka svega.

- **Razdvajanje novčanika** - Cold wallet za većinu sredstava, hot za nedeljne potrebe, burner za sve novo; cold wallet se nikada ne povezuje sa novim dApp-om.

- **Nedeljni pregled odobrenja** - [Revoke.cash](https://revoke.cash/) prikazuje sve dozvole; opozovi sve što ne koristiš aktivno.

- **Isključi ekstenzije na profilu za novčanik** - Web3 koristi u zasebnom profilu bez ekstenzija. Kompromitovana ekstenzija može da čita clipboard i novčanik.

**Članak:** [Mend - npm Supply Chain Attack](https://www.mend.io/blog/npm-supply-chain-attack-infiltrates-popular-packages/)

---
## Zaključak
Na kraju ostaje pitanje koje prevazilazi kod i enkripciju. Zašto smo uopšte poverovali da mašina od nas traži da budemo ljudi? ClickFix napada ono što nas čini ljudima: naviku, poverenje, strah da ćemo nešto propustiti. Dokle god verujemo da sistem proverava nas, a ne mi njega, jedan clipboard, jedan Enter, jedan trenutak nepažnje mogu skupo da nas koštaju. Možda je najveća ironija u tome što nas je mašina naučila da ne verujemo mašinama, a čovek nas je naučio da verujemo rečima.

## Indikatori kompromitacije (IOC)

| Tip | Indikator | Opis |
| :--- | :--- | :--- |
| Domen | `interseq[.]at` | Hostuje maliciozni JavaScript loader |
| URL | `hxxps://interseq[.]at/ae8ouxb9gx/api?_v=29890845` | Adresa sa koje je loader preuzet |
| ETH adresa | `0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2` | Pretpostavljena adresa napadača, bez transakcija u vreme analize |
| HTML atribut | `data-hd510c3` | Oznaka koju malver stavlja na svoje elemente |
{: .ioc }

_Domeni, URL-ovi i IP adrese su izmenjeni tako da ne mogu slučajno da se otvore._
