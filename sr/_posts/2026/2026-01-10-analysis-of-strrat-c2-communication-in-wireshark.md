---
title: "Analiza STRRAT C2 komunikacije u Wireshark-u"
date: 2026-01-10
categories: [wireshark]
tags: [wireshark, forensics]
image:
  path: /assets/2026/STRRAT/rat.jpg
  alt: STRRAT C2 Network Traffic Analysis

description: "Wireshark analiza PCAP fajla otkrila je command-and-control komunikaciju STRRAT malvera sa zaražene radne stanice. Pregledom DNS, HTTP, SMB i LDAP saobraćaja identifikovane su C2 heartbeat poruke, Base64 enkodirana enumeracija fajl sistema i provere geolokacije kojima napadači profilišu kompromitovani host."

---

## Uvod

U okviru praktične vežbe iz analize malicioznog mrežnog saobraćaja i otkrivanja kompromitovanih sistema analizirao sam PCAP fajl preuzet sa sajta [Malware Traffic Analysis](https://www.malware-traffic-analysis.net/2024/07/30/index.html).

Cilj ove analize bio je da pomoću alata **Wireshark** ispitam stvarni mrežni saobraćaj i razdvojim legitimno mrežno ponašanje od maliciozne aktivnosti, sa fokusom na IP adrese, broj paketa, protokole i obrasce komunikacije.

---

## Pregled mreže

U snimljenom mrežnom saobraćaju identifikovao sam dva glavna sistema:

- **Radna stanica:** `DESKTOP-SKBR25F` (172.16.1.66)  
- **Domain Controller:** `WIRESHARK-WS-DC` (172.16.1.4)

Ovi sistemi su generisali najveći deo posmatranog saobraćaja i bili su glavni fokus istrage.

![Wireshark](/assets/2026/STRRAT/rat21.png)

---

## Analiza DNS saobraćaja

Počeo sam pregledom DNS saobraćaja da utvrdim koje domene su kontaktirali interni sistemi. Uočeni su upiti ka sledećim legitimnim domenima:

- `microsoft.com`
- `bing.com`
- `msn.com`
- `officeapps.live.com`

Pored toga, izdvojili su se DNS zahtevi ka sledećim domenima:

- `github.com`
- `repo1.maven.org`
- `objects.githubusercontent.com`

Iako su ovi servisi legitimni, često se koriste za hostovanje i distribuciju fajlova ili koda. U kontekstu analize malvera, napadači mogu da ih zloupotrebe za preuzimanje dodatnih payload-a ili malicioznih modula, pa zaslužuju detaljniju proveru.

![Wireshark](/assets/2026/STRRAT/rat8.png)

---

## HTTP zahtevi i spoljni servisi

Nekoliko HTTP zahteva bilo je upućeno ka spoljnim IP adresama. Jedan zahtev je ciljao fajl `/connecttest.txt`, koji Windows sistemi obično koriste za proveru internet konekcije. Ovo ponašanje je izgledalo legitimno i u skladu sa Microsoft dokumentacijom.

[Microsoft dokumentacija](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/internet-explorer-edge-open-connect-corporate-public-network)

Drugi HTTP zahtev je ciljao endpoint `/json/` na spoljnom servisu koji je identifikovan kao `ip-api.com`. Ovaj servis daje podatke o geolokaciji na osnovu IP adrese.

Ovo ponašanje je bilo sumnjivo, jer malver često koristi geolokacijske servise da utvrdi fizičku lokaciju zaraženih sistema. Takve informacije mogu da posluže za filtriranje žrtava, izbegavanje određenih regiona ili prilagođavanje maliciozne aktivnosti geografskoj lokaciji.

[Security Boulevard](https://securityboulevard.com/2024/09/unmasking-malware-through-ip-tracking-how-attackers-exploit-ip-and-geo-location-data-to-target-your-network/)

![Wireshark](/assets/2026/STRRAT/rat18.png)

---

## Analiza LDAP saobraćaja

Tokom analize LDAP saobraćaja primenio sam sledeći Wireshark filter:

```bash
ldap contains "CN=Users"
```

To mi je omogućilo da izdvojim informacije o korisničkim nalozima u Active Directory-ju. Tako sam identifikovao korisnika Clark Collier, čija je aktivnost naloga poticala sa radne stanice DESKTOP-SKBR25F.

Identifikacija pogođenog korisnika je ključan korak u odgovoru na incident, jer pomaže da se utvrde obim kompromitacije i moguće lateralno kretanje kroz mrežu.

![Wireshark](/assets/2026/STRRAT/rat20.png)

## Analiza IP adresa

Da bih bolje razumeo spoljnu komunikaciju, napravio sam listu svih IP adresa iz PCAP fajla i sortirao ih po broju paketa. Većina spoljnih IP adresa pripadala je Microsoft servisima u Sjedinjenim Državama.

Iako je ukupna količina podataka razmenjenih sa ovom IP adresom iz Litvanije bila relativno mala (oko 39 kB), komunikacija se sastojala od relativno velikog broja paketa (411 paketa). Ovakav obrazac se razlikuje od legitimnih servisa, koji obično prenose veće količine podataka sa manje paketa. Veći broj paketa uz malu količinu podataka karakterističan je za command-and-control komunikaciju, u kojoj se često razmenjuju male heartbeat poruke i ažuriranja statusa, a ne veliki payload-i.

![Wireshark](/assets/2026/STRRAT/rat17.png)

## Pregled payload-a i analiza TCP toka

Dok sam pregledao heksadecimalni prikaz nekoliko paketa, primetio sam neobične obrasce podataka koji nisu bili nasumični. Da bih bolje razumeo sadržaj ove komunikacije, koristio sam opciju Follow TCP Stream u Wireshark-u.

Ova analiza je otkrila jasne indikatore aktivnosti STRRAT malvera. 

![Wireshark](/assets/2026/STRRAT/rat9.png)

![Wireshark](/assets/2026/STRRAT/rat10.png)

[corelight.com blog](https://corelight.com/blog/newsroom/news/strrat-malware)

[malpedia](https://malpedia.caad.fkie.fraunhofer.de/details/jar.strrat)

[fortinet.com](https://www.fortinet.com/blog/threat-research/new-strrat-rat-phishing-campaign)

## Detalji STRRAT C2 komunikacije

C2 komunikacija je sadržala detaljne informacije o sistemu koje je slala kompromitovana mašina, kao što su:

- **Ime računara:** DESKTOP-SKBR25F  
- **Korisničko ime:** ccollier  
- **Operativni sistem:** Windows 11 Pro 64-bit  
- **Aktivan antivirus:** Windows Defender  
- **Procenjena lokacija sistema:** Sjedinjene Države  

Ove informacije su slate u okviru periodičnih **heartbeat poruka** (`ping|STRRAT`) sa zaražene mašine ka C2 serveru. Heartbeat poruke obaveštavaju napadača da je sistem i dalje aktivan i povezan, a mogu da prenose i osnovne podatke o sistemu i ažuriranja statusa.

Komunikacija je sadržala i polje sa oznakom **“Not Installed”**, što verovatno pokazuje da određeni STRRAT modul ili funkcija nisu bili prisutni na sistemu. Uočena je i vrednost **1.6**, koja najverovatnije predstavlja verziju STRRAT malvera.


---

## Analiza Base64 enkodiranih podataka

U C2 saobraćaju sam identifikovao više **Base64 enkodiranih stringova**. Nakon dekodiranja otkrili su nazive direktorijuma, aplikacija i fajlova na sistemu, uključujući:

- `Documents`  
- `Home`  
- `Pictures`  
- `Program Manager`  

To pokazuje da je malver aktivno enumerisao fajl sistem i prikupljao informacije o korisničkom okruženju, što je tipično ponašanje za remote access trojance (RAT).

![Wireshark](/assets/2026/STRRAT/rat11.png)

![Wireshark](/assets/2026/STRRAT/rat14.png)

![Base64](/assets/2026/STRRAT/rat16.png)

---

## Zaključak

Ova analiza se pokazala veoma vrednom i poučnom. Pregledom mrežnog saobraćaja kroz više protokola, **DNS, HTTP, SMB i LDAP**, mogao sam da posmatram normalno ponašanje poslovne mreže i istovremeno prepoznam sumnjivu i malicioznu komunikaciju.

Praćenje **C2 heartbeat poruka** STRRAT malvera pružilo je jasan dokaz da je sistem kompromitovan i pokazalo kako napadači sa zaraženih hostova prikupljaju informacije o sistemu, korisniku i strukturi fajlova. Većina posmatranog saobraćaja bila je legitimna, ali se mali broj spoljnih IP adresa i HTTP zahteva izdvojio kao maliciozan.

## Indikatori kompromitacije (IOC)

| Tip | Indikator | Opis |
| :--- | :--- | :--- |
| IP adresa | `141.98.10[.]79` | STRRAT C2 server (Litvanija, AS209605 UAB Host Baltic) |
| Mrežni obrazac | `ping\|STRRAT` | Heartbeat poruka koja se šalje C2 serveru |
{: .ioc }

_Domeni, URL-ovi i IP adrese su izmenjeni tako da ne mogu slučajno da se otvore._
