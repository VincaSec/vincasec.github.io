---
title: "Kako proveravam krekovan softver na viruse"
date: 2025-04-01
categories: [virustotal]
tags: [virustotal]
description: "Kako proveravam da li krekovan softver sadrži malver pomoću VirusTotal-a i Any.Run sandbox-a i zašto je rizično preuzimati programe iz nepouzdanih izvora."
---

Kao i svaki drugi student, iz više razloga moram da provodim mnogo vremena za računarom. Bilo da su u pitanju lični projekti, obaveze za fakultet ili istraživanje, zavisim od računara i odgovarajućeg softvera. Neki programi su ili izuzetno skupi ili ih je teško naći. U takvim situacijama sam u velikom iskušenju da potražim krekovane verzije. Koliko god to bilo primamljivo, na teži način sam naučio zašto krekovan softver nije opcija ni sa funkcionalne strane. Koristeći ga, predobro sam upoznao negativne posledice do kojih može da dovede. Zato sam pronašao više načina da prepoznam sumnjive programe, kao što je krekovan softver, i tako se zaštitim.

## Šta je krekovan softver

Pre nego što pređem na to kako proveravam sumnjiv ili krekovan softver, važno je da objasnim šta je to uopšte. Krekovan softver je softver koji je izmenjen tako da može da se koristi bez provere kupovine ili licence. Uprkos prividnim prednostima na početku, može da ima širok spektar negativnih posledica.

### Gde se nalazi krekovan softver

![Boat](https://miro.medium.com/v2/resize:fit:720/format:webp/1*kxa4aAFusADh-gLoxuFd7Q.jpeg)

Na krekovan softver nailazim na raznim sajtovima za deljenje fajlova, forumima, društvenim mrežama i torrent sajtovima. Korisnici preko njih mogu da pronađu nelegalne besplatne verzije skupih programa. Na tim platformama ima štetnih fajlova čiji je cilj da ukradu podatke ili ubace zlonamerni softver u tvoj sistem.

Rano sam shvatio da je preuzimanje programa iz neproverenih ili nepoznatih izvora izuzetno opasno. Da je softver izmenjen nećeš znati sve dok ne bude prekasno, čak i kada izgleda autentično.

### Ispitivanje krekovanog programa

![Youtube](https://miro.medium.com/v2/resize:fit:720/format:webp/1*l1uYTur_WWyXT1QaFK8Rvg.png)

![Youtube](https://miro.medium.com/v2/resize:fit:720/format:webp/1*4XwvrpgFopEhEIW5fQul2A.png)

Fajl krekovanog softvera sam poslao na VirusTotal nakon što sam ga pokrenuo u Any.Run sandbox servisu i preuzeo .exe fajl. Pregled rezultata me je odmah zabrinuo. Više antivirusnih alata je fajl označilo kao pretnju, a nekoliko bezbednosnih provajdera ga je prepoznalo kao opasan. To je bio jasan znak za uzbunu.

Posebno su mi privukle pažnju detekcije Crowdsourced Sigma pravila. Sigma pravila su kriterijumi za detekciju kojima bezbednosni stručnjaci ispituju sumnjivu aktivnost. Prave ih i prikupljaju stručnjaci i entuzijasti iz zajednice, oslanjajući se na istrage stvarnih slučajeva malvera. Nekoliko Sigma pravila je u fajlu otkrilo sumnjive obrasce ponašanja, što je potvrdilo da ovo nesumnjivo nije običan softver.

![VirusTotal](https://miro.medium.com/v2/resize:fit:720/format:webp/1*0Be0Aa8N4LmLD-YpSyeWUg.png)

![VirusTotal](https://miro.medium.com/v2/resize:fit:720/format:webp/1*by2toa_p1oVmpmA5BtT5Xw.png)

Istorija fajla na VirusTotal-u bila je zabrinjavajuća, jer je prvi put poslat pre mnogo godina. Fajl dugo kruži i još uvek je aktivan, a to što je i ove godine ponovo poslat pokazuje da korisnici i dalje nasedaju i preuzimaju ga. Softver je pretrpeo više neovlašćenih izmena zbog kojih izgleda kao krekovana verzija originalnog programa, a i dalje se aktivno širi.

Analiza je pokazala da sumnjivi .exe fajl komunicira preko mreže sa dva različita domena. Na jednom domenu zabeleženo je mnogo malver saobraćaja, što ukazuje da je povezan sa drugim delovima veće mreže. Drugi domen je vodio ka C&C (Command and Control) serverima na kojima je glavni malver bio Lokibot. Pomenute IP adrese bile su povezane i sa Lokibot Command and Control serverima i sa malverom za krađu lozinki poznatim kao Lumma Stealer. Analiza je utvrdila da je fajl služio kao backdoor koji omogućava i prijem komandi i slanje ukradenih podataka, dakle mnogo više od običnog krekovanja programa.

Pregledom zajednica i baza podataka o pretnjama saznao sam da su i drugi prepoznali iste sumnjive domene i malver povezan sa njima. Informacije koje su korisnici podelili na tim forumima pomogle su mi da bolje razumem koliko je opasnost ozbiljna.

![VirusTotal](https://miro.medium.com/v2/resize:fit:720/format:webp/1*yUglopK8rQSs0v0RLi6ucg.png)

![VirusTotal](https://miro.medium.com/v2/resize:fit:640/format:webp/1*FmIbjt2001i6ktDYIvvUaw.png)

![VirusTotal](https://miro.medium.com/v2/resize:fit:640/format:webp/1*OT6PoVqP0qjgzApp8iLYpA.png)

![VirusTotal](https://miro.medium.com/v2/resize:fit:640/format:webp/1*hkmCsGzyc81FHu1xDVxaeg.png)

![threatfox.abuse.ch](https://miro.medium.com/v2/resize:fit:640/format:webp/1*yQldyO0VbMmS7FAdfgshrw.png)


### Dublja analiza uz Intezer Analyzer

![analyze.intezer.com](https://miro.medium.com/v2/resize:fit:720/format:webp/1*Y8lft9VD2mZeSLr71_bg0A.png)

Za dodatno ispitivanje krekovanog programa koristio sam Intezer Analyzer, moćan alat za proveru malvera i sumnjivih fajlova. Intezer prepoznaje fajlove pomoću svog sistema genetskog mapiranja malvera. Kada sam poslao fajl, sistem ga je označio kao maliciozan. Intezer je prikazao detaljne informacije o kodu i ponašanju programa, koje su ukazale na više veza sa poznatim porodicama malvera.

![analyze.intezer.com](https://miro.medium.com/v2/resize:fit:720/format:webp/1*TB3SIhilPfBfgztlmKLtKw.png)

Rezultati Intezer Analyzer-a su pokazali i nekoliko MITRE ATT&CK tehnika, što potvrđuje maliciozno ponašanje fajla. Ključni nalazi:

- Obfuscated Files or Information (T1027): Fajl je koristio obfuskaciju da sakrije svoje pravo ponašanje.

- Command and Scripting Interpreter (T1059): Izvršavao je sumnjive komande pomoću cmd.exe, pokretao procese sa neuobičajenih lokacija i koristio komandu tasklist, uobičajen alat za prikaz pokrenutih procesa, da prikrije svoju aktivnost.

- Dead IP Connections: Malver je pokušavao da se poveže sa neaktivnim IP adresama, što ukazuje na komunikaciju sa C&C serverom.

![analyze.intezer.com](https://miro.medium.com/v2/resize:fit:720/format:webp/1*6mYwgTyequMS0JouYcZOYA.png)

Istraživanje je pokazalo da se malver povezivao sa ranije otkrivenim IP adresama i domenom koji pripadaju C&C serverima povezanim sa malverima Lokibot i Lumma Stealer. Te IP adrese i domen vodili su ka serverima sa Command and Control (C&C) servisima tih malvera.

![analyze.intezer.com](https://miro.medium.com/v2/resize:fit:720/format:webp/1*dbja5VOeeK2f_No1m7Q6-Q.png)

Stablo procesa počinje kada <ANALYZED-FILE-NAME>.exe pokrene cmd.exe sa isključenom zastavicom /NCRC radi zaobilaženja provere. Fajl zatim pravi batch skriptu Geek.tmp.bat i izvršava je, verovatno radi pokretanja daljih zlonamernih naredbi. Tasklist.exe prikuplja informacije o procesima, dok findstr.exe služi za otkrivanje bezbednosnih aplikacija, npr. antivirusa, kako bi se izbegla detekcija. Pored toga, pravi nove foldere i pomoću extrac32.exe preuzima dodatne maliciozne payload-e. Razne cmd.exe komande spajaju fajlove, uključujući Guyana.com, koji možda služe za izvršavanje. Choice.exe odlaže izvršavanje, dok zloupotrebljeni sistemski procesi svchost.exe i WmiPrvSE.exe održavaju prisustvo malvera u sistemu. Malver tokom celog rada pokušava da izbegne detekciju koristeći standardne sistemske alate i metode obfuskacije.

### Zaključak

Za ispravnu procenu krekovanog softvera ili sumnjivih programa potreban je sistematičan postupak. Alati poznati kao sandbox (Browserling ili Any.Run) omogućavaju bezbedno pokretanje fajlova, jer mogu da pratim njihovo ponašanje bez štete po svoj sistem. Analiza na VirusTotal-u i Intezer Analyzer-u otkriva indikatore malvera i daje informacije o strukturi i ponašanju fajlova. Za sveobuhvatnu analizu koristim i mnoge druge alate osim ovih koje sam prikazao. Pregled aktivnosti u komandnoj liniji, mrežne komunikacije i stabla procesa pokazuje kako programi pokušavaju da izbegnu detekciju.

**Piraterija je protivzakonita i izričito ne podržavam pirateriju softvera niti bilo kakve slične nelegalne aktivnosti. Korišćenje krekovanih programa je lična odgovornost, jer nosi ozbiljne bezbednosne i pravne rizike. Jedini način da zaštitiš svoj sistem i izbegneš moguće pravne probleme jeste da softver preuzimaš iz legitimnih i bezbednih izvora.**

---

