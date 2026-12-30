---
title: "Moj pristup analizi malicioznih IP adresa"
date: 2025-03-09 
categories: [osint]
tags: [osint, network, virustotal]

description: "OSINT postupak korak po korak za ispitivanje maliciozne IP adrese, uz WHOIS, reverse IP lookup, Shodan, Censys, AbuseIPDB, VirusTotal, iknowwhatyoudownloaded i ThreatBook.io. Primer obrađuje IP adresu kompanije FPT Telecom u Vijetnamu, povezanu sa Squid proxy-jem ranjivim na CVE-2024-45802 i CVE-2024-25617, OpenVPN Access Server-om i izmenjenim uTorrent izvršnim fajlovima, i pokazuje kako napadači koriste servise za anonimizaciju."

---

## Uvod

Zdravo svima, pisaću o analizi malicioznog saobraćaja uz nekoliko alata koji mogu da budu korisni za dalje istrage. Za to ću krenuti od nasumične IP adrese koju sam pronašao na internetu, a za koju se zna da je maliciozna. U sledećem blogu ću detaljnije ući u analizu malicioznog saobraćaja, sa fokusom na poznate malvere i njihove autore.

### WHOIS pretraga

Prvo bih proverio WHOIS bazu radi detaljnijih informacija o IP adresi. WHOIS upit daje uvid u vlasništvo, podatke o registraciji i kontakt informacije povezane sa IP adresom.

**WHOIS baza:** 
![WHOIS](https://miro.medium.com/v2/resize:fit:720/format:webp/1*MRQBh3BC_aPSsQD-6vXIvQ.png)  


[whois.domaintools.com](https://whois.domaintools.com)


![WHOIS](https://miro.medium.com/v2/resize:fit:720/format:webp/1*lj8tq7MqRCp9rXAPjoTURg.png)  

IP adresa koju sam analizirao povezana je sa kompanijom FPT Telecom, velikim telekomunikacionim provajderom u Vijetnamu. Prema WHOIS podacima, netname je FPT-STATICIP-NET, a IP adresa je dodeljena kao non-portable. Administrativni kontakt za ovu IP adresu je Luong Duy Phuong iz Vijetnama, sa brojem telefona +84–28–73002222. Kao tehnički kontakt naveden je Network Operation Center (NOC) kompanije FPT Telecom, dostupan na +84–28–73093388.

Opseg kom ova adresa pripada je 42.112.20.0/24, registrovan je pod AS18403 i potiče od vijetnamskog internet centra Vietnam’s Internet Network Information Center (VNNIC). Ovom dodelom upravlja MAINT-VN-FPT, što pokazuje da IP adresa pripada mrežnoj infrastrukturi kompanije FPT Telecom.

### Reverse IP Lookup

![WHOIS](https://miro.medium.com/v2/resize:fit:720/format:webp/1*7YMNGA0H-I4P5MBxU24Osw.png) 


[shodan.io](https://shodan.io) 

Počeo bih od reverse IP lookup-a, koji pomaže da se dobije više podataka o IP adresi. Tako mogu da proverim njenu istoriju i vidim da li je ranije bilo promena domena. Zatim pokušavam da IP adresu razrešim u domen kako bih dobio širi kontekst. U ovom slučaju na taj način nisam dobio nikakve rezultate, što se ponekad dešava sa malicioznim IP adresama koje nemaju jasnu istoriju ili povezan domen.

### Shodan i Censys

Sledeći korak bi bio da pomoću alata kao što su Shodan ili Censys prikupim detaljnije informacije o IP adresi. Oni mi omogućavaju da pregledam servise na IP adresi i proverim moguće ranjivosti.

**Shodan**  
Shodan je pretraživač za uređaje povezane na internet. Prikazuje detalje kao što su otvoreni portovi na nekoj IP adresi. Na primer, mogu da vidim uobičajene portove kao što su 443 (HTTPS), na kom radi OpenVPN Access Server CWS, 3128 (Proxy), koji ukazuje na Squid proxy, i 6881, povezan sa BitTorrent protokolom. Kada je reč o portu 6881, koji se najčešće koristi za BitTorrent saobraćaj, postojanje DHT čvorova znači da IP adresa vrlo verovatno učestvuje u deljenju fajlova. DHT čvorovi su deo distribuirane mreže koja pomaže korisnicima da pronađu fajlove ili druge korisnike bez oslanjanja na centralni server. Na portu 8000 izgleda radi Nginx, HTTP server, a 8001 i 8080 su takođe alternativni HTTP portovi na kojima se možda nalaze web aplikacije ili servisi.

**DHT čvorovi** 

![DHT Nodes](https://miro.medium.com/v2/resize:fit:424/format:webp/1*Nt4CTohYgpZBoq-IGa-D7g.png) 

Shodan može da istakne i ranjive verzije servisa. Na primer, Squid proxy je navodno ranjiv na CVE-2024–45802 i CVE-2024–25617, poslednja provera 2025–02–24.

**Napomena: Uređaj ne mora nužno da bude pogođen svim navedenim ranjivostima; ovi rizici su procenjeni na osnovu softvera i podataka o verziji.**

### AbuseIPDB

![AbuseIPDB](https://miro.medium.com/v2/resize:fit:640/format:webp/1*APUttZihoe4rqah5oBEN0g.png)

[abuseipdb.com](https://abuseipdb.com)

Sledeći korak bi bio AbuseIPDB, alat koji mi omogućava da proverim da li je IP adresa poznata po malicioznoj aktivnosti. Ovaj sajt daje jednostavne, ali korisne informacije o IP adresi, uključujući ISP, tip upotrebe, ASN (Autonomous System Number), ime domena, državu i grad. Proverom na AbuseIPDB-u mogu da saznam da li je IP adresa prijavljena zbog maliciozne ili sumnjive upotrebe, što pomaže da se potvrdi da li se koristi za maliciozne aktivnosti.

![AbuseIPDB](https://miro.medium.com/v2/resize:fit:720/format:webp/1*lsFdFirjkCBttIM6nM442Q.png)

Na AbuseIPDB-u mogu da vidim i prijave korisnika i komentare o IP adresi. Prijave mogu da sadrže logove saobraćaja ili detalje o otkrivenoj malicioznoj aktivnosti. Čitanjem komentara mogu da saznam kako je IP adresa bila uključena u malicioznu aktivnost, npr. o kojoj vrsti napada je reč. To daje bolju sliku o tome kakav se saobraćaj generiše, bilo da su u pitanju pokušaji hakovanja, spam ili drugi oblici sajber kriminala.

### VirusTotal

![VirusTotal](https://miro.medium.com/v2/resize:fit:720/format:webp/1*kSeBRQMDWxEB0U3FqaM95w.png)

[virustotal.com](https://virustotal.com)

Na VirusTotal-u mogu da vidim da li su drugi antivirusni alati ikada označili IP adresu kao malicioznu ili sumnjivu. Sajt objedinjuje rezultate različitih proizvođača bezbednosnih rešenja, pa mogu da vidim ko je IP adresu označio kao pretnju. Ako ju je označilo više proizvođača, veća je verovatnoća da se koristi u zlonamerne svrhe.

![VirusTotal](https://miro.medium.com/v2/resize:fit:720/format:webp/1*kSZUWoWJaM2eN3jYGvBKlQ.png)


IP adresa izgleda komunicira sa malverom i drugim sumnjivim programima. Primetio sam više utorrent.exe fajlova povezanih sa ovom IP adresom koji su označeni kao maliciozni. Ti fajlovi imaju drugačije hash vrednosti od zvanične verzije sa uTorrent sajta, što ukazuje da su možda izmenjeni ili da su deo maliciozne kampanje.


### iknowwhatyoudownloaded.com

![iknowwhatyoudownloaded](https://miro.medium.com/v2/resize:fit:720/format:webp/1*Dkx8GQKlGB5hlVg96sQqaQ.png)
[iknowwhatyoudownloaded.com](https://iknowwhatyoudownloaded.com)

Sajt **iknowwhatyoudownloaded** prikuplja podatke o torrent aktivnosti na dva načina: parsiranjem torrent sajtova i praćenjem DHT (Distributed Hash Table) mreže. Tako može da prati preuzimanja preko torrenta i pruži podatke o deljenim fajlovima.

Da bih dodatno ispitao IP adresu, odlučio sam da je proverim na iknowwhatyoudownloaded. Unosom IP adrese mogu da vidim listu preuzetih fajlova sa kojima je povezana, što može da pruži dodatne tragove o njenoj aktivnosti i mogućim vezama sa malicioznim ponašanjem.


### ThreatBook.io

![threatbook.io](https://miro.medium.com/v2/resize:fit:720/format:webp/1*yWxZlBxDe175GqmQYu2G9g.png)
[threatbook.io](https://threatbook.io)

![threatbook.io](https://miro.medium.com/v2/resize:fit:720/format:webp/1*oWrd5Wg_QTCSUP1a10KNnA.png)

Detaljnije informacije o malicioznom ponašanju IP adrese mogu da dobijem na **ThreatBook.io**. Tu su obrazac napada, meta i druge informacije o pretnji. Dostupna je i istorija napada povezanih sa IP adresom, što mi pomaže da razumem trend i obim napada.

### Zaključak

Istraga ove IP adrese otkriva dokaze o malicioznoj aktivnosti. IP adresa je povezana sa sumnjivim servisima kao što su OpenVPN Access Server i Squid proxy, koji se obično koriste za prikrivanje identiteta napadača, zaobilaženje bezbednosnih kontrola i enkriptovanu komunikaciju u zlonamerne svrhe. Sajber kriminalci mogu da zloupotrebe OpenVPN da sakriju svoju lokaciju i tajno komuniciraju sa malverom ili command-and-control serverima, što otežava praćenje njihove aktivnosti. Slično tome, Squid proxy može da se iskoristi za anonimizaciju malicioznog saobraćaja, zaobilaženje mrežnih bezbednosnih kontrola, pa čak i kao polazna tačka za napade.

---
