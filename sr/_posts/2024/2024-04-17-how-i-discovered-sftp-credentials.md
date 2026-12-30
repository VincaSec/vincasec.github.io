---
title: "Kako sam otkrio SFTP kredencijale sa sajta popularne prodavnice elektronike"
date: 2024-04-17 
categories: [data-leak]
tags: [data-leak, web-security, osint]
description: "Kako je javno dostupan fajl .vscode/sftp.json na razvojnom poddomenu, pronađen preko LeakIX-a, otkrio SFTP kredencijale poznate prodavnice elektronike."
---

Koristio sam sajt LeakIX da pronađem izložene konfiguracione fajlove i kredencijale i tako ispitam bezbednosne ranjivosti jednog domena. Cilj mi je bio da uočim moguća curenja podataka ili pogrešna podešavanja koja mogu da predstavljaju rizik. Kada sam uneo domen poznate prodavnice elektronike, brzo sam pronašao nekoliko pogrešnih podešavanja, a jedno se posebno isticalo: poddomen **dev.api.target.com**. Pravo ime domena ne mogu da navedem zbog privatnosti i bezbednosti, pa ću koristiti **target.com**.

### Otkriće

Kada sam uneo domen **target.com**, pronašao sam poddomen **dev.api.target.com** koji je izgledao kao razvojno okruženje. Ono što sam zatim pronašao bilo je zabrinjavajuće. Dubljom proverom LeakIX je pokazao da je fajl **.vscode/sftp.json** javno dostupan na adresi:

![LeakIX](https://miro.medium.com/v2/resize:fit:720/format:webp/1*Yi4yiY10ZCoZ_YnAZ3ItuQ.jpeg)  

Pažljivijim pregledom LeakIX je otkrio javno dostupan fajl na adresi http://dev.api.target.com/.vscode/sftp.json. Taj fajl, namenjen SFTP konfiguraciji u Visual Studio Code-u, sadržao je osetljive kredencijale. Konkretno, otkrivao je SFTP host, protokol, korisničko ime, lozinku, port, udaljenu putanju i podešavanje za slanje pri čuvanju. Prisustvo takvih podataka predstavljalo je ozbiljan bezbednosni rizik, jer je LeakIX potvrdio da su kredencijali ispravni.

Secure File Transfer Protocol (SFTP) je mrežni protokol za bezbedan prenos fajlova preko zaštićene veze. Za razliku od klasičnog FTP protokola, SFTP enkriptuje i komandni kanal i kanal za podatke, pa se svi podaci, uključujući kredencijale i fajlove, prenose bezbedno. SFTP se često koristi za bezbedan pristup fajlovima na udaljenim serverima i upravljanje njima.

![LeakIX](https://miro.medium.com/v2/resize:fit:720/format:webp/1*vFZ14T4CuBGmXbnwwfP53Q.jpeg)  

```
HTTP/1.1 200 OK
Server: nginx/1.10.2
Date: Wed, 13 Sep 2023 05:32:07 GMT
Content-Type: text/html; charset=UTF-8
Content-Length: 20
Connection: close
X-Powered-By: PHP/5.6.31
Set-Cookie: PHPSESSID=mf42n3b8kp2vnapoag9hj36m61; path=/
Expires: Thu, 19 Nov 1981 08:52:00 GMT
Cache-Control: no-store, no-cache, must-revalidate, post-check=0, pre-check=0
Pragma: no-cache
Access-Control-Allow-Headers: origin, x-requested-with, content-type
Access-Control-Allow-Methods: PUT, GET, POST, DELETE, OPTIONS

Unauthorized access!
{
    "name": "------------",
    "host": "------------",
    "protocol": "sftp",
    "port": 2221,
    "username": "------------",
    "password": "------------",
    "remotePath": "/srv/------------",
    "uploadOnSave": true
}

```
### Preventivne mere za zaštitu osetljivih fajlova

Da bi se ovakva curenja sprečila, važno je primeniti nekoliko bezbednosnih mera. Pre svega, osetljivi fajlovi kao što je .vscode/sftp.json ne bi smeli da budu dostupni sa javnog interneta. Ispravne dozvole nad fajlovima i direktorijumima mogu da pomognu u sprečavanju neovlašćenog pristupa. Redovno skeniranje alatima kao što je LeakIX takođe može da pomogne da se moguće ranjivosti otkriju i reše pre nego što budu iskorišćene. Pored toga, zaštita na strani servera, kao što su .htaccess pravila, može dodatno da ograniči pristup osetljivim fajlovima i konfiguracijama.

---