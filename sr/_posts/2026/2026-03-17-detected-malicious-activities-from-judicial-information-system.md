---
title: "Otkrivene maliciozne aktivnosti iz pravosudnog informacionog sistema"
date: 2026-03-17
categories: [network]
tags: [network, web-security]

description: "Analiza IP adrese iz pravosudnog sektora Srbije otkrila je indikatore kompromitacije, uključujući skeniranje ranjivosti i brute-force napade na WordPress sajtove"

---

Dok sam istraživao srpske ASN mreže povezane sa državnim institucijama, pregledao sam više IP adresa da vidim da li je neka od njih kompromitovana. Cilj mi je bio da utvrdim da li se zaraženi uređaji koriste za napade na druge sisteme. Na kraju sam se fokusirao na mrežne anomalije unutar državne infrastrukture, jer su postojali jasni znaci da se ti resursi koriste kao polazne tačke za sajber napade.
![POC](/assets/2026/judiciary/sud.png)

Pomoću alata kao što su AbuseIPDB i CrowdSec pronašao sam jednu aktivnu IP adresu koja pripada mreži pravosudnog sektora. Pregledom logova i istorije adrese na AbuseIPDB-u pronašao sam nekoliko indikatora kompromitacije (IoC), konkretno skeniranje ranjivosti i brute-force napade na WordPress sajtove. Ovi nalazi ukazuju da je uređaj iza NAT (Network Address Translation) gateway-a u pravosudnoj mreži verovatno kompromitovan, pa maliciozni saobraćaj izlazi preko legitimne državne IP adrese.

![POC](/assets/2026/judiciary/sud1.png)

![POC](/assets/2026/judiciary/sud2.png)

