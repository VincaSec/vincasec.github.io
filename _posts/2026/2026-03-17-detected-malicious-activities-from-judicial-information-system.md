---
title: "Detected Malicious Activities Originating from Judicial Information System"
date: 2026-03-17
categories: [Security, Incidents]
tags: [network, malicious-ip, brute-force, wordpress]

description: "An analysis of a Serbian judicial sector IP address revealed Indicators of Compromise, including vulnerability scanning and brute-force attacks against WordPress sites"

---

While I was researching Serbian ASN networks tied to government institutions, I looked into a number of IP addresses to see whether any of them had been compromised. My goal was to figure out if infected devices were being used to launch attacks against other systems. I ended up focusing on network anomalies within the state infrastructure, since there were clear signs that these resources were being used as origin points for cyberattacks.
![POC](/assets/2026/judiciary/sud.png)

Using tools like AbuseIPDB and CrowdSec, I located one active IP address belonging to the judicial sector's network. By checking logs and the address history via AbuseIPDB, I found several Indicators of Compromise (IoC), specifically vulnerability scanning and brute-force attacks against WordPress sites. These findings suggest that a device behind a NAT (Network Address Translation) gateway within the judicial network is likely compromised, allowing malicious traffic to exit through a legitimate government IP.

![POC](/assets/2026/judiciary/sud1.png)

![POC](/assets/2026/judiciary/sud2.png)

