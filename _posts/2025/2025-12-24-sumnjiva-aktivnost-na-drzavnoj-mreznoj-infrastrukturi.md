---
title: "Suspicious Network Activity from a Government ASN IP Address"
date: 2025-12-24
categories: [network]
tags: [network]
description: "Analysis of suspicious network activity from an IP address within a government ASN: repeated attempts to access mail accounts over POP3 and IMAP, and the possible causes."
---

During December, suspicious network activity was observed originating from an IP address within a government ASN. Several independent security services flagged this IP address as malicious because of repeated automated attempts to access remote systems, which points to possible login attempts or server scanning.


![Crowdsec](https://i.postimg.cc/ZnJjCwPn/rs.png)  

![Crowdsec](https://i.postimg.cc/xC6N3gDC/rs1.png)  

![Crowdsec](https://i.postimg.cc/Jn3Vfd4H/rs5.png) 

The available data shows that attempts to access mail accounts, mostly over POP3 and IMAP, have been coming from this address over an extended period. The activity is neither isolated nor short-lived; it has been recurring for weeks, with patterns that resemble the behavior of compromised systems or malware-infected devices.

![AbuseIPDB](https://i.postimg.cc/FKsLdw8T/rs2.png)

![AbuseIPDB](https://i.postimg.cc/G3YH2c94/rs3.png)


In addition, the IP address was at various times associated with a larger number of NAS devices that use remote access services. Such devices often create subdomains automatically to make external connections easier, but if they are not properly configured or updated, they can become a source of security problems, even without their owners' knowledge.

![VirusTotal](https://i.postimg.cc/4NSMSTb7/rs4.png)

Although the exact cause or the specific device behind this activity cannot be determined with certainty, the fact that the IP address ended up on several public security lists points to a real and still unresolved problem.

