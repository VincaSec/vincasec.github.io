---
title: "Analiza kompromitacije domaćeg sajta i njegove zloupotrebe za Black Hat SEO aktivnosti"
date: 2026-06-24
categories: [web-security]
tags: [web-security, osint]

image:
  path: /assets/2026/seo-spam/pf4.png
  alt: "Japanese SEO spam cloaking analysis"

description: "Kompromitovani domaći sajt je zloupotrebljen za Black Hat SEO: Googlebot-u je preko cloaking tehnike prikazivao lažne japanske prodavnice, dok su obični posetioci videli originalni sadržaj"


---

## Sažetak

Dok sam pregledao sajt, testirao sam kako server odgovara na različite User-Agent identitete. Posebno me je zanimalo šta se dešava kada mu se pristupi sa Googlebot User-Agent-om, jer je to čest način da se otkrije SEO spam kompromitacija.

Analiza je potvrdila da sajt crawler-ima prikazuje drugačiji sadržaj nego običnim posetiocima, što je jak znak da je kompromitovan u okviru SEO spam kampanje.

---

## Metodologija

Analizirani sajt sam pronašao OSINT istraživanjem, koristeći Google dorking tehnike i ključne reči koje se obično vezuju za SEO spam aktivnost na domaćim TLD domenima, sa ciljem da otkrijem potencijalno kompromitovane domene.

Pošto SEO spam kampanje često pretraživačima prikazuju drugačiji sadržaj nego običnim korisnicima, uradio sam dodatnu proveru simulirajući zahteve Google crawler-a pomoću Googlebot User-Agent-a.

![Googlebot Response](/assets/2026/seo-spam/pf4.png)

Za to sam koristio alat `curl` da pošaljem zahtev identičan onom koji bi poslao Googlebot:

```bash
curl -A "Googlebot" https://example.rs/ > proof.html
```

Preuzeti HTML sadržaj sam zatim analizirao da pronađem anomalije, spoljne reference, generisane URL-ove i druge indikatore kompromitacije.

---

## Nalazi

### Cloaking tehnika

Server je vratio sadržaj koji se značajno razlikovao od očekivanog sadržaja sajta.

Umesto legitimnog sadržaja, odgovor je sadržao kompletnu stranicu japanske internet prodavnice.

Ovo je klasičan SEO cloaking, crawler-ima se prikazuje drugačiji sadržaj od onog koji vide obični korisnici.
![Shop](/assets/2026/seo-spam/pf.png)

![Shop](/assets/2026/seo-spam/pf1.png)

### Japanski SEO spam

HTML dokument je sadržao elemente kao što je:

```html
<title>電子 ドラム 卓上 ROLAND TD-11K-S V-Drums 電子ドラム マイクスタンド付き</title>
```

Identifikovao sam i brojne stranice koje prate obrasce kao što su:

```text
/products/73c4751431407
/products/4fcab51431501
/products/0e7e351645701
```

Dakle, ono što sam pronašao ukazuje na masovno generisane spam stranice koje postoje isključivo da bi ih pretraživači indeksirali.

![Code](/assets/2026/seo-spam/pf2.png)

### Korišćenje sadržaja sa japanske platforme za e-trgovinu

Dok sam u pregledaču gledao preuzeti HTML sadržaj, uočio sam slike japanskih proizvoda, uključujući elektronsku opremu i raznu robu široke potrošnje.

U HTML izvornom kodu sam pronašao reference na:

```text
komeri[.]com
```

što je japanska platforma za e-trgovinu.

![Code](/assets/2026/seo-spam/pf3.png)

![Site](/assets/2026/seo-spam/km.png)

Izgleda da su napadači iskoristili postojeći šablon ili sadržaj sa ove platforme da na kompromitovanom domenu generišu veliki broj lažnih stranica.

---

## Mogući vektor kompromitacije

Početni vektor kompromitacije ne može sa sigurnošću da se utvrdi na osnovu dostupnih dokaza. Najverovatniji scenario je iskorišćavanje ranjivosti u CMS platformi ili nekom od njenih dodataka, što je napadačima omogućilo da ubace maliciozni kod i SEO spam sadržaj.

Druge mogućnosti su zloupotreba `.htaccess` pravila za cloaking na osnovu User-Agent-a ili dinamičko preuzimanje malicioznog sadržaja sa spoljnih servera.

---

## Preporuke

Da bi se smanjio rizik od budućih kompromitacija, preporučujem sledeće bezbednosne mere:

* Uvesti Web Application Firewall (WAF)
* Ograničiti pristup administrativnim interfejsima
* Zahtevati višefaktorsku autentifikaciju (MFA)
* Redovno ažurirati CMS platformu i sve instalirane dodatke
* Uvesti praćenje integriteta fajlova
* Povremeno proveravati status domena u Google Search Console
* Koristiti automatizovana rešenja za skeniranje malvera

---

## Zaključak

Pregledom onoga što je server prikazivao Googlebot User-Agent-u uspeo sam da potvrdim japansku SEO spam kampanju na analiziranom domenu.

Sve što sam pronašao ukazuje na cloaking, gde su se pretraživačima prikazivale automatski generisane stranice koje oponašaju japansku internet prodavnicu, sa slikama proizvoda, naslovima prepunim ključnih reči i mnoštvom dinamički kreiranih URL-ova. To je prilično jak znak da je domen preuzet i iskorišćen za Black Hat SEO. Ipak, bez dublje analize serverskog okruženja, koda aplikacije, pristupnih logova i konfiguracije ne mogu sa sigurnošću da kažem gde je kompromitacija zapravo počela.

## Izvori

- [Pregled Japanese Keyword Hack napada](https://www.eskimoz.co.uk/japanese-keyword-hack/)
- [Kako popraviti Japanese Keyword Hack u WordPress-u](https://comodosslstore.com/resources/how-to-fix-a-japanese-keyword-hack-in-wordpress/)
- [Popravka Japanese Keyword Hack-a (Google Web.dev)](https://web.dev/articles/fix-the-japanese-keyword-hack)
