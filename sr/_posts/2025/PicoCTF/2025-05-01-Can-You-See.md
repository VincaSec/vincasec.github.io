---
title: "PicoCTF - CanYouSee Writeup"
date: 2025-05-01
categories: [ctf]
tags: [ctf, forensics]
description: "Writeup za picoCTF izazov CanYouSee: pronalaženje Base64 enkodiranog flag-a sakrivenog u metapodacima slike pomoću ExifTool-a."
image: /assets/2025/PicoCTF/logo-picoctf.jpg
alt: "picoCTF wallpaper"
---

U CTF izazovu "CanYouSee?" dobio sam sliku i zadatak da pronađem skriveni flag. Na prvi pogled na slici nije bilo ničeg neobičnog, ali sam pažljivim pregledom fajla uspeo da otkrijem skriveni trag. Evo kako sam ga rešio, korak po korak:

![CanYouSee](/assets/2025/PicoCTF/CanYouSee/1.png)  

### Korak 1: Preuzimanje i otvaranje slike
Počeo sam preuzimanjem slike. Kada sam je otvorio, na njoj nije bilo ničeg očigledno sumnjivog ili skrivenog. Zato sam pomislio da je flag možda sakriven negde drugde, npr. u metapodacima ili strukturi fajla.

![CanYouSee](/assets/2025/PicoCTF/CanYouSee/2.png)  

### Korak 2: Provera tipa fajla
Da bih bio siguran da je slika zaista samo slika, komandom `file` sam proverio tip fajla. Potvrdila je da je fajl zaista slika. To mi je bilo korisno, jer sam znao da verovatno nije u pitanju drugi tip fajla prerušen u sliku.

```bash
file ukn_reality.jpg
ukn_reality.jpg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, baseline, precision 8, 4308x2875, components 3
```

### Korak 3: Pregled metapodataka pomoću ExifTool-a
Zatim sam odlučio da proverim metapodatke slike. Metapodaci su dodatne informacije o fajlu, npr. kada je napravljen ili kojom kamerom je slika snimljena. CTF izazovi ponekad u njima kriju tragove.

Pomoću alata `ExifTool` pročitao sam metapodatke slike. Tada sam pronašao nešto zanimljivo: polje pod nazivom "Attribution URL". Izgledalo je kao da sadrži neku važnu informaciju. Kada sam bolje pogledao, video sam da je deo URL-a izgleda enkodiran u formatu Base64.

```bash
exiftool ukn_reality.jpg
ExifTool Version Number         : 13.10
File Name                       : ukn_reality.jpg
Directory                       : .
File Size                       : 2.3 MB
File Modification Date/Time     : 2024:03:12 01:05:57+01:00
File Access Date/Time           : 2025:05:01 18:57:13+02:00
File Inode Change Date/Time     : 2025:05:01 18:56:58+02:00
File Permissions                : -rw-r--r--
File Type                       : JPEG
File Type Extension             : jpg
MIME Type                       : image/jpeg
JFIF Version                    : 1.01
Resolution Unit                 : inches
X Resolution                    : 72
Y Resolution                    : 72
XMP Toolkit                     : Image::ExifTool 11.88
Attribution URL                 : cGljb0NURntNRTc0RDQ3QV9ISUREM05fZDhjMzgxZmR9Cg==
Image Width                     : 4308
Image Height                    : 2875
Encoding Process                : Baseline DCT, Huffman coding
Bits Per Sample                 : 8
Color Components                : 3
Y Cb Cr Sub Sampling            : YCbCr4:2:0 (2 2)
Image Size                      : 4308x2875
Megapixels                      : 12.4
```

### Korak 4: Dekodiranje Base64 stringa
Base64 je način enkodiranja teksta tako da izgleda kao niz nasumičnih karaktera. Kopirao sam enkodirani deo URL-a i nalepio ga u online Base64 dekoder. Nakon dekodiranja dobio sam čitljivu poruku.

![CanYouSee](/assets/2025/PicoCTF/CanYouSee/3.png)  
