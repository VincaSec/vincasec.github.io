---
layout: page
title: "Projekti"
permalink: /projects/
icon: fas fa-project-diagram
order: 2
---

## clickfix-wallet-drainer-analysis-tools

Python skripte za statičku analizu obfuskovanog i enkriptovanog JavaScript-a, napisane za analizu ClickFix wallet drainer-a.

| Skripta | Šta radi |
| :--- | :--- |
| [`capture_js.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/capture_js.py) | Hvata JavaScript fajlove sa sajta pomoću Playwright-a |
| [`decode.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decode.py) | Dekodira Base64 stringove |
| [`xor.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/xor.py) | XOR brute-force |
| [`rc4.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/rc4.py) | RC4 brute-force |
| [`entropy.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/entropy.py) | Meri entropiju Base64 blob-ova |
| [`double_b64.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/double_b64.py) | Proverava dupli Base64 |
| [`hex.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/hex.py) | Dekodira hex stringove enkodirane XOR-om |
| [`decrypt_final.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decrypt_final.py) | Dekriptuje payload enkriptovan sopstvenom stream šifrom |
{: .wrap }

[Kod na GitHub-u](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools) · [Pročitaj analizu](/sr/posts/advanced-clickfix-wallet-drainer-analysis-and-decryption/)
