---
layout: page
title: "Projects"
permalink: /projects/
icon: fas fa-project-diagram
order: 2
---

## clickfix-wallet-drainer-analysis-tools

Python scripts for static analysis of obfuscated and encrypted JavaScript, written for the ClickFix wallet drainer analysis.

| Script | What it does |
| :--- | :--- |
| [`capture_js.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/capture_js.py) | Captures JavaScript files from a website using Playwright |
| [`decode.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decode.py) | Decodes Base64 strings |
| [`xor.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/xor.py) | XOR brute-force |
| [`rc4.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/rc4.py) | RC4 brute-force |
| [`entropy.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/entropy.py) | Measures the entropy of Base64 blobs |
| [`double_b64.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/double_b64.py) | Checks for double Base64 encoding |
| [`hex.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/hex.py) | Decodes hex strings encoded with XOR |
| [`decrypt_final.py`](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decrypt_final.py) | Decrypts the payload encrypted with a custom stream cipher |
{: .wrap }

[Code on GitHub](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools) · [Read the analysis](/posts/advanced-clickfix-wallet-drainer-analysis-and-decryption/)
