---
title: "Advanced ClickFix Wallet Drainer on a School Website - Malware Analysis and Decryption"
date: 2026-11-14 00:00:00 +0100
categories: [infostealer]
tags: [infostealer, deobfuscation]

image:
  path: /assets/2026/clickfix/rs33.png
  alt: "ClickFix malware analysis"

description: "An in-depth malware analysis of a ClickFix campaign discovered on a compromised polytechnic school website in Serbia, revealing a custom encrypted JavaScript loader, wallet drainer functionality, and a fake Cloudflare CAPTCHA."

---

## Summary
A polytechnic school website in Serbia was compromised, and a JavaScript file implementing a ClickFix attack was discovered. This is a technique in which the victim is shown a fake CAPTCHA check that places a PowerShell command into the clipboard, which the victim then executes themselves. After the victim runs the command, the malware connects to a C2 server in the background, downloads an infostealer from it, and runs it on the victim's machine. Once activated, the infostealer collects and steals sensitive data from web browsers, including cryptocurrency data, NFTs, saved passwords, and information about active user sessions.

## Introduction
I came across a polytechnic school website in Serbia using the [whiteintel.io](https://whiteintel.io) service, a platform intended for tracking leaked data and, among other things, identifying indicators of compromise (IOC). The compromised site is being used to distribute infostealer-type malware, whose purpose is to steal sensitive data from web browsers, including saved passwords, cryptocurrency wallet data, NFTs, and information about active user sessions.

To check whether the [Sucuri SiteCheck](https://sitecheck.sucuri.net/)  service could detect the malicious content, I scanned the site. The service identified malware at a specific path on the site. I decided to investigate that path further, where I was greeted by a fake CAPTCHA check.

![Sucuri](/assets/2026/clickfix/sucuri.png)
[sitecheck.sucuri.net](https://sitecheck.sucuri.net/)

![clickfix](/assets/2026/clickfix/rs33.png)

I was interested in how the whole process works, so I decided to investigate the attack in more detail and try to identify the malicious scripts that load when the site is accessed.

The fake CAPTCHA asks the user to copy content to the clipboard, then paste it into the Windows Run dialog and execute it. In this way, the user unknowingly launches a PowerShell command that initiates infection of the computer with infostealer malware, whose goal is to steal saved data from web browsers.

According to [urlscan.io](https://urlscan.io/), an unknown and potentially suspicious domain was observed communicating with the school website immediately after it opened.

[https://urlscan.io/result/01a15c72-e06b-7471-b3af-6ef8b877081c](https://urlscan.io/result/01a15c72-e06b-7471-b3af-6ef8b877081c/)

![clickfix](/assets/2026/clickfix/rs2.png)

In addition to detecting the path of the malicious content, the service also showed me the source code of the JavaScript file. I noticed that the JavaScript was heavily masked, which made its behavior impossible to interpret simply through a standard review of the source code. To make it easier to understand its structure and functionality, I used DeepSeek AI as an aid in the analysis.

![clickfix](/assets/2026/clickfix/rs5.png)

It was determined that the script uses `String.fromCharCode()` inside a loop, which indicated the use of an XOR operation to decode the content. This was followed by `atob()` for Base64 decoding, another XOR layer, and finally `new Function()` for dynamic execution of the reconstructed code.

An additional problem was posed by the keys `_22fac` and `_d00fc`, whose purpose and values were unknown at that point, which made full understanding of the decoding mechanism difficult.

I tried to download the site's content using the wget command, but without success. Therefore, I decided to write my own Python script with DeepSeek's help, [capture_js.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/capture_js.py), using Playwright.

The goal was to use Playwright to open the site in the Chrome browser and intercept every JavaScript response loaded while browsing the page. I wanted to collect the original JavaScript resources and save them for further analysis.

---
## Playwright Script

The script opened the site in a headless Chrome browser, intercepted every HTTP response whose content-type was JavaScript, saved external `.js` files and inline `<script>` blocks, and then scanned every saved file for 17 patterns of potentially malicious code, grouped as follows:
```python
SUSPICIOUS_PATTERNS = [
    (r"atob\s*\(",                         "base64 decode (atob)"),
    (r"String\.fromCharCode\s*\(",         "fromCharCode"),
    (r"eval\s*\(",                         "eval()"),
    (r"unescape\s*\(",                     "unescape()"),
    (r"\\\\x[0-9a-f]{2}",                  "hex escape (\\xNN)"),
    (r"new\s+Function\s*\(",               "new Function()"),
    (r"\[\s*\]\s*\[\s*['\"]filter['\"]\s*\]", "filter.constructor trick"),
    (r"document\.write\s*\(",              "document.write"),
    (r"window\.location\s*=",              "location redirect"),
    (r"[A-Za-z0-9+/]{300,}={0,2}",         "long base64 blob"),
    (r"coin(hive|imp|miner)",              "cryptominer keyword"),
    (r"__cf_chl|sucuri|404javascript",     "scanner marker"),
    (r"XMLHttpRequest|fetch\s*\(",         "network request"),
    (r"document\.cookie",                  "cookie access"),
    (r"localStorage|sessionStorage",       "storage access"),
    (r"\\x[0-9a-fA-F]{2}",                 "raw \\xNN escape"),
    (r"\\u[0-9a-fA-F]{4}",                 "raw \\uNNNN escape"),
]
```
When the analysis finished, the script generated a report with the identified suspicious files. As a result, the file `028_758e36ad_api.js`, downloaded from the URL:

```bash
https://interseq(.)at/ae8ouxb9gx/api?_v=29890845
```
was found in the js_capture/ folder.

Domain analysis in [VirusTotal](https://www.virustotal.com/gui/domain/interseq.at/detection)

## Obfuscation Analysis
I tried to decrypt the JS file `028_758e36ad_api.js` in several different ways, but mostly ended up with unreadable binary content.

![clickfix](/assets/2026/clickfix/file.png)

### Base64 Decode

`Base64` is a way to represent binary data as text (letters and numbers), so the [decode.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decode.py) script first tried to decode it. The script goes through the entire JavaScript file, finds all strings longer than `100` characters that look like `base64`, tries to decode them, and saves a separate `.txt` file with the first `200` characters for each result. Five large `base64` strings, so-called `blobs`, were found in the file. In this context, a `blob` is the name for one large, uninterrupted `base64` string containing an encrypted portion of the payload; malware often splits the payload into multiple `blobs` to hide it and make analysis harder. When the script decoded all five, I got unreadable binary content.

![clickfix](/assets/2026/clickfix/base64.png)

### XOR brute-force

`XOR` is a simple operation that modifies bytes using a key. If you know the correct key, you can recover the original readable text. I identified the following candidate keys in the code: `[4, 19, 31, 35]`. However, none of them produced meaningful results, indicating that this was not a conventional single-byte `XOR` implementation.

![clickfix](/assets/2026/clickfix/xor.png)

**Script:** [xor.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/xor.py)

**Article:** [SANS – Tools for Examining XOR Obfuscation for Malware Analysis](https://www.sans.org/blog/tools-for-examining-xor-obfuscation-for-malware-analysis)

### RC4 brute-force

`RC4` is an older stream cipher that uses a relatively short key, typically consisting of a word or several bytes. I tested `57` possible keys identified in the code, but none produced a successful result. This indicated that the payload was not using a standard `RC4` implementation.

![clickfix](/assets/2026/clickfix/rc4.png)

**Script:** [rc4.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/rc4.py)

**Article:** [Bugtraq – RC4](https://seclists.org/bugtraq/1995/Mar/156)

### Entropy Analysis

`Entropy` measures the randomness of data. The higher the entropy value, the more likely the data is encrypted or compressed. The maximum possible value is `8.0`. My analysis produced an entropy value of `7.995`, which is almost the maximum. However, the readable character percentage of `38%` was too high for what I would expect from pure `AES` encryption (approximately `12%`). This made me suspect that the data might involve double `Base64` encoding.

![clickfix](/assets/2026/clickfix/entropy.png)

Script: [entropy.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/entropy.py)

**Article:** [Crypto Stack Exchange – Entropy](https://crypto.stackexchange.com/revisions/786b163c-3fdc-4a45-a2fd-74eb660e512f/view-source)

### Double Base64

`Double Base64` means that data has been encoded twice using `Base64`. The first decoding attempt should reveal another `Base64`-encoded string, which can then be decoded again. However, the tool returned the following error:

`Only base64 data is allowed`

This indicated that the second layer was not valid `Base64` data.

![clickfix](/assets/2026/clickfix/double64.png)

Script: [double_b64.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/double_b64.py)

### Hex-XOR Decoder

The code contained numerous small obfuscated strings in the following format:

`(function(){var sXXXX=KEY,h="HEX",...})()`

These strings contained hexadecimal data that was transformed using a single numeric `XOR` key.

Using the `hex.py` script, which scans for these patterns and extracts the encoded strings, I recovered `39` readable strings.

Among the decoded results were an Ethereum address and several interesting keywords:

- `setApprovalForAll`
- `signTypedData`
- `seaport`
- `permitTypehash`

This was the first strong indication that the JavaScript contained wallet-drainer functionality, although I still had no idea what was hidden inside the encrypted blobs.

**Script:** [hex.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/hex.py)

**Article:** [Microsoft Learn – How AMSI Helps](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps)

![clickfix](/assets/2026/clickfix/hex.png)

---

## Finding the Encryption Algorithm

The `decode.py` script showed that the blobs were encrypted; the next step was to discover the algorithm used for encryption. By analyzing the code of `028_758e36ad_api.js`, I noticed an interesting part at the very bottom of the file, which turned out to be the implementation of the encryption algorithm.

![clickfix](/assets/2026/clickfix/algoritam.png)

```js
(function(_935b8481) {
    var _6a355c0c = ["<BLOB>", ...],           // 5 blobs
        _c8e56d7a = [2, 3, 0, 1, 4],           // merge order
        ...
    var _d70d874f = [(248^35), (264/6), ...],  // 16-byte key
        _512d1c1b = _3005c75d.slice(0, 8),     // first 8 = IV
        _63ed71e3 = _3005c75d.slice(8);        // remainder = encrypted
    for (...) {
        // custom stream cipher
        _80c97777 = i*69 + e + ((cb<<1)&255) + ivb;
        ...
    }
})(globalThis);
```

Several key things are visible from this code:

- The five blobs are merged in the order `[2, 3, 0, 1, 4]`, not sequentially, which is additional obfuscation.
- The `16-byte` key is hidden through arithmetic expressions such as `(248^35)`, `(264/6)`, `0x8d`, where each byte of the key is calculated rather than written directly.
- The first `8 bytes` of the merged string are the `IV` (initialization vector), and the rest is the encrypted payload.
- The loop uses `i*69`, rotation, `+167`, and `XOR` with the key, which means it is a custom stream cipher — not `AES`, not `RC4`, not `ChaCha20`.

The problem was that at first glance it was not clear how expressions like `(248^35)` were calculated, whether it was `XOR`, division, or something else, but I verified that all expressions were constants and could be calculated manually.

```python
key = [
    (248 ^ 35),   # 219
    (264 // 6),   # 44
    0x8d,         # 141
    (1424 // 8),  # 178
    (245 // 5),   # 49
    (436 // 4),   # 109
    0x4,          # 4
    (840 // 4),   # 210
    (636 // 6),   # 106
    (98 ^ 19),    # 113
    (61 ^ 4),     # 57
    (2178 // 9),  # 242
    (169 ^ 31),   # 150
    0x3a,         # 58
    (107 - 65),   # 42
    0xf1          # 241
]
```

So the key is `[219, 44, 141, 178, 49, 109, 4, 210, 106, 113, 57, 242, 150, 58, 42, 241]`.

![clickfix](/assets/2026/clickfix/key.png)

The heart of the algorithm - Custom Stream Cipher

The loop generates the key stream byte by byte and XORs it with the encrypted data.

---

## Decryption of the Malware Loader

The original file `028_758e36ad_api.js` is actually a malware loader whose task is to decrypt the five `Base64` blobs located in the variable `_6a355c0c` and execute the resulting payload. Using the `decrypt_final.py` script, the decryptor finds all five blobs, merges them in a specific order `[2, 3, 0, 1, 4]`, then performs `Base64` decoding, takes the first eight bytes as the `IV`, applies the custom stream cipher algorithm with a `16-byte` key, and finally saves the decrypted content.

**Script:** [decrypt_final.py](https://github.com/VincaSec/clickfix-wallet-drainer-analysis-tools/blob/main/scripts/decrypt_final.py)

![clickfix](/assets/2026/clickfix/decrypt.png)

**Article:** [Wikipedia – Initialization Vector](https://en.wikipedia.org/wiki/Initialization_vector)

**Article:** [Crypto StackExchange – Key vs IV vs Nonce](https://crypto.stackexchange.com/questions/3965/what-is-the-main-difference-between-a-key-an-iv-and-a-nonce)

---

## What We Found in the Decrypted Payload

![clickfix](/assets/2026/clickfix/suprise.png)

### "Anti-drainer" protection

The malicious JS file is divided into two blocks:

- **"Anti-drainer"** - recognizes and removes malicious elements before they execute, and detects wallet drainers from other competing malware to prevent them from being injected into the site.

- **Malware loader** - merges five encrypted `Base64` blobs, decrypts them with a custom stream cipher, and executes the resulting payload via the `Function()` constructor, thereby launching a fake CAPTCHA on the page that leads the victim to copy a PowerShell command and execute the infection themselves.

![clickfix](/assets/2026/clickfix/anti.png)

Recognizing wallet drainers:

![clickfix](/assets/2026/clickfix/wallet.png)

Removing elements

`cut(n)` removes `<script>`, deletes its content, changes the type to `text/blocked`, and removes it from the DOM. `cutIframe(n)` does the same for `<iframe>`.

![clickfix](/assets/2026/clickfix/elements.png)

Intercepting insertBefore and MutationObserver

It intercepts every insertion of `<script>` and `<iframe>` into the DOM. If it is malicious, it does not insert it (`return n`) or removes it (`cut(n)`).

![clickfix](/assets/2026/clickfix/capture.png)

![clickfix](/assets/2026/clickfix/capture1.png)

In the encrypted JS file, there are parts of the code that are not encrypted.

The `blockEthBody` block blocks Ethereum transactions containing methods such as `eth_call`, `setApprovalForAll`, or `signTypedData`, including an Ethereum address, and whose address is not the attacker's own address. My assumption is that the attacker deliberately made it protect his ETH address while blocking the competition.

- `eth_call` - calling a smart contract function.
- `setApprovalForAll` - granting permission to spend all NFTs.
- `signTypedData` - signing a transaction.


- [ERC-6464](https://ercs.ethereum.org/ERCS/erc-6464)
- [PhishDestroy – Crypto Drainer Anatomy](https://phishdestroy.io/crypto-drainer-anatomy)
- [OneKey – ETH Provider](https://developer.onekey.so/en/connect-to-software/provider/eth/reference/)


![clickfix](/assets/2026/clickfix/smart.png)

It takes a hexadecimal string, XORs each byte with the key `16`, and returns the decoded Ethereum address:
`0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2`

![clickfix](/assets/2026/clickfix/eth.png)

![clickfix](/assets/2026/clickfix/eth1.png)

**Ethereum address:** [Etherscan](https://etherscan.io/address/0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2)

At the time of my investigation, it had no transactions and no balance.

The `strip(html)` function removes malicious `<script>` and `<iframe>` from an HTML string before they are inserted through `innerHTML` or `document.write`.

![clickfix](/assets/2026/clickfix/no_scripts.png)

### Cloudflare Fake Captcha

The variable `_S` is a large object containing translations of the fake CAPTCHA into `50+` languages. Each key (`kbd_order`, `press`, `not_robot`, `cf_checking`, etc.) represents one message, and within it are translations for all languages, from Russian, Ukrainian, and German to Chinese, Japanese, Arabic…

![clickfix](/assets/2026/clickfix/languages.png)

![clickfix](/assets/2026/clickfix/langs.png)

Here the entire HTML of the fake CAPTCHA is translated. It goes through a list of pairs (English string, key) and for each pair replaces the English string with the translated one.

![clickfix](/assets/2026/clickfix/tricks.png)

The script detects the victim's OS via `navigator.userAgent`, `navigator.platform`, `navigator.oscpu`, `navigator.userAgentData`, and `navigator.maxTouchPoints`. Then `_classifyOS()` returns `'windows'`, `'macos'`, `'linux'`, `'mobile'`, or `'unknown'`. This means the attack targets only Windows and macOS, not Linux.

![clickfix](/assets/2026/clickfix/os.png)

The script distinguishes Windows 11, 10, and 8 via `userAgent` and `platformVersion`:

- **Windows 11** has `Terminal`.
- **Windows 10** has `Windows PowerShell`.
- **Windows 8** has `Command Prompt`.

The fake CAPTCHA displays the exact name for the victim's version, which makes it more convincing.

![clickfix](/assets/2026/clickfix/os1.png)

![clickfix](/assets/2026/clickfix/os2.png)

The script shows three steps:

1. "In the menu that opens, select Terminal or press I"
2. "In the terminal verification, press Ctrl+V"
3. "Press Enter to complete"

![clickfix](/assets/2026/clickfix/press.png)

![clickfix](/assets/2026/clickfix/press1.png)

![clickfix](/assets/2026/clickfix/press2.png)

The `detectOSNow()` function collects five sources of data about the victim's operating system: `navigator.userAgent`, `navigator.platform`, `navigator.oscpu`, `navigator.maxTouchPoints`, and `navigator.userAgentData.platform`, and passes them all to the `classifyOS()` function. The goal is to determine the exact OS from as many independent sources as possible, because individual data points can be spoofed or outdated.
![clickfix](/assets/2026/clickfix/os3.png)

The `classifyOS()` function classifies the OS into one of five categories based on the collected data: `windows`, `macos`, `linux`, `mobile`, or `unknown`. It checks in order:

1. Mobile Windows
2. Windows (through four independent conditions)
3. Android/iOS
4. macOS (with a special check for iPad with a Mac user-agent)
5. Chrome OS
6. Linux

If none of the conditions is met, it returns `unknown`. The malware uses this result to display the exact command for the victim's system: `PowerShell` for Windows, `Bash` for macOS, while Linux and mobile devices get nothing because they are not targeted.

![clickfix](/assets/2026/clickfix/os5.png)

The `data-hd510c3` attribute is a unique marker that the malware places on its elements. Only this malware recognizes its elements by that attribute; other malware on the same site will not have the same marker.

![clickfix](/assets/2026/clickfix/header.png)

It sends events to the C2 server; every step of the victim is recorded.

![clickfix](/assets/2026/clickfix/c2.png)

The main boot of the malware runs as soon as the script loads and initializes the entire attack.

![clickfix](/assets/2026/clickfix/boot.png)

---

## Prevention

The ClickFix attack does not exploit a vulnerability in the browser or system; it tricks the user into executing a malicious command themselves. That is why traditional antivirus software often cannot block it, and prevention comes down to user education and technical measures at the browser and system level.

If a site asks you to press `Win+R`, `Win+X`, open `Terminal`, or paste a command into `PowerShell` in order to "verify that you are human", that is not a legitimate check. A real CAPTCHA never asks for access to the terminal, clipboard, or system commands.

### Technical measures for users

- **Change passwords on a clean device** - If you suspect infection, change passwords from another device with `2FA`; an infostealer intercepts everything you type on an infected machine.

- **Check domain reputation** - Use services such as [VirusTotal](https://www.virustotal.com/), [MXToolbox](https://mxtoolbox.com/), and [Hybrid Analysis](https://www.hybrid-analysis.com/).

- **Hardware wallet + BIP-39 passphrase** - The passphrase is memorized, not stored digitally; that is the difference between losing the seed and losing everything.

- **Wallet segregation** - Cold wallet for most funds, hot for weekly needs, burner for anything new; the cold wallet is never connected to a new dApp.

- **Weekly approval review** - [Revoke.cash](https://revoke.cash/) shows every allowance; revoke anything you do not actively use.

- **Disable extensions on the wallet profile** - Web3 runs in a separate profile without extensions. A compromised extension can read the clipboard and the wallet.

**Article:** [Mend - npm Supply Chain Attack](https://www.mend.io/blog/npm-supply-chain-attack-infiltrates-popular-packages/)

---
## Conclusion
In the end, a question remains that goes beyond code and encryption. Why did we even believe that a machine was asking us to be human? ClickFix attacks what makes us human: habit, trust, the fear of missing out. As long as we believe that the system is checking us rather than us checking it, one clipboard, one Enter, one moment of carelessness can cost us dearly. Perhaps the greatest irony is that the machine taught us not to trust machines, but the human taught us to trust words.

## Indicators of Compromise (IOC)

| Type | Indicator | Description |
| :--- | :--- | :--- |
| Domain | `interseq[.]at` | Hosts the malicious JavaScript loader |
| URL | `hxxps://interseq[.]at/ae8ouxb9gx/api?_v=29890845` | Address the loader was downloaded from |
| ETH address | `0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2` | Presumed attacker address, no transactions at the time of analysis |
| HTML attribute | `data-hd510c3` | Marker the malware places on its own elements |
{: .ioc }

_Domains, URLs and IP addresses are defanged so they cannot be opened by accident._
