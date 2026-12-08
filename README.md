<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:000428,100:004e92&height=180&section=header&text=AES%20From%20Scratch&fontColor=ffffff&fontSize=42&fontAlignY=35&desc=Encryption%20built%20step%20by%20step%20in%20Python&descAlignY=58" alt="AES From Scratch" />

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)

</div>

An implementation of the Advanced Encryption Standard without a cryptography library.

> For learning. Use a vetted library for real security.

## ✨ Features

| | |
|---|---|
| 🔑 **Key expansion** | Builds the round keys |
| 🔀 **AES rounds** | SubBytes, ShiftRows, MixColumns, AddRoundKey |
| ⛓️ **CBC mode** | With padding and an initialisation vector |
| ↩️ **Decryption** | Checks the message comes back |

## 🔄 How it works

```mermaid
flowchart LR
    A(["Message + key"]):::input --> B["Padding"]:::process
    B --> C["CBC + AES rounds"]:::process
    C --> D[/"Ciphertext"/]:::output
    D -. decrypt .-> A
    classDef input fill:#1D4ED8,stroke:#0B2A6F,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef process fill:#6D28D9,stroke:#3B0F7A,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef data fill:#047857,stroke:#023D2C,color:#FFFFFF,stroke-width:2px,font-weight:bold
    classDef output fill:#B45309,stroke:#5C2A04,color:#FFFFFF,stroke-width:2px,font-weight:bold
```

## ▶️ Run it

```bash
python Advanced-Encryption-Standard/AES.py
```

## 🗂️ Directory structure

```text
Thales/
└── Advanced-Encryption-Standard/
    └── AES.py
```

<div align="center">

Made by **[Nirban Roy](http://www.nirbanroy.com)**

</div>
