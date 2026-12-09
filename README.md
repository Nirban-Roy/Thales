<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:000428,100:004e92&height=180&section=header&text=Network%20Tools&fontColor=ffffff&fontSize=42&fontAlignY=35&desc=AES%2C%20SHA%20and%20WirePython&descAlignY=58" alt="Network Tools" />

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white) ![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black) ![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white) ![MQTT](https://img.shields.io/badge/MQTT-660066?style=for-the-badge&logo=mqtt&logoColor=white)

**[🚀 Live demo](https://nirban-roy.github.io/Thales/)**

</div>

Security and networking tools: a website, and the Python programs behind the ideas.

## ✨ Website tools

| Tool | What it does |
|---|---|
| 🔐 **AES Encryption** | AES-128, 192 and 256 written from scratch |
| #️⃣ **SHA Converter** | SHA-1, 256, 384 and 512 fingerprints |
| 🦈 **WirePython** | Packet list, details, header bytes and devices on your network |

## 🦈 Capture your own computer

Needs Windows and [Python 3](https://www.python.org/downloads/).

1. Open the live demo, choose **WirePython** and press **Connect my computer**, then **Download the helper**.
2. Double-click the downloaded `wirepython-helper.py`.
3. Windows asks for permission: click **Yes**.
4. Go back to the same browser tab and press **Start**.
5. Close the helper window when you finish.

The website cannot read your network by itself. The helper reads packet headers only, encrypts them and sends them to your tab through the NirbanMQTT broker. The page shows **Capturing** only when those messages arrive.

## ▶️ Run the Python programs

Install [Python 3](https://www.python.org/downloads/), download the file you want and open a terminal in its folder. No extra libraries are needed.

### 🔐 AES.py

AES encryption and decryption in the terminal. Choose 1, 2 or 3 for the key size, then type a message.

```bash
python AES.py
```

### 🛡️ NetSentinel.py

Desktop app with a packet monitor, firewall blocking and a device scanner. Windows only. Open the terminal with **Run as administrator**.

```bash
python NetSentinel.py
```

### 🦈 sniffer.py

WirePython desktop packet sniffer. Windows only. Open the terminal with **Run as administrator**.

```bash
python sniffer.py
```

> For learning. Capture only on computers and networks you are allowed to monitor.

## 🗂️ Files

```text
Thales/
index.html        the website
AES.py            AES from scratch
NetSentinel.py    network security desktop app
sniffer.py        desktop packet sniffer
```

<div align="center">

Made by **[Nirban Roy](http://www.nirbanroy.com)**

</div>
