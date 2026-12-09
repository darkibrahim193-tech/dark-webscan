# DARK-WEBSCAN v3.5.0 — Installation

DARK-WEBSCAN needs Python 3.9 or newer and runs without root.

## Kali NetHunter / Kali Linux / Debian / Ubuntu

```bash
apt update && apt install -y python3 python3-pip git
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
pip install -r requirements.txt --break-system-packages
python3 -m dark_webscan --help
```

## Arch Linux

```bash
sudo pacman -S python python-pip git
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
pip install -r requirements.txt --break-system-packages
python -m dark_webscan --help
```

## Linux (generic)

```bash
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m dark_webscan --help
```

## Windows

```powershell
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
py -m pip install -r requirements.txt
py -m dark_webscan --help
```

## macOS

```bash
brew install python3 git
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
pip3 install -r requirements.txt
python3 -m dark_webscan --help
```

## Termux (Android)

```bash
pkg update && pkg install -y python git
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
pip install -r requirements.txt
python -m dark_webscan --help
```

## Install as a command

```bash
pip install .
dark-webscan -u https://example.com/page?id=1
```

## First scan

```bash
dark-webscan -u https://example.com/page?id=1 --output report.html
```

The scanner asks for authorization confirmation before scanning. Answer
`y` only for systems you own or have explicit permission to test, or pass
`--confirm` to confirm in advance.
