# Windows usage

Ky projekt punon ne Windows me Git Bash ose WSL.

## Opsioni 1: Git Bash

1. Instalo Git for Windows
2. Hape folderin e projektit
3. Right click -> Git Bash Here
4. Ekzekuto:

```bash
chmod +x install.sh
./install.sh
./bin/email-trace.sh --all examples/sample_header.txt
```

## Opsioni 2: WSL

1. Aktivizo WSL
2. Instalo Ubuntu
3. Hape Ubuntu terminal
4. Shko te folderi i projektit
5. Ekzekuto komandat si ne Linux

## Kujdes

Per PDF duhet paketa Python `reportlab`, e cila instalohet me:

```bash
python3 -m pip install -r requirements.txt
```
