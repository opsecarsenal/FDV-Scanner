# FDV Scanner V1

File Disclosure Vulnerability Hunter - Encontra secrets em massa (AWS/API/DB/Crypto)

O que faz:
- 122 patterns profissionais (AWS/Stripe/DB/API/Cloud)
- Scan RECURSIVO arquivos + pastas  
- Regex matching (nao so 'in')
- Skip binarios >10MB
- Report auto-save
- Termux/Linux/Windows
- 0.5s scan (6 files/1 dir)

Demo:
[VULN] api-key -> /path/relatorio.txt (api-key.json {"sk_live": "..."})
[VULN] drop -> /path/message.txt (drop table users;)
[SAFE] /path/banner.txt

Instalacao:
git clone https://github.com/opsecarsenal/FDV-Scanner.git
cd FDV-Scanner
chmod +x fdv-scanner.py
./fdv-scanner.py

Uso:
[Path] /seu/diretorio
[Custom patterns (.txt)?] S/N 
[Alvo] txt,log,json,env,conf (ou lista.txt)

Fast mode:
./fdv-scanner.py /storage/shared txt

Patterns (122):
API: api_key, token, jwt_secret, bearer_token
Cloud: aws_secret, firebase, azure_client_secret  
DB: mysql_password, mongodb_uri, postgres_pass
Dev: debug, localhost, staging, admin
SQLi: select, drop, union, insert
+ Cloudflare, Stripe, Twilio, Slack...

Features Tecnicas:
- Regex: re.search(re.escape(item.lower()), content)
- Encoding: utf-8 + errors='ignore'  
- Performance: Skip >10MB, counter real-time
- Report: fdv_report.txt auto-save

Custom Patterns:
nano patterns.txt
api_key_prod
sk_live_stripe
DB_PASSWORD_REAL
./fdv-scanner.py  # Digita 'S'

Termux Setup:
pkg update && pkg install python git
git clone https://github.com/opsecarsenal/FDV-Scanner.git
cd FDV-Scanner && chmod +x fdv-scanner.py
termux-setup-storage
./fdv-scanner.py

Plataformas:
Android:  Termux
iOS:      jailbreak
Windows:  WSL/PowerShell  
Linux:    Native

Criado por @n30m1kr0sX

Star se curtiu
