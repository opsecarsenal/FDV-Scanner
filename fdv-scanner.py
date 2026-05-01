import sys, os, time, re


lista_padrao = [
    "api_key", "apiKey", "api-key", "apikey", "secret", "token", "access_token",
    "bearer_token", "jwt_secret", "jwt_token", "auth_token", "authkey", "client_secret",
    "client_id", "refresh_token", "session_token", "csrf_token", "stripe_key", "paypal_key",
    "twilio_key", "sendgrid_key", "mailchimp_key", "slack_token", "discord_token",
    "telegram_token", "bot_token", "webhook_secret", "hmac_key", "encryption_key",
    "firebase", "AIza", "google_api", "gcm_sender", "google_maps_key", "google_cloud",
    "aws_access", "aws_secret", "aws_key", "aws_session_token", "s3_bucket",
    "azure_client_secret", "azure_tenant_id", "azure_client_id", "storage_account",
    "digitalocean_token", "linode_api", "vultr_api", "hetzner_token", "ovh_api",
    "password", "passwd", "pwd", "pass", "db_pass", "mysql_password", "postgres_pass",
    "redis_pass", "mongodb_uri", "mongo_uri", "db_user", "db_pass", "database_url",
    "connection_string", "jdbc_url", "oracle_pwd", "sqlserver_pass", "cassandra_pass",
    "private_key", "public_key", "ssh_key", "rsa_key", "pem_key", "cert_key",
    "ssl_key", "tls_key", "ecdh_key", "ed25519_key", "dsa_key",
    "debug", "test", "dev", "staging", "localhost", "127.0.0.1", "0.0.0.0",
    "admin", "dashboard", "internal", "staging_api", "beta", "alpha", "sandbox",
    "select", "insert", "update", "delete", "drop", "union", "from", "where",
    "salt", "pepper", "hash", "encrypt", "decrypt", "bcrypt", "argon2",
    "cloudflare_key", "netlify_key", "vercel_token", "heroku_key", "railway_token",
    "render_key", "flyio_key", "supabase_key", "planetscale_key", "cockroachdb_key",
    "algolia_key", "elasticsearch_pass", "kafka_pass", "rabbitmq_pass", "redis_sentinel"
]

v_ = "\u001B[1;31m"  # VERMELHO
a_ = "\u001B[1;34m"  # AZUL
y_ = "\u001B[1;33m"  # AMARELO
r_ = "\u001B[0;0m"   # RESET
g_ = "\u001B[1;32m"  # VERDE

def art():
    with open("banner.txt", "r") as _:
        txt = _.read()
    print(f"{v_}{txt}")
    inputs()

def inputs():
    try:
        caminho = input(f"{a_}[Path] {r_}").strip()
        if not os.path.exists(caminho):
            print(f"{v_}[!] Path não existe{r_}")
            return inputs()  # volta ao menu

        # Patterns custom
        custom_pat = input(f"{a_}[Custom patterns (.txt)?] S/N {r_}").strip().lower()
        if custom_pat == "s":
            pat_file = input(f"{a_}[Patterns .txt] {r_}").strip()
            if os.path.exists(pat_file):
                with open(pat_file, 'r', encoding='utf-8') as f:
                    lista = [line.strip() for line in f if line.strip()]
                print(f"{g_}✓ {len(lista)} patterns carregados{r_}")
            else:
                print(f"{v_}[!] Arquivo não existe, usando padrão{r_}")
                lista = lista_padrao
        else:
            lista = lista_padrao
            print(f"{g_}✓ Usando {len(lista)} patterns padrão{r_}")

        # Alvos (arquivos/nomes pra filtrar)
        alvo_input = input(f"{a_}[Alvo (nome arquivo/dir ou lista.txt)] {r_}").strip()
        if '.txt' in alvo_input.lower() and os.path.exists(alvo_input):
            with open(alvo_input, 'r', encoding='utf-8') as f:
                alvo = [line.strip() for line in f if line.strip()]
            print(f"{g_}✓ {len(alvo)} alvos da lista{r_}")
        else:
            alvo = [alvo_input]
            print(f"{g_}✓ Alvo único: {alvo_input}{r_}")

        main(caminho, lista, alvo)

    except KeyboardInterrupt:
        print(f"{y_}[i] Cancelado pelo user{r_}")
        art()
    except Exception as erro:
        print(f"{v_}[!] Erro: {r_}{str(erro)}{r_}")
        time.sleep(1)
        art()


def main(caminho, lista, alvo):
    contador_vuln = contador_file = contador_dir = 0
    inicio = time.time()
    
    try:
        for root, subdirs, files in os.walk(caminho):
            # === SCAN ARQUIVOS ===
            for alvo_item in alvo:
                for f in files:
                    if alvo_item.lower() in f.lower():
                        tgt = os.path.join(root, f)
                        try:
                            # Skip binários grandes
                            if os.path.getsize(tgt) > 10_000_000:  # 10MB
                                print(f"{y_}[SKIP] {tgt} (muito grande){r_}")
                                continue
                            
                            with open(tgt, "r", encoding='utf-8', errors='ignore') as l_:
                                content = l_.read().lower()
                            
                            # REGEX
                            vulns_encontradas = False
                            for item in lista:
                                pat = re.escape(item.lower())
                                if re.search(pat, content):
                                    secret_hint = content[content.find(item.lower()):content.find(item.lower())+20] + '...'
                                    print(f"{v_}[VULN] {g_}{item} → {a_}{tgt} ({y_}{secret_hint}{r_})")
                                    contador_vuln += 1
                                    vulns_encontradas = True
                                    break
                            
                            if not vulns_encontradas:
                                print(f"{v_}[SAFE] {a_}{tgt}{r_}")
                            
                            contador_file += 1
                            print()
                        
                        except UnicodeDecodeError:
                            print(f"{y_}[BIN]  {tgt} (binário){r_}")
                        except Exception:
                            pass

            # === SCAN DIRS ===
            for alvo_item in alvo:
                for d in subdirs:
                    if alvo_item.lower() in d.lower():
                        print(f"{v_}[DIR]  {g_}{os.path.join(root, d)}{r_}")
                        contador_dir += 1
                        print()
                        break

        # === REPORT FINAL ===
        fim = time.time()
        total = fim - inicio
        print(f"{g_}═{'═'*50}{r_}")
        print(f"{v_}[+] Tempo: {total:.1f}s")
        print(f"{v_}[+] VULNs: {contador_vuln}")
        print(f"{v_}[+] Arquivos: {contador_file}")
        print(f"{v_}[+] Dirs: {contador_dir}{r_}")
        print(f"{g_}═{'═'*50}{r_}")
        
        # Auto-save report
        report = input(f"{a_}[Salvar report.txt?] S/N {r_}").strip().lower()
        if report == 's':
            with open('fdv_report.txt', 'w', encoding='utf-8') as f:
                f.write(f"FDV Scanner V1 - {time.strftime('%Y-%m-%d %H:%M')}")
                f.write(f"Tempo: {total:.1f}s | VULNs: {contador_vuln} | Files: {contador_file}")
            print(f"{g_}✓ Report salvo: fdv_report.txt{r_}")
    
    except KeyboardInterrupt:
        print(f"{y_}[i] Scan cancelado{r_}")
    except Exception as erro:
        print(f"{v_}[!] Erro fatal: {r_}{str(erro)}{r_}")

if __name__ == "__main__":
    print("\u001Bc")
    art()
