import sys
import os
import time
import re

lista_padrao = [
    # API Keys & Tokens
    "api_key", "apiKey", "api-key", "apikey", "secret", "token", "access_token", 
    "bearer_token", "jwt_secret", "jwt_token", "auth_token", "authkey",
    
    # Firebase/Google
    "firebase", "AIza", "google_api", "gcm_sender", "google_maps_key",
    
    # AWS/Azure
    "aws_access", "aws_secret", "aws_key", "azure_client_secret", "storage_account",
    
    # Passwords
    "password", "passwd", "pwd", "pass", "db_pass", "mysql_password",
    
    # Database
    "db_user", "db_pass", "database_url", "connection_string", "mongo_uri",
    
    # Configs
    "private_key", "public_key", "ssh_key", "rsa_key", "pem_key",
    
    # Debug/Dev
    "debug", "test", "dev", "staging", "localhost", "127.0.0.1",
    
    # Endpoints internos
    "admin", "dashboard", "internal", "staging_api", "beta",
    
    # SQL/Endpoints
    "select", "insert", "update", "delete", "drop", "union",
    
    # Outros
    "salt", "pepper", "hash", "encrypt", "decrypt"
]


v_ = "\033[1;31m" 
"""VERMELHO """

a_ = "\033[1;34m" 
""" AZUL """

y_ = "\033[1;33m" 
""" AMARELO """

""" RESET """
r_ = "\033[0;0m"

""" VERDE """
g_ = "\033[1;32m"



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
            return inputs() 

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
            
            for alvo_item in alvo:
                for f in files:
                    if alvo_item.lower() in f.lower():
                        tgt = os.path.join(root, f)
                        try:
                            
                            if os.path.getsize(tgt) > 10_000_000:  
                                print(f"{y_}[SKIP] {tgt} (muito grande){r_}")
                                continue
                            
                            with open(tgt, "r", encoding='utf-8', errors='ignore') as l_:
                                content = l_.read().lower()
                            
                            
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

            
            for alvo_item in alvo:
                for d in subdirs:
                    if alvo_item.lower() in d.lower():
                        print(f"{v_}[DIR]  {g_}{os.path.join(root, d)}{r_}")
                        contador_dir += 1
                        print()
                        break  

        
        fim = time.time()
        total = fim - inicio
        print(f"{g_}═{'═'*50}{r_}")
        print(f"{v_}[+] Tempo: {total:.1f}s")
        print(f"{v_}[+] VULNs: {contador_vuln}")
        print(f"{v_}[+] Arquivos: {contador_file}")
        print(f"{v_}[+] Dirs: {contador_dir}{r_}")
        print(f"{g_}═{'═'*50}{r_}")
        
        
        report = input(f"{a_}[Salvar report.txt?] S/N {r_}").strip().lower()
        if report == 's':
            with open('fdv_report.txt', 'w', encoding='utf-8') as f:
                f.write(f"Opsecarsenal FDV V1 Scan")
                f.write(f"Tempo: {total:.1f}s | VULNs: {contador_vuln} | Files: {contador_file} | Dirs: {contador_dir}")
                f.write("VULNs encontrados:" + "="*30 + "")
                
            print(f"{g_}✓ Report salvo: fdv_report.txt{r_}")
    
    except KeyboardInterrupt:
        print(f"{y_}[i] Scan cancelado{r_}")
    except Exception as erro:
        print(f"{v_}[!] Erro fatal: {r_}{str(erro)}{r_}")

if __name__ == "__main__":
    print("\u001Bc")
    art()
