import subprocess
import os
import re
from datetime import datetime
# Chemins de base vers les configurations
ROOT_CNF = "root-ca/openssl-root.cnf"
INTERMEDIATE_CNF = "intermediate-ca/openssl-intermediate.cnf"

def init_root_ca():
    """Étape A : Génère la clé privée et le certificat auto-signé de la Root CA"""
    # 1. Génération de la clé privée de la Root (RSA 4096 bits)
    if not os.path.exists("root-ca/private/root-ca.key.pem"):
        subprocess.run([
            "openssl", "genrsa", "-out", "root-ca/private/root-ca.key.pem", "4096"
        ], check=True)
    
    # 2. Génération du certificat auto-signé (Valable 10 ans)
    if not os.path.exists("root-ca/certs/root-ca.cert.pem"):
        subprocess.run([
            "openssl", "req", "-config", ROOT_CNF,
            "-key", "root-ca/private/root-ca.key.pem",
            "-new", "-x509", "-days", "3650", "-sha256",
            "-extensions", "v3_ca",
            "-out", "root-ca/certs/root-ca.cert.pem",
            "-subj", "/C=MA/ST=Tangier/L=Tangier/O=FSTT/OU=MMSD/CN=MMSD Root CA"
        ], check=True)
    return "Root CA Initialisée avec succès !"

def init_intermediate_ca():
    """Étape B : Génère la clé, le CSR et fait signer l'Intermediate CA par la Root"""
    # 1. Génération de la clé privée de l'Intermediate (RSA 2048 bits)
    if not os.path.exists("intermediate-ca/private/intermediate.key.pem"):
        subprocess.run([
            "openssl", "genrsa", "-out", "intermediate-ca/private/intermediate.key.pem", "2048"
        ], check=True)
    
    # 2. Génération de la demande de signature (CSR) pour l'Intermediate
    if not os.path.exists("intermediate-ca/csr/intermediate.csr.pem"):
        subprocess.run([
            "openssl", "req", "-config", INTERMEDIATE_CNF,
            "-new", "-sha256",
            "-key", "intermediate-ca/private/intermediate.key.pem",
            "-out", "intermediate-ca/csr/intermediate.csr.pem",
            "-subj", "/C=MA/ST=Tangier/L=Tangier/O=FSTT/OU=MMSD/CN=MMSD Intermediate CA"
        ], check=True)
    
    # 3. La Root CA signe le CSR de l'Intermediate (Valable 3 ans / 1095 jours)
    if not os.path.exists("intermediate-ca/certs/intermediate.cert.pem"):
        subprocess.run([
            "openssl", "ca", "-config", ROOT_CNF,
            "-extensions", "v3_intermediate_ca",
            "-days", "1095", "-notext", "-md", "sha256",
            "-in", "intermediate-ca/csr/intermediate.csr.pem",
            "-out", "intermediate-ca/certs/intermediate.cert.pem",
            "-batch"  # -batch permet d'automatiser sans confirmation interactive 'y/n'
        ], check=True)
        
        # Initialisation de la première CRL vide pour l'intermédiaire
        generate_crl()
        
    return "Intermediate CA Initialisée et Signée par la Root !"

def sign_leaf_csr(csr_content, cert_type="server", common_name="client"):
    """Étape C : Reçoit un CSR texte, le stocke, le signe avec l'Intermediate CA"""
    # Sauvegarde temporaire du CSR reçu depuis l'interface Flask
    csr_path = f"intermediate-ca/csr/{common_name}.csr.pem"
    cert_path = f"intermediate-ca/certs/{common_name}.cert.pem"
    
    with open(csr_path, "w") as f:
        f.write(csr_content)
    
    # Sélection des extensions X.509 selon le type (serveur ou utilisateur)
    extensions = "server_cert" if cert_type == "server" else "usr_cert"
    
    # L'Intermediate CA signe le CSR final (Leaf)
    subprocess.run([
        "openssl", "ca", "-config", INTERMEDIATE_CNF,
        "-extensions", extensions,
        "-days", "365", "-notext", "-md", "sha256",
        "-in", csr_path,
        "-out", cert_path,
        "-batch"
    ], check=True)
    
    return cert_path

def get_certificates_list():
    """Lit le fichier index.txt de l'Intermediate pour lister les certificats émis avec leurs dates"""
    certs = []
    
    # 1. On définit le chemin absolu vers la racine du projet (un niveau au-dessus de app-flask)
    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # 2. On construit le chemin absolu vers le fichier index.txt
    index_path = os.path.join(BASE_DIR, 'intermediate-ca', 'db', 'index.txt')
    
    if os.path.exists(index_path):
        with open(index_path, "r") as f:
            for line in f:
                if not line.strip():
                    continue                
                # OpenSSL sépare strictement par des tabulations
                parts = line.strip().split('\t')
                if len(parts) >= 3:
                    status_char = parts[0]
                    status = "Valide" if status_char == "V" else "Révoqué"
                    
                    # Le DN (contenant le CN) est TOUJOURS le tout dernier élément de la ligne
                    dn = parts[-1]
                    
                    # Extraction robuste du numéro de série (4ème colonne en partant du début)
                    serial = parts[3] if len(parts) >= 4 else "unknown"

                    # 1. Extraction de la Date d'Émission (via le fichier physique .pem pour avoir l'heure locale exacte)
                    # On cherche à la racine du projet, un niveau au-dessus de 'app-flask'
                    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
                    cert_file = os.path.join(BASE_DIR, 'intermediate-ca', 'certs', f'{serial}.pem')
                    
                    date_emission = "Inconnue"
                    if os.path.exists(cert_file):
                        stat_info = os.stat(cert_file)
                        # Conversion de l'horodatage système en format lisible : JJ/MM/AAAA HH:MM
                        date_emission = datetime.fromtimestamp(stat_info.st_ctime).strftime('%d/%m/%Y %H:%M')

                    # 2. Extraction de la Date de Révocation (uniquement si le certificat est révoqué 'R')
                    date_revocation = "-"
                    if status_char == "R" and len(parts) >= 3 and parts[2]:
                        try:
                            # Le format OpenSSL est YYMMDDHHMMSSZ (ex: 260626153022Z)
                            raw_date = parts[2].split(',')[0].replace('Z', '')
                            parsed_date = datetime.strptime(raw_date, '%y%m%d%H%M%S')
                            date_revocation = parsed_date.strftime('%d/%m/%Y %H:%M')
                        except Exception:
                            date_revocation = "Révoqué"

                    # 3. Extraction propre du Common Name (CN) depuis le DN
                    cn = "unknown"
                    match = re.search(r"CN\s*=\s*([^/,\t\n]+)", dn)
                    if match:
                        cn = match.group(1).strip()
                    else:
                        if "CN=" in dn:
                            cn = dn.split("CN=")[-1].split("/")[0].strip()

                    # Envoi de toutes les données enrichies à l'application Flask
                    certs.append({
                        "status": status, 
                        "serial": serial, 
                        "cn": cn,
                        "date_emission": date_emission,
                        "date_revocation": date_revocation
                    })
    return certs
def revoke_certificate(serial_number):
    """Révoque un certificat grâce à son numéro de série et met à jour la CRL"""
    index_path = "intermediate-ca/db/index.txt"
    # Recherche du fichier certificat physique correspondant au numéro de série
    cert_file = f"intermediate-ca/certs/{serial_number}.pem"
    
    if os.path.exists(cert_file):
        # 1. Commande de révocation
        subprocess.run([
            "openssl", "ca", "-config", INTERMEDIATE_CNF,
            "-revoke", cert_file, "-batch"
        ], check=True)
        
        # 2. Mise à jour instantanée de la CRL générée
        generate_crl()
        return f"Certificat {serial_number} révoqué."
    return "Fichier de certificat introuvable."

def generate_crl():
    """Génère la liste de révocation des certificats (CRL) de l'Intermediate CA"""
    subprocess.run([
        "openssl", "ca", "-config", INTERMEDIATE_CNF,
        "-gencrl", "-out", "intermediate-ca/crl/intermediate.crl.pem"
    ], check=True)

def verify_certificate_chain(cert_path):
    """Vérifie si un certificat Leaf respecte la chaîne de confiance jusqu'à la Root"""
    # Création d'un fichier temporaire regroupant la chaîne complète (Root + Intermediate)
    chain_path = "intermediate-ca/certs/chain_bundle.pem"
    with open(chain_path, "w") as bundle:
        with open("intermediate-ca/certs/intermediate.cert.pem", "r") as f1:
            bundle.write(f1.read())
        with open("root-ca/certs/root-ca.cert.pem", "r") as f2:
            bundle.write(f2.read())
            
    # Commande de vérification OpenSSL
    result = subprocess.run([
        "openssl", "verify", "-CAfile", chain_path,
        "-CRLfile", "intermediate-ca/crl/intermediate.crl.pem",
        "-crl_check", cert_path
    ], capture_output=True, text=True)
    
    if "OK" in result.stdout:
        return True, "La chaîne de confiance est valide et le certificat est authentique."
    else:
        return False, f"Échec de la vérification : {result.stderr or result.stdout}"
