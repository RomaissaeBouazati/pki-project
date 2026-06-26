from flask import Flask, render_template, request, redirect, url_for, flash, send_file
import os
from pki_utils import (
    init_root_ca, init_intermediate_ca, sign_leaf_csr, 
    get_certificates_list, revoke_certificate, verify_certificate_chain
)

app = Flask(__name__)
app.secret_key = "super_secret_key_for_mmsd_pki"  # Nécessaire pour les messages Flash de succès/erreur

# S'assurer que la PKI s'initialise dès le lancement de l'application Flask
@app.before_request
def setup_pki():
    # Cette fonction s'exécute une seule fois au premier chargement pour créer les CA si elles n'existent pas
    if not os.path.exists("root-ca/certs/root-ca.cert.pem"):
        init_root_ca()
    if not os.path.exists("intermediate-ca/certs/intermediate.cert.pem"):
        init_intermediate_ca()

@app.route('/')
def dashboard():
    """Route 1 : Tableau de bord principal"""
    # Vérification des statuts des Autorités
    root_status = "Active" if os.path.exists("root-ca/certs/root-ca.cert.pem") else "Inactive"
    intermediate_status = "Active" if os.path.exists("intermediate-ca/certs/intermediate.cert.pem") else "Inactive"
    
    # Récupération des statistiques depuis l'index (inclut désormais implicitement les structures de dates)
    certs = get_certificates_list()
    total_certs = len(certs)
    valides = len([c for c in certs if c['status'] == 'Valide'])
    revoques = total_certs - valides

    return render_template(
        'dashboard.html', 
        root_status=root_status, 
        intermediate_status=intermediate_status,
        total_certs=total_certs,
        valides=valides,
        revoques=revoques
    )

@app.route('/issue', methods=['GET', 'POST'])
def issue_cert():
    """Route 2 : Formulaire pour soumettre et signer une demande CSR"""
    if request.method == 'POST':
        csr_content = request.form.get('csr_content')
        cert_type = request.form.get('cert_type')  # 'server' ou 'client'
        common_name = request.form.get('common_name').strip().replace(" ", "_")

        if not csr_content or not common_name:
            flash("Veuillez remplir tous les champs obligatoires !", "danger")
            return redirect(url_for('issue_cert'))

        try:
            # Appel de la fonction de signature OpenSSL
            cert_path = sign_leaf_csr(csr_content, cert_type, common_name)
            flash(f"Certificat pour '{common_name}' généré et signé avec succès !", "success")
            return redirect(url_for('certificates'))
        except Exception as e:
            flash(f"Erreur lors de la signature : {str(e)}", "danger")
            return redirect(url_for('issue_cert'))

    return render_template('issue_cert.html')

@app.route('/certificates')
def certificates():
    """Route 3 : Liste complète des certificats (Transmet l'identité + les dates au template HTML)"""
    certs_list = get_certificates_list()
    return render_template('certificates.html', certs=certs_list)

@app.route('/revoke/<serial>')
def revoke(serial):
    """Route 4 : Action de révocation d'un certificat"""
    try:
        msg = revoke_certificate(serial)
        flash(msg, "success")
    except Exception as e:
        flash(f"Erreur lors de la révocation : {str(e)}", "danger")
    return redirect(url_for('certificates'))

@app.route('/download/<serial>')
def download_cert(serial):
    # On remonte d'un dossier pour quitter 'app-flask' et atteindre la vraie racine du projet
    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # Chemins absolus vers les fichiers générés par OpenSSL
    cert_path_pem = os.path.join(BASE_DIR, 'intermediate-ca', 'certs', f'{serial}.pem')
    cert_path_crt = os.path.join(BASE_DIR, 'intermediate-ca', 'certs', f'{serial}.crt')
    
    if os.path.exists(cert_path_pem):
        target_path = cert_path_pem
    elif os.path.exists(cert_path_crt):
        target_path = cert_path_crt
    else:
        # Sécurité alternative si le fichier est nommé d'après le Common Name
        flash(f"Le fichier du certificat {serial} est introuvable à l'emplacement attendu.", "danger")
        return redirect(url_for('certificates'))

    return send_file(target_path, as_attachment=True, download_name=f"certificat_{serial}.crt")

@app.route('/verify', methods=['GET', 'POST'])
def verify():
    """Route 6 : Outil de vérification de la chaîne de confiance"""
    result_message = None
    alert_type = None

    if request.method == 'POST':
        # Permet à l'utilisateur de téléverser un fichier de certificat à tester
        uploaded_file = request.files.get('cert_file')

        if uploaded_file and uploaded_file.filename != '':
            temp_path = "intermediate-ca/certs/temp_to_verify.pem"
            uploaded_file.save(temp_path)

            # Appel de la logique de vérification OpenSSL
            is_valid, msg = verify_certificate_chain(temp_path)
            result_message = msg
            alert_type = "success" if is_valid else "danger"

            # Nettoyage du fichier temporaire
            if os.path.exists(temp_path):
                os.remove(temp_path)
        else:
            result_message = "Veuillez sélectionner un fichier valide."
            alert_type = "warning"

    return render_template('verification.html', result_message=result_message, alert_type=alert_type)

if __name__ == '__main__':
    # Lancement du serveur local Flask en mode debug
    app.run(debug=True, host='0.0.0.0', port=5000)
