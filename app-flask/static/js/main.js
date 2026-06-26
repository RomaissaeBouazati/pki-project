// Attendre que le document HTML soit complètement chargé
document.addEventListener("DOMContentLoaded", function() {
    
    // 1. Fermeture automatique des alertes de succès après 5 secondes
    const alerts = document.querySelectorAll('.alert-success');
    alerts.forEach(function(alert) {
        setTimeout(function() {
            // Utilise l'API Bootstrap pour fermer proprement l'alerte avec l'effet de fondu
            const bsAlert = new bootstrap.Alert(alert);
            bsAlert.close();
        }, 5000); // 5000 millisecondes = 5 secondes
    });

    // 2. Animation ou effet visuel optionnel lors de la soumission d'un formulaire
    const forms = document.querySelectorAll('form');
    forms.forEach(function(form) {
        form.addEventListener('submit', function() {
            const submitBtn = form.querySelector('button[type="submit"]');
            if (submitBtn) {
                // Modifie le bouton pour montrer au professeur que le traitement OpenSSL est en cours
                submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin me-2"></i>Traitement OpenSSL cryptographique...';
                submitBtn.classList.remove('btn-primary');
                submitBtn.classList.add('btn-secondary');
            }
        });
    });
});
