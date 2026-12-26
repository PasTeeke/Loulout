# Collecte des logs : hôtes Linux

Deux méthodes, selon que vous utilisez l'ingestion native de Louloute ou un moteur SIEM externe.

## Mode ingestion native (SIEM_PROVIDER=none)

Le script `scripts/linux/enroll-ingest.sh` suit des fichiers de journaux et pousse chaque nouvelle ligne sur `/api/ingest`. Il vous faut l'URL de Louloute et la valeur d'`INGEST_TOKEN`.

Exécution ponctuelle (suivi en direct) :

```bash
sudo ./enroll-ingest.sh https://louloute.entreprise.fr <INGEST_TOKEN> /var/log/auth.log /var/log/syslog
```

Installation comme service persistant (redémarre automatiquement) :

```bash
sudo INSTALL=1 ./enroll-ingest.sh https://louloute.entreprise.fr <INGEST_TOKEN> /var/log/auth.log /var/log/syslog
```

Le service systemd `louloute-ingest` est alors créé et activé. Les événements apparaissent dans l'onglet « SIEM & Alertes » et toute correspondance avec un IOC actif lève une alerte.

## Mode SIEM externe (OpenSearch / Elasticsearch)

Le script `scripts/linux/enroll-filebeat.sh` installe et configure Filebeat pour envoyer les logs vers l'index `louloute-logs-*` du moteur.

```bash
sudo ./enroll-filebeat.sh opensearch.entreprise.fr:9200 admin <mot_de_passe>
```

Il active les modules système et d'authentification, définit le motif d'index attendu par Louloute, puis démarre Filebeat. Vérifiez ensuite dans Louloute (réglages SIEM) que le moteur est bien joignable, puis recherchez vos hôtes dans l'onglet SIEM.

## Bonnes pratiques

Limitez les fichiers suivis à ce qui est pertinent (authentification, journaux applicatifs sensibles) pour maîtriser le volume. En mode natif, réservez la collecte aux hôtes clés ; pour une flotte importante, préférez un moteur externe. Ouvrez le flux réseau uniquement des collecteurs vers Louloute.
