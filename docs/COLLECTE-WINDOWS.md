# Collecte des logs : hôtes Windows

Deux méthodes, en PowerShell, selon votre mode SIEM.

## Mode ingestion native (SIEM_PROVIDER=none)

Le script `scripts/windows/enroll-ingest.ps1` lit les journaux d'événements Windows (Security, System, Application) et les envoie sur `/api/ingest`.

Exécution ponctuelle (les 10 dernières minutes) :

```powershell
.\enroll-ingest.ps1 -LoulouteUrl "https://louloute.entreprise.fr" -Token "<INGEST_TOKEN>"
```

Installation en tâche planifiée récurrente (toutes les 10 minutes) :

```powershell
.\enroll-ingest.ps1 -LoulouteUrl "https://louloute.entreprise.fr" -Token "<INGEST_TOKEN>" -Install
```

La tâche `Louloute-LogShipper` est enregistrée et s'exécute avec les privilèges nécessaires. Les événements critiques/erreurs/avertissements sont normalisés puis corrélés aux IOC.

## Mode SIEM externe (OpenSearch / Elasticsearch)

Le script `scripts/windows/enroll-winlogbeat.ps1` télécharge, configure et installe Winlogbeat comme service, en poussant vers l'index `louloute-logs-*`. Il inclut par défaut le canal Sysmon s'il est présent.

```powershell
.\enroll-winlogbeat.ps1 -SiemHost "opensearch.entreprise.fr:9200" -User "admin" -Password "<mot_de_passe>"
```

## Recommandations

Déployez Sysmon sur les hôtes sensibles pour une télémétrie riche (création de processus, connexions réseau) : Winlogbeat la remontera automatiquement. Exécutez les scripts dans une console PowerShell en tant qu'administrateur. Pour un déploiement de masse, distribuez le script et ses paramètres par GPO ou votre outil de gestion de parc.
