# Veille : sources, flux RSS et résumé par IA

La veille de Louloute agrège des sources hétérogènes (flux RSS/Atom, connecteurs techniques, CERT) dans un fil unique, priorisé, dédupliqué et (si vous l'activez) résumé par IA. Cette page couvre la gestion des sources et le résumé automatique.

## Ajouter vos propres flux RSS

Dans l'onglet Veille → Sources, le bouton « Ajouter un flux RSS » ouvre un formulaire où vous saisissez un nom, l'URL du flux et une catégorie. Le bouton « Tester le flux » récupère le flux immédiatement et affiche les cinq derniers articles : vous vérifiez ainsi que l'URL est correcte et lisible avant d'enregistrer. Tout flux RSS ou Atom valide est accepté ; Louloute gère les deux formats.

## Le catalogue de sources recommandées

Le bouton « Catalogue de sources » déplie une bibliothèque d'une cinquantaine de sources cyber de référence, vérifiées et classées par catégorie : actualité et presse spécialisée (The Hacker News, BleepingComputer, KrebsOnSecurity, Dark Reading, SecurityWeek…), CERT et sources officielles (CERT-FR, CISA, SANS ISC), renseignement sur la menace des éditeurs (Unit 42, Talos, CrowdStrike, Microsoft, Mandiant, Securelist, Check Point Research, SentinelLabs, ESET, Sophos, Sekoia…), analyse d'incidents et recherche DFIR (The DFIR Report, Volexity, Intezer…), vulnérabilités et cloud (Rapid7, Qualys, Wiz, Zscaler), et les connecteurs techniques (NVD, EPSS, KEV, GHSA, MITRE ATT&CK, abuse.ch). Cochez ce qui vous intéresse et cliquez « Activer la sélection », ou « Tout activer » d'un coup. Les sources déjà présentes sont grisées pour éviter les doublons. C'est le moyen le plus rapide d'être « au courant de tout ce qui compte ».

## Import et export OPML

Si vous utilisez déjà un lecteur RSS, exportez-en la liste au format OPML et collez son contenu via « Importer OPML » : Louloute crée et active tous les flux détectés. Inversement, « Exporter OPML » télécharge l'ensemble de vos flux Louloute dans un fichier OPML standard, réutilisable ailleurs ou pour sauvegarde.

## Collecte

La collecte s'exécute automatiquement selon la planification (`LOULOUTE_FEED_HOUR`/`MINUTE`), avec un rafraîchissement léger des flux RSS entre-temps (`LOULOUTE_FEED_POLL_MINUTES`). Vous pouvez aussi déclencher une collecte immédiate : « Collecter maintenant » balaie toutes les sources actives, ou le bouton « Collecter » d'une ligne ne relance qu'une source. Chaque source affiche sa dernière exécution, le nombre d'éléments et son état (active, inactive, erreur, le détail de l'erreur est en infobulle).

## Ce que Louloute extrait automatiquement

À chaque article collecté, Louloute repère les identifiants **CVE** et les **IOC** (adresses, domaines, URLs, empreintes) présents dans le texte, lie les CVE connues et incrémente leur compteur de mentions, puis applique vos **règles de veille**. Une règle surveille un mot-clé (ou une expression) et force, en cas de correspondance, une priorité, un thème et des tags, par exemple « ransomware » → priorité élevée, ou « actively exploited » → priorité critique. Quatre règles utiles sont fournies par défaut ; gérez-les dans l'onglet dédié.

## Le résumé par IA

Quand l'IA est activée (Administration → Réglages & IA), chaque article collecté est automatiquement résumé en deux ou trois phrases orientées analyste, avec un thème, une priorité et des tags proposés. Le résumé s'affiche sous le titre dans le fil et en entier dans la fiche de l'article.

Pour les articles déjà présents sans résumé, le bouton « Résumer avec l'IA » du fil traite un lot d'un coup. Sur une fiche donnée, « Enrichir par l'IA » (ou « Ré-enrichir ») relance l'analyse d'un article précis. L'IA est facultative et n'émet aucun appel tant qu'aucune clé n'est configurée ; sans elle, la veille reste pleinement fonctionnelle (collecte, extraction d'entités, règles, priorisation), simplement sans résumé rédigé.

## Priorisation des vulnérabilités

Les CVE sont classées par un score de priorité combinant plusieurs signaux : exploitation active (présence dans la liste KEV de la CISA), probabilité d'exploitation (score EPSS), gravité (CVSS), disponibilité d'un exploit public et écho dans la veille. Le fil des CVE est trié par ce score : ce qui est réellement urgent remonte en tête, plutôt qu'un simple tri par gravité théorique.
