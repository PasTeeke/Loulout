# Guide de l'analyste

Ce guide s'adresse aux utilisateurs de Louloute. Ce que vous voyez dépend de vos droits : un module absent de la barre de navigation signifie que l'accès ne vous a pas été accordé.

## Se connecter

Choisissez « Compte local » ou « Active Directory » (si proposé), saisissez vos identifiants. Vous pouvez basculer entre thème clair et sombre à tout moment. La barre supérieure propose une **recherche globale** qui interroge veille, CVE, IOC, campagnes, acteurs, chasses et alertes, en respectant vos droits.

## Le tableau de bord

Il donne la photographie du moment : éléments de veille à trier, CVE critiques récentes, vulnérabilités activement exploitées (KEV), IOC actifs, campagnes actives, alertes nouvelles, chasses ouvertes. Chaque indicateur est cliquable et vous amène au module concerné. Si l'IA est activée, un bouton génère une synthèse opérationnelle de la veille récente.

## La veille

L'onglet « Flux de veille » liste les éléments collectés, triés par priorité puis par date. Filtrez par priorité ou statut, recherchez par mot-clé. Cliquez un élément pour ouvrir sa fiche : résumé (IA le cas échéant), contenu brut, lien vers la source, et changement de statut (nouveau, lu, épinglé, archivé). Si vous avez le droit de modification, le bouton « Collecter maintenant » lance une collecte immédiate de toutes les sources. Les onglets CVE, CWE et CPE donnent accès aux référentiels de vulnérabilités ; la fiche d'une CVE indique le score CVSS, le caractère exploité, les CWE associées et permet de visualiser ses corrélations.

## Le CTI Tracker

Vous y suivez les **IOC** (adresses, domaines, empreintes…), avec type, gravité, niveau de confiance, marquage TLP et rattachement éventuel à une campagne. Les **campagnes** regroupent IOC et techniques ATT&CK et se rattachent à un **acteur**. Depuis la fiche d'une campagne, vous rattachez des techniques par leur identifiant (ex. T1566) et consultez le graphe de corrélation. Les **acteurs** et les **TTP** disposent de leurs propres vues.

## Le threat hunting

Formulez une **hypothèse** de chasse, indiquez les techniques ATT&CK visées et une priorité. Dans une chasse, sauvegardez des **requêtes** et exécutez-les contre le SIEM d'un clic pour compter les correspondances, ajoutez des **notes** au fil de l'investigation, et consignez vos **conclusions**. Changez le statut au gré de l'avancement (ouvert, en cours, concluant, non concluant, clos).

## SIEM et alertes

Recherchez dans les logs via une requête (syntaxe query_string/lucene, ou champ vide pour tout voir). Les **alertes** (générées automatiquement quand un IOC apparaît dans les logs, ou créées manuellement) se filtrent par statut et gravité ; ouvrez-en une pour changer son statut et voir ses corrélations. Un même IOC sur un même hôte ne donne qu'une alerte, avec le nombre de passages. Classée « faux positif », elle ne revient pas ; « résolue », elle se rouvre si l'IOC est revu.

## Les corrélations

Le module « Corrélations » affiche un **graphe** reliant un objet à son entourage : une campagne à son acteur, ses IOC et ses techniques ; un IOC à sa campagne et aux alertes où il a été détecté ; une CVE à ses CWE et aux éléments de veille qui la mentionnent. Vous atteignez cette vue directement via le bouton « Voir les corrélations » présent sur la plupart des fiches. Les nœuds sont cliquables pour naviguer de proche en proche. Avec les droits adéquats, vous pouvez aussi créer des liens manuels entre deux objets.
