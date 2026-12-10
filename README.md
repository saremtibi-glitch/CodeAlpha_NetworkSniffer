## CodeAlpha Network Sniffer

## Présentation

CodeAlpha Network Sniffer est un analyseur de trafic réseau de base développé en Python avec la bibliothèque Scapy, dans le cadre du programme de stage CodeAlpha – Cyber Security.

Ce projet permet de capturer et d'observer les paquets IPv4 circulant sur une interface réseau sélectionnée, puis d'enregistrer certaines métadonnées pour faciliter leur analyse.

## Fonctionnalités

- Capture de paquets IPv4 sur une interface réseau sélectionnée.
- Identification des protocoles TCP, UDP, ICMP et DNS.
- Extraction des adresses IP source et destination.
- Récupération des ports source et destination lorsqu'ils sont disponibles.
- Affichage des informations des paquets en temps réel dans le terminal.
- Enregistrement des métadonnées dans un fichier CSV.
- Extraction des requêtes DNS lorsqu'elles sont disponibles.

## Technologies utilisées

- Python 3
- Scapy
- Npcap (Windows)
- Wireshark (validation et observation du trafic)

## Structure du projet

CodeAlpha_NetworkSniffer/
│
├── src/
│   └── network_sniffer.py
│
├── reports/
├── screenshots/
│
├── README.md
├── requirements.txt
└── .gitignore

## Installation

1. Installer Python 3.
2. Installer Npcap sous Windows.
3. Cloner le dépôt :

git clone https://github.com/saremtibi-glitch/CodeAlpha_NetworkSniffer.git

4. Accéder au dossier :

cd CodeAlpha_NetworkSniffer

5. Créer un environnement virtuel :

python -m venv .venv

6. Activer l'environnement virtuel sous Windows :

.venv\Scripts\activate

7. Installer les dépendances :

python -m pip install -r requirements.txt

Exécution

Lancer le programme avec :

python src/network_sniffer.py

Sélectionner ensuite l'interface réseau souhaitée pour commencer la capture.

Pour arrêter la capture, appuyer sur "Ctrl + C".

## Captures d'écran

1. Project Structure

"Project Structure" (screenshots/interface_VS_CODE.png)

2. Program Execution

"Program Execution" (screenshots/Execution.png)

3. CSV Results

"CSV Results" (screenshots/resultat_CSV.png)

Utilisation responsable

Cet outil doit être utilisé uniquement sur son propre appareil ou sur un réseau pour lequel une autorisation explicite a été obtenue.

Les journaux de capture peuvent contenir des métadonnées sensibles. Il est donc important de les protéger et d'éviter leur publication sans anonymisation.

## Limites

Cet outil est un projet pédagogique destiné à la capture et à l'observation des métadonnées de paquets IPv4.

Il ne constitue pas un système de détection d'intrusion (IDS) et ne réalise pas une analyse approfondie du contenu des communications.

## Auteur

TIBIKENA Sa-Rém Joseph

Projet réalisé dans le cadre du programme CodeAlpha – Cyber Security Internship.