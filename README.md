# CodeAlpha Network Sniffer
## Présentation
Analyseur de trafic réseau de base développé en Python avec Scapy
dans le cadre du stage CodeAlpha – Cyber Security.
## Fonctionnalités
- Capture de paquets IPv4 sur une interface sélectionnée
- Identification de TCP, UDP, ICMP et DNS
- Affichage des IP source/destination et ports disponibles
- Journalisation des métadonnées dans un fichier CSV
## Technologies
- Python 3
- Scapy
- Npcap (Windows)
- Wireshark (validation)
## Installation
1. Installer Python 3 et Npcap.
2. Cloner le dépôt.
3. Créer et activer un environnement virtuel.
4. Installer les dépendances :
 `python -m pip install -r requirements.txt`
## Exécution
`python src/network_sniffer.py`
## Utilisation responsable
Utiliser uniquement sur son propre appareil ou un réseau
pour lequel une autorisation explicite a été obtenue.
Les journaux de capture peuvent contenir des métadonnées sensibles.
## Limites
Outil pédagogique de capture et d'observation IPv4.
Ce projet n'est pas un système de détection d'intrusion.

## Project Screenshots

1. Project Structure
"Project Structure" (screenshots/interface_VS_CODE.png)

2. Program Execution

"Program Execution" (screenshots/Execution.png)

3. CSV Results

"CSV Results" (screenshots/resultat_CSV.png)
## Auteur
TIBIKENA Sa-Rém Joseph