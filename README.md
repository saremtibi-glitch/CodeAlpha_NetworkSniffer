# CodeAlpha Network Sniffer

## Présentation

CodeAlpha Network Sniffer est un analyseur de trafic réseau de base développé en Python avec la bibliothèque Scapy, dans le cadre du programme de stage CodeAlpha – Cyber Security Internship.

Il capture les paquets IPv4 circulant sur une interface réseau sélectionnée, affiche leurs principales métadonnées en temps réel et les enregistre dans un fichier CSV pour faciliter leur analyse.

## Fonctionnalités

- Capture de paquets IPv4 sur une interface réseau sélectionnée.
- Identification des protocoles TCP, UDP, ICMP et DNS.
- Extraction des adresses IP source et destination.
- Récupération des ports source et destination lorsqu'ils sont disponibles.
- Extraction des requêtes DNS lorsqu'elles sont disponibles.
- Affichage des informations des paquets en temps réel dans le terminal.
- Enregistrement des métadonnées dans `reports/capture_log.csv`.
- Options en ligne de commande : interface (`-i`), mode silencieux (`-q`), filtre BPF (`-f`).

## Technologies utilisées

- Python 3
- Scapy
- Npcap (Windows)
- Wireshark (validation et observation du trafic)

## Structure du projet

```
CodeAlpha_NetworkSniffer/
├── src/
│   └── network_sniffer.py
├── reports/
├── screenshots/
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation

1. Installer Python 3.
2. Installer Npcap sous Windows (sous Linux, lancer le programme avec les droits root).
3. Cloner le dépôt :

   ```bash
   git clone https://github.com/saremtibi-glitch/CodeAlpha_NetworkSniffer.git
   ```

4. Accéder au dossier :

   ```bash
   cd CodeAlpha_NetworkSniffer
   ```

5. Créer un environnement virtuel :

   ```bash
   python -m venv .venv
   ```

6. Activer l'environnement virtuel sous Windows :

   ```bash
   .venv\Scripts\activate
   ```

7. Installer les dépendances :

   ```bash
   python -m pip install -r requirements.txt
   ```

## Exécution

Lancer le programme (en administrateur sous Windows) :

```bash
python src/network_sniffer.py
```

Autres exemples :

```bash
python src/network_sniffer.py -q                  # sans affichage console (plus rapide)
python src/network_sniffer.py -f "udp port 53"    # filtre BPF personnalisé
```

Pour arrêter la capture, appuyer sur `Ctrl + C`.

## Choix de l'interface réseau

Au lancement, le programme affiche la liste des interfaces détectées par Scapy.

- Choisir l'interface correspondant à la **carte Wi-Fi ou Ethernet active**.
- Appuyer sur **Entrée** pour utiliser l'interface par défaut.
- Les autres interfaces (loopback, VPN, Bluetooth, machines virtuelles) sont souvent inactives : elles ne capturent aucun trafic ou des trafics inhabituels.

> Le numéro de l'interface dépend de chaque machine. Sur mon PC de test, la bonne interface était la numéro 6.

## Dépannage

- **Aucun paquet capturé** : essayer une autre interface, et générer du trafic (ouvrir une page web, `ping` d'un site).
- **Ctrl + C sans effet immédiat (Windows)** : l'arrêt peut attendre le prochain paquet. Générer un peu de trafic.
- **Permission refusée** : relancer le terminal en administrateur et vérifier que Npcap est installé.

## Captures d'écran

**Structure du projet**

![Project Structure](screenshots/interface_VS_CODE.png)

**Exécution du programme**

![Program Execution](screenshots/Execution.png)

**Résultats CSV**

![CSV Results](screenshots/resultat_CSV.png)

## Utilisation responsable

Cet outil doit être utilisé uniquement sur son propre appareil ou sur un réseau pour lequel une autorisation explicite a été obtenue.

Seules les métadonnées sont enregistrées, jamais le contenu des paquets. Les journaux de capture peuvent toutefois contenir des informations sensibles (adresses IP, domaines visités) : il est important de les protéger et d'éviter leur publication sans anonymisation.

## Limites

Cet outil est un projet pédagogique destiné à la capture et à l'observation des métadonnées de paquets IPv4.

Il ne constitue pas un système de détection d'intrusion (IDS) et ne réalise pas d'analyse approfondie du contenu des communications.

## Auteur

TIBIKENA Sa-Rém Joseph

Projet réalisé dans le cadre du programme CodeAlpha – Cyber Security Internship.
