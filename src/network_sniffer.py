from datetime import datetime
import csv
from pathlib import Path
from scapy.all import sniff, get_if_list, IP, TCP, UDP, ICMP, DNS, DNSQR
PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
CSV_FILE = REPORT_DIR / "capture_log.csv"
FIELDS = [
    "timestamp", "src_ip", "dst_ip", "protocol",
    "src_port", "dst_port", "packet_length",
    "payload_length", "dns_query"
]
def prepare_csv():
    """Crée le fichier CSV avec ses en-têtes s'il n'existe pas."""
    if not CSV_FILE.exists():
        with CSV_FILE.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=FIELDS)
            writer.writeheader()
def identify_protocol(packet):
    """Retourne le protocole le plus pertinent visible dans le paquet."""
    if DNS in packet:
        return "DNS"
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    return "IP"
def analyze_packet(packet):
    """Affiche les métadonnées et ajoute une ligne au journal CSV."""
    if IP not in packet:
        return
    ip_layer = packet[IP]
    protocol = identify_protocol(packet)
    src_port = ""
    dst_port = ""
    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    payload_length = len(bytes(ip_layer.payload))
    dns_query = ""
    if DNS in packet and DNSQR in packet:
        try:
            dns_query = packet[DNSQR].qname.decode(
                "utf-8", errors="replace"
            ).rstrip(".")
        except Exception:
            dns_query = "unreadable"
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    row = {
        "timestamp": timestamp,
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "packet_length": len(packet),
        "payload_length": payload_length,
        "dns_query": dns_query
    }
    print(
        f"[{timestamp}] {protocol}: "
        f"{ip_layer.src}:{src_port} -> {ip_layer.dst}:{dst_port} "
        f"| taille={len(packet)} octets"
        f" | données IP={payload_length} octets"
    )
    if dns_query:
        print(f"    Requête DNS : {dns_query}")
    with CSV_FILE.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writerow(row)

def choose_interface():
    """Affiche les interfaces connues de Scapy et demande un choix."""
    interfaces = get_if_list()
    if not interfaces:
        raise RuntimeError("Aucune interface réseau détectée par Scapy.")
    print("\nInterfaces disponibles :")
    for index, interface in enumerate(interfaces, start=1):
        print(f"{index}. {interface}")
    while True:
        choice = input(
            "\nNuméro de l'interface à utiliser "
            "(Entrée = interface par défaut) : "
        ).strip()
        if choice == "":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(interfaces):
            return interfaces[int(choice) - 1]
        print("Choix invalide. Réessaie.")
def main():
    print("=== CodeAlpha Network Sniffer ===")
    print("Capture IPv4 locale : métadonnées uniquement.")
    print("Arrêt : appuie sur Ctrl+C.\n")
    prepare_csv()
    interface = choose_interface()
    try:
        print("\nCapture démarrée. Génère du trafic sur ton propre appareil.")
        print("Filtre : ip (paquets IPv4 uniquement)\n")
        sniff(
            iface=interface,
            filter="ip",
            prn=analyze_packet,
            store=False
        )
    except KeyboardInterrupt:
        print("\nCapture arrêtée par l'utilisateur.")
    except PermissionError:
        print("Permission refusée. Relance le terminal en administrateur.")
    except Exception as error:
        print(f"Erreur pendant la capture : {error}")
        print("Vérifie Npcap, l'interface choisie et les droits.")
    print(f"Journal CSV : {CSV_FILE}")
if __name__ == "__main__":
    main()