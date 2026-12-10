"""CodeAlpha Network Sniffer.

Capture les paquets IPv4, affiche leurs métadonnées et les enregistre
dans reports/capture_log.csv. Seules les métadonnées sont conservées,
jamais le contenu des paquets.
"""

import argparse
import csv
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from scapy.all import AsyncSniffer, DNS, DNSQR, IP, TCP, UDP, conf

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
CSV_FILE = REPORT_DIR / "capture_log.csv"

FIELDS = [
    "timestamp", "src_ip", "dst_ip", "protocol",
    "src_port", "dst_port", "packet_length",
    "payload_length", "dns_query",
]
PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
FLUSH_EVERY = 200  # nombre de lignes entre deux écritures sur disque


# --------------------------------------------------------------------------
# Interfaces réseau
# --------------------------------------------------------------------------
def interface_label(iface):
    """Nom lisible d'une interface (description Windows ou nom Linux)."""
    return getattr(iface, "description", None) or iface.name


def list_interfaces(show_all=False):
    """Retourne les interfaces actives (avec une adresse IP valide)."""
    interfaces = []
    for iface in conf.ifaces.values():
        ip = getattr(iface, "ip", "") or ""
        active = ip not in ("", "0.0.0.0") and not ip.startswith("169.254.")
        if show_all or active:
            interfaces.append(iface)
    return interfaces


def print_interfaces(interfaces):
    print("\nInterfaces disponibles :")
    for index, iface in enumerate(interfaces, start=1):
        ip = getattr(iface, "ip", "") or "pas d'IP"
        print(f"{index}. {interface_label(iface)} ({ip})")


def resolve_interface(value, interfaces):
    """Retrouve une interface à partir d'un numéro ou d'un nom."""
    if value.isdigit() and 1 <= int(value) <= len(interfaces):
        return interfaces[int(value) - 1]
    wanted = value.lower()
    for iface in interfaces:
        if wanted in (iface.name.lower(), interface_label(iface).lower()):
            return iface
    for iface in interfaces:
        if wanted in interface_label(iface).lower():
            return iface
    return None


def choose_interface(interfaces):
    """Demande à l'utilisateur de choisir une interface."""
    if not interfaces:
        raise RuntimeError("Aucune interface réseau active détectée.")
    print_interfaces(interfaces)
    print("\nChoisis ta carte Wi-Fi ou Ethernet active.")
    while True:
        choice = input(
            "Numéro de l'interface (Entrée = interface par défaut) : "
        ).strip()
        if choice == "":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(interfaces):
            return interfaces[int(choice) - 1]
        print("Choix invalide. Réessaie.")


# --------------------------------------------------------------------------
# Analyse des paquets
# --------------------------------------------------------------------------
def make_handler(writer, out_file, quiet, stats):
    ts_cache = {"sec": None, "text": ""}
    counter = {"n": 0}

    def iso_time(epoch):
        """Format ISO 8601, recalculé seulement une fois par seconde."""
        sec = int(epoch)
        if sec != ts_cache["sec"]:
            ts_cache["sec"] = sec
            ts_cache["text"] = (
                datetime.fromtimestamp(sec).astimezone()
                .isoformat(timespec="seconds")
            )
        return ts_cache["text"]

    def handle(packet):
        ip = packet.getlayer(IP)
        if ip is None:
            return

        protocol = PROTO_NAMES.get(ip.proto, "IP")
        src_port = dst_port = ""
        dns_query = ""

        if ip.proto == 6:
            layer4 = packet[TCP]
            src_port, dst_port = layer4.sport, layer4.dport
        elif ip.proto == 17:
            layer4 = packet[UDP]
            src_port, dst_port = layer4.sport, layer4.dport

        # DNS : détecté sur UDP comme sur TCP
        if DNS in packet:
            protocol = "DNS"
            if DNSQR in packet:
                dns_query = packet[DNSQR].qname.decode(
                    "utf-8", errors="replace"
                ).rstrip(".")

        # Taille de la charge utile calculée depuis l'en-tête IP
        header_length = ip.ihl * 4
        payload_length = (ip.len - header_length) if ip.len \
            else len(packet) - header_length

        timestamp = iso_time(packet.time)
        writer.writerow([
            timestamp, ip.src, ip.dst, protocol, src_port, dst_port,
            len(packet), payload_length, dns_query,
        ])
        stats[protocol] += 1

        counter["n"] += 1
        if counter["n"] % FLUSH_EVERY == 0:
            out_file.flush()

        if not quiet:
            print(
                f"[{timestamp}] {protocol}: {ip.src}:{src_port} -> "
                f"{ip.dst}:{dst_port} | taille={len(packet)} octets"
                f" | données IP={payload_length} octets"
            )
            if dns_query:
                print(f"    Requête DNS : {dns_query}")

    return handle


# --------------------------------------------------------------------------
# Programme principal
# --------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="CodeAlpha Network Sniffer")
    parser.add_argument("-i", "--iface",
                        help="Interface (numéro de la liste ou nom)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Pas d'affichage console (plus rapide)")
    parser.add_argument("-f", "--filter", default="ip",
                        help="Filtre BPF (défaut : ip)")
    parser.add_argument("-a", "--all", action="store_true",
                        help="Afficher aussi les interfaces inactives")
    parser.add_argument("-l", "--list", action="store_true",
                        help="Lister les interfaces puis quitter")
    return parser.parse_args()


def print_summary(stats):
    total = sum(stats.values())
    print(f"\nPaquets capturés : {total}")
    for protocol, count in stats.most_common():
        print(f"  {protocol:<5} {count}")


def main():
    args = parse_args()

    print("=== CodeAlpha Network Sniffer ===")
    print("Capture IPv4 locale : métadonnées uniquement.")
    print("Arrêt : appuie sur Ctrl+C.")

    interfaces = list_interfaces(args.all)

    if args.list:
        print_interfaces(interfaces)
        return

    if args.iface:
        interface = resolve_interface(args.iface, interfaces)
        if interface is None:
            print(f"Interface introuvable : {args.iface}")
            print_interfaces(interfaces)
            sys.exit(1)
    else:
        interface = choose_interface(interfaces)

    name = interface_label(interface) if interface else "interface par défaut"
    print(f"\nCapture sur : {name}")
    print(f"Filtre : {args.filter}")
    print("Génère du trafic sur ton propre appareil.\n")

    stats = Counter()
    is_new = not CSV_FILE.exists() or CSV_FILE.stat().st_size == 0

    with CSV_FILE.open("a", newline="", encoding="utf-8",
                       buffering=1 << 16) as out_file:
        writer = csv.writer(out_file)
        if is_new:
            writer.writerow(FIELDS)

        sniffer = AsyncSniffer(
            iface=interface,
            filter=args.filter,
            prn=make_handler(writer, out_file, args.quiet, stats),
            store=False,
        )

        try:
            sniffer.start()
            # Boucle courte : Ctrl+C répond tout de suite, même sans trafic
            while True:
                time.sleep(0.5)
                if not sniffer.running:
                    break
            error = getattr(sniffer, "exception", None)
            if error:
                raise error
        except KeyboardInterrupt:
            print("\nCapture arrêtée par l'utilisateur.")
        except PermissionError:
            print("Permission refusée. Relance le terminal en administrateur.")
        except Exception as error:
            print(f"Erreur pendant la capture : {error}")
            print("Vérifie Npcap, l'interface choisie et les droits.")
        finally:
            if sniffer.running:
                sniffer.stop()
            out_file.flush()

    print_summary(stats)
    print(f"Journal CSV : {CSV_FILE}")


if __name__ == "__main__":
    main()