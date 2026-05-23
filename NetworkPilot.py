import re
import shutil
import subprocess
import ipaddress
import sys
from datetime import datetime
from pathlib import Path


APP_NAME = "Network Pilot"
APP_BANNER = r"""
d8b   db d88888b d888888b db   d8b   db  .d88b.  d8888b. db   dD      d8888b. d888888b db       .d88b.  d888888b 
888o  88 88'     `~~88~~' 88   I8I   88 .8P  Y8. 88  `8D 88 ,8P'      88  `8D   `88'   88      .8P  Y8. `~~88~~' 
88V8o 88 88ooooo    88    88   I8I   88 88    88 88oobY' 88,8P        88oodD'    88    88      88    88    88    
88 V8o88 88~~~~~    88    Y8   I8I   88 88    88 88`8b   88`8b        88~~~      88    88      88    88    88    
88  V888 88.        88    `8b d8'8b d8' `8b  d8' 88 `88. 88 `88.      88        .88.   88booo. `8b  d8'    88    
VP   V8P Y88888P    YP     `8b8' `8d8'   `Y88P'  88   YD YP   YD      88      Y888888P Y88888P  `Y88P'     YP    
"""

IS_WINDOWS = sys.platform.startswith("win")

SCAN_MODES = {
    "1": {
        "name": "quick",
        "explain": "Fast scan of common ports. Good first check.",
        "args": ["-T4", "-F"],
    },
    "2": {
        "name": "ping",
        "explain": "Find live hosts only. No port scan.",
        "args": ["-sn"],
    },
    "3": {
        "name": "service",
        "explain": "Find open ports and service versions.",
        "args": ["-T4", "-sV", "--version-light"],
    },
    "4": {
        "name": "os",
        "explain": "Try to detect OS and services. May need admin.",
        "args": ["-T4", "-O", "-sV"],
    },
    "5": {
        "name": "vuln",
        "explain": "Run Nmap vuln scripts. Only use with permission.",
        "args": ["-T4", "-sV", "--script", "vuln"],
    },
    "6": {
        "name": "udp",
        "explain": "Scan top UDP ports. Usually slower.",
        "args": ["-sU", "--top-ports", "50"],
    },
    "7": {
        "name": "full",
        "explain": "Scan all TCP ports with service detection. Slow.",
        "args": ["-T4", "-p-", "-sV"],
    },
}


def require_nmap():
    if not shutil.which("nmap"):
        raise SystemExit(
            "Nmap was not found. Install it from https://nmap.org/download.html "
            "and make sure 'nmap' is in PATH."
        )


def find_wireshark():
    wireshark = shutil.which("wireshark")
    if wireshark:
        return wireshark

    common_paths = [
        Path(r"C:\Program Files\Wireshark\Wireshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\Wireshark.exe"),
    ]
    for path in common_paths:
        if path.exists():
            return str(path)

    return None


def set_console_title():
    if IS_WINDOWS:
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleTitleW(f"{APP_NAME} - Network Toolkit")
        except OSError:
            pass


def configure_output_encoding():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass


def ask_required(prompt):
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Please enter a value.")


def ask_target():
    detected = detect_current_interface()
    if detected:
        print(f"Detected current network: {detected['network']}")
        print(f"Detected interface: {detected['interface']}")
        return choose_target(detected["network"])

    return ask_required("What IP or network are you in right now? ")


def choose_target(detected_network):
    print("\nUse detected network or change it?")
    print(f"  1. Use detected - {detected_network}")
    print("  2. Change IP/network")

    while True:
        choice = input("\nChoose 1-2: ").strip()
        if choice == "1":
            return detected_network
        if choice == "2":
            return ask_required("Enter IP, host, or network: ")
        print("Please choose 1 or 2.")


def choose_tool():
    print("\nWhat tool do you want to use?")
    print("  1. Nmap      - Scan your network for live hosts, open ports, and services.")
    print("  2. Wireshark - Open packet capture tool to watch network traffic live.")
    print("  3. ARP Table - Show devices your computer recently saw on the local network.")
    print("  4. Tracert   - Show the network hops from you to a host or IP.")

    while True:
        choice = input("\nChoose 1-4: ").strip()
        if choice == "1":
            return "nmap"
        if choice == "2":
            return "wireshark"
        if choice == "3":
            return "arp"
        if choice == "4":
            return "tracert"
        print("Please choose 1, 2, 3, or 4.")


def ask_yes_no(prompt, default=False):
    hint = "Y/n" if default else "y/N"
    answer = input(f"{prompt} ({hint}): ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def detect_current_network():
    detected = detect_current_interface()
    if detected:
        return detected["network"]
    return None


def detect_current_interface():
    if not IS_WINDOWS:
        return detect_current_interface_linux()

    try:
        output = subprocess.check_output(
            ["ipconfig"],
            text=True,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError, subprocess.SubprocessError):
        return None

    interface = None
    ip_address = None
    subnet_mask = None

    for line in output.splitlines():
        stripped = line.strip()
        if stripped and not line.startswith(" ") and stripped.endswith(":"):
            interface = clean_interface_name(stripped.rstrip(":"))
            ip_address = None
            subnet_mask = None
            continue

        if "IPv4 Address" in line:
            ip_address = line.split(":", 1)[-1].strip()
            ip_address = ip_address.replace("(Preferred)", "").strip()
            continue

        if ip_address and "Subnet Mask" in line:
            subnet_mask = line.split(":", 1)[-1].strip()
            try:
                network = ipaddress.IPv4Network(f"{ip_address}/{subnet_mask}", strict=False)
            except ValueError:
                ip_address = None
                continue

            if not network.is_loopback and not network.is_link_local:
                return {
                    "interface": interface or "Unknown interface",
                    "ip": ip_address,
                    "subnet_mask": subnet_mask,
                    "network": str(network),
                }

            ip_address = None

    return None


def detect_current_interface_linux():
    try:
        route_output = subprocess.check_output(
            ["ip", "route", "show", "default"],
            text=True,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="ignore",
        )
        interface = None
        parts = route_output.split()
        if "dev" in parts:
            interface = parts[parts.index("dev") + 1]
        if not interface:
            return None

        addr_output = subprocess.check_output(
            ["ip", "-o", "-f", "inet", "addr", "show", interface],
            text=True,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError, subprocess.SubprocessError, IndexError):
        return None

    for line in addr_output.splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue

        cidr = parts[parts.index("inet") + 1]
        try:
            interface_value = ipaddress.IPv4Interface(cidr)
        except ValueError:
            continue

        network = interface_value.network
        if not network.is_loopback and not network.is_link_local:
            return {
                "interface": interface,
                "ip": str(interface_value.ip),
                "subnet_mask": str(network.netmask),
                "network": str(network),
            }

    return None


def clean_interface_name(name):
    if " adapter " in name:
        return name.split(" adapter ", 1)[1]
    return name


def validate_target(target):
    if re.search(r'[;&|><`"]', target):
        raise SystemExit(
            "Target contains shell control characters. Use a plain host, IP, or CIDR range."
        )


def launch_wireshark(interface_name=None):
    wireshark = find_wireshark()
    if not wireshark:
        raise SystemExit(
            "Wireshark was not found. Install it from https://www.wireshark.org/download.html "
            "or add Wireshark.exe to PATH."
        )

    command = [wireshark]
    if interface_name:
        command.extend(["-i", interface_name, "-k"])

    print("\nOpening Wireshark...")
    if interface_name:
        print(f"Capture interface: {interface_name}")
    else:
        print("No matching interface found. Pick the capture interface in Wireshark.")

    print("Use it to capture and inspect packets on your network interface.")
    subprocess.Popen(command)


def show_arp_table():
    print("\nARP Table")
    print("Shows IP and MAC addresses your computer recently learned on this LAN.\n")
    sys.stdout.flush()
    command = ["arp", "-a"] if IS_WINDOWS else ["ip", "neigh"]
    try:
        subprocess.run(command, check=False)
    except OSError as error:
        raise SystemExit(f"Could not run ARP table command: {error}") from error


def run_tracert():
    target = ask_required("\nWhat host or IP do you want to trace? ")
    validate_target(target)

    print("\nTraceroute")
    print("Shows each network hop between your computer and the target.\n")
    sys.stdout.flush()

    command = ["tracert", target] if IS_WINDOWS else ["traceroute", target]
    try:
        subprocess.run(command, check=False)
    except OSError as error:
        tool_name = "tracert" if IS_WINDOWS else "traceroute"
        raise SystemExit(f"Could not run {tool_name}: {error}") from error


def interface_for_target(target, detected_interface):
    if not detected_interface:
        return None

    try:
        network = ipaddress.IPv4Network(detected_interface["network"], strict=False)
    except ValueError:
        return None

    if target == detected_interface["network"]:
        return detected_interface["interface"]

    try:
        if "/" in target:
            target_network = ipaddress.IPv4Network(target, strict=False)
            if target_network == network:
                return detected_interface["interface"]
        else:
            target_ip = ipaddress.IPv4Address(target)
            if target_ip in network:
                return detected_interface["interface"]
    except ValueError:
        return None

    return None


def choose_scan_mode():
    print("\nWhat scan do you want?")
    for key, mode in SCAN_MODES.items():
        print(f"  {key}. {mode['name']:<8} - {mode['explain']}")

    while True:
        choice = input("\nChoose 1-7: ").strip()
        if choice in SCAN_MODES:
            return SCAN_MODES[choice]
        print("Please choose a number from 1 to 7.")


def make_output_base(target, mode_name):
    output_dir = Path("scan-results")
    output_dir.mkdir(exist_ok=True)

    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", target)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return output_dir / f"{safe_target}-{mode_name}-{stamp}"


def main():
    configure_output_encoding()
    set_console_title()
    print(APP_BANNER)
    print(f"{APP_NAME} - Network Toolkit")
    print("Only scan systems you own or have explicit permission to test.\n")

    detected_interface = detect_current_interface()
    if detected_interface:
        print(f"Detected current network: {detected_interface['network']}")
        print(f"Detected interface: {detected_interface['interface']}")
    else:
        print("Could not detect current network automatically.")

    tool = choose_tool()
    if tool == "arp":
        show_arp_table()
        return
    if tool == "tracert":
        run_tracert()
        return

    if detected_interface:
        target = choose_target(detected_interface["network"])
    else:
        target = ask_required("\nWhat IP or network do you want to scan? ")

    validate_target(target)

    if tool == "wireshark":
        interface_name = interface_for_target(target, detected_interface)
        launch_wireshark(interface_name)
        return

    require_nmap()

    mode = choose_scan_mode()
    use_aggressive = ask_yes_no("\nUse aggressive scan? More info, more noise")
    save_results = ask_yes_no("Save Nmap results to files?")
    command = ["nmap", *mode["args"]]

    if use_aggressive and mode["name"] != "ping":
        command.append("-A")
    elif use_aggressive:
        print("Aggressive scan is not used with ping scan.")

    output_base = None
    if save_results:
        output_base = make_output_base(target, mode["name"])
        command.extend(["-oA", str(output_base)])

    command.append(target)

    print("\nReady to scan")
    print(f"Target: {target}")
    print(f"Scan:   {mode['name']} - {mode['explain']}")
    if output_base:
        print(f"Output: {output_base}.*")
    else:
        print("Output: not saved")
    print("\nCommand:")
    print(" ".join(command))

    print("\nRunning scan...\n")
    sys.stdout.flush()
    try:
        subprocess.run(command, check=False)
    except KeyboardInterrupt:
        print("\nScan stopped by user.")
        return

    if output_base:
        print("\nDone. Results saved as:")
        print(f"  {output_base}.nmap")
        print(f"  {output_base}.gnmap")
        print(f"  {output_base}.xml")
    else:
        print("\nDone. Results were not saved.")


if __name__ == "__main__":
    main()
