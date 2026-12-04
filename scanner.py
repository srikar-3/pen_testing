import ipaddress
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET

PRIVATE_RANGES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def validate_target(target):
    target = target.strip()
    if "/" in target:
        network = ipaddress.ip_network(target, strict=False)
        if network.version != 4:
            raise ValueError("Only IPv4 networks are allowed.")
        if network.num_addresses > 256:
            raise ValueError("Network size is limited to 256 addresses.")
    else:
        network = ipaddress.ip_address(target)
        if network.version != 4:
            raise ValueError("Only IPv4 addresses are allowed.")

    addresses = [str(address) for address in (ipaddress.ip_network(target, strict=False) if "/" in target else [network])]
    if not addresses or any(not is_allowed_address(address) for address in addresses):
        raise ValueError("Only loopback, private, or explicitly authorized private IPv4 targets are allowed.")
    return target


def is_allowed_address(address):
    ip = ipaddress.ip_address(address)
    return any(ip in network for network in PRIVATE_RANGES)


def parse_ports(port_text):
    ports = set()
    for section in port_text.split(","):
        section = section.strip()
        if not section:
            continue
        if "-" in section:
            start, end = section.split("-", 1)
            start, end = int(start), int(end)
            if not 1 <= start <= end <= 65535:
                raise ValueError("Port range must remain between 1 and 65535.")
            ports.update(range(start, end + 1))
        else:
            port = int(section)
            if not 1 <= port <= 65535:
                raise ValueError("Port must remain between 1 and 65535.")
            ports.add(port)
    if len(ports) > 100:
        raise ValueError("A maximum of 100 ports may be scanned.")
    return sorted(ports)


def tcp_connect_scan(target, ports):
    results = []
    for address in expand_target(target):
        host_result = {"address": address, "status": "unknown", "hostname": "", "ports": []}
        try:
            host_result["hostname"] = socket.gethostbyaddr(address)[0]
        except (socket.herror, socket.gaierror, OSError):
            host_result["hostname"] = ""

        for port in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.25)
                if sock.connect_ex((address, port)) == 0:
                    host_result["status"] = "up"
                    host_result["ports"].append({
                        "port": port,
                        "state": "open",
                        "service": socket_service_name(port),
                        "product": "",
                        "version": "",
                        "risk": preliminary_risk(port, socket_service_name(port), ""),
                    })
        if host_result["ports"]:
            host_result["status"] = "up"
        results.append(host_result)
    return results


def expand_target(target):
    if "/" in target:
        return [str(address) for address in ipaddress.ip_network(target, strict=False).hosts()]
    return [target]


def nmap_scan(target, ports):
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        raise RuntimeError("Nmap is not installed or is not available in PATH.")

    port_arg = ",".join(str(port) for port in ports)
    command = [nmap_path, "-sT", "-sV", "-Pn", "-p", port_arg, "-oX", "-", target]
    process = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if process.returncode != 0:
        raise RuntimeError(process.stderr.strip() or "Nmap scan failed.")

    root = ET.fromstring(process.stdout)
    results = []
    for host in root.findall("host"):
        address_element = host.find("address[@addrtype='ipv4']")
        if address_element is None:
            continue
        address = address_element.get("addr", "")
        if not is_allowed_address(address):
            continue
        status_element = host.find("status")
        hostname_element = host.find("hostnames/hostname")
        host_result = {
            "address": address,
            "status": status_element.get("state", "unknown") if status_element is not None else "unknown",
            "hostname": hostname_element.get("name", "") if hostname_element is not None else "",
            "ports": [],
        }
        for port_element in host.findall("ports/port"):
            state_element = port_element.find("state")
            if state_element is None or state_element.get("state") != "open":
                continue
            service_element = port_element.find("service")
            service = service_element.get("name", "unknown") if service_element is not None else "unknown"
            product = service_element.get("product", "") if service_element is not None else ""
            version = service_element.get("version", "") if service_element is not None else ""
            port = int(port_element.get("portid", "0"))
            host_result["ports"].append({
                "port": port,
                "state": "open",
                "service": service,
                "product": product,
                "version": version,
                "risk": preliminary_risk(port, service, f"{product} {version}".lower()),
            })
        results.append(host_result)
    return results


def socket_service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def preliminary_risk(port, service, details):
    text = f"{service} {details}".lower()
    if port in {21, 23, 445, 3389} or any(word in text for word in ("telnet", "ftp", "vnc", "rdp")):
        return "High"
    if port in {22, 25, 3306, 5432, 6379, 8080} or any(word in text for word in ("smtp", "database", "mysql", "postgres")):
        return "Medium"
    if port in {80, 443, 5000, 8000}:
        return "Low"
    return "Low"
