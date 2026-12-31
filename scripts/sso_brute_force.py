import os
import re
import time
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LOG_FILE = os.getenv(
    "KEYCLOAK_LOG_FILE",
    r"C:\Keycloak\keycloak-26.6.3\bin\KeycloakService.out.log",
)
THRESHOLD = int(os.getenv("BRUTEFORCE_THRESHOLD", "3"))
FORTIGATE_IP = os.getenv("FORTIGATE_IP", "192.168.127.1")
API_TOKEN = os.getenv("FORTIGATE_API_TOKEN", "<YOUR_FORTIGATE_API_TOKEN>")
IGNORED_IPS = {"192.168.127.1", "127.0.0.1", "0.0.0.0"}

failure_counter = {}


def extract_client_ip(line):
    ip_match = re.search(r'ipAddress="([^"]+)"', line)
    if ip_match:
        candidates = [item.strip() for item in ip_match.group(1).split(",")]
        for candidate in reversed(candidates):
            if candidate not in IGNORED_IPS:
                return candidate
    return None


def block_ip(ip, reason):
    print(f"[ALERTE] {reason} : Blocage de {ip}...")
    headers = {
        "Authorization": f"Bearer {API_TOKEN}",
        "Connection": "close",
    }
    base_url = f"http://{FORTIGATE_IP}/api/v2/cmdb"

    try:
        addr_data = {
            "json": {
                "name": f"BLOCK_{ip}",
                "subnet": f"{ip} 255.255.255.255",
                "type": "ipmask",
            }
        }
        requests.post(
            f"{base_url}/firewall/address",
            headers=headers,
            json=addr_data,
            timeout=5,
        )

        group_url = f"{base_url}/firewall/addrgrp/BLACK_LIST"
        resp = requests.get(group_url, headers=headers, timeout=5)

        if resp.status_code == 200:
            results = resp.json().get("results", {})
            if isinstance(results, list):
                members = results[0].get("member", []) if results else []
            else:
                members = results.get("member", [])

            if not any(m["name"] == f"BLOCK_{ip}" for m in members):
                members.append({"name": f"BLOCK_{ip}"})
                requests.put(
                    group_url,
                    headers=headers,
                    json={"json": {"member": members}},
                    timeout=5,
                )
                print(f"[SUCCES] {ip} ajoute au groupe BLACK_LIST.")
    except Exception as exc:
        print(f"[ERREUR] Echec critique API : {exc}")


def process_logs():
    print("--- Surveillance SSO active (Mode automatique) ---")
    while not os.path.exists(LOG_FILE):
        time.sleep(5)

    with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as log_handle:
        log_handle.seek(0, 2)
        while True:
            line = log_handle.readline()
            if not line:
                time.sleep(0.5)
                continue

            if 'type="LOGIN_ERROR"' in line:
                ip = extract_client_ip(line)
                if ip:
                    failure_counter[ip] = failure_counter.get(ip, 0) + 1
                    print(
                        f"[INFO] Echec login pour {ip} "
                        f"({failure_counter[ip]}/{THRESHOLD})"
                    )
                    if failure_counter[ip] >= THRESHOLD:
                        block_ip(ip, "Brute Force detecte")
                        failure_counter[ip] = 0
            elif 'type="LOGIN"' in line:
                ip = extract_client_ip(line)
                if ip:
                    failure_counter[ip] = 0


if __name__ == "__main__":
    process_logs()
