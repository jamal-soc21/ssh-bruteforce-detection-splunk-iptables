# SSH Brute-Force Detection & Containment Lab (Hydra + Splunk + iptables)

End-to-end SOC lab simulating an **SSH brute-force attack** against a Linux server, detecting and correlating the intrusion in **Splunk Enterprise**, and performing immediate incident response by blocking the attacker IP using **iptables**.

## Lab Architecture
- **Attacker (Kali Linux):** `192.168.15.131`
- **Target Server (Linux):** `192.168.15.130` (SSH on port `22`, `ufw` inactive)
- **SIEM (Windows Host):** `192.168.1.4` running Splunk Enterprise (`index=main`, `sourcetype=linux_secure`)

---

## Step-by-Step Execution & Evidence

### 1. Attack Simulation (Hydra SSH Brute Force)
Generated a short custom wordlist ending with the valid password (`linux`) and ran Hydra against `linux@192.168.15.130`:
```bash
hydra -l linux -P passwords.txt ssh://192.168.15.130 -t 4 -f -V
```
Hydra successfully recovered the valid credentials (`login: linux` / `password: linux`).

![Hydra SSH Brute Force](01_hydra_ssh_bruteforce.png)

---

### 2. Detection of Failed SSH Attempts (Splunk)
Queried Splunk for failed authentication attempts originating from the attacker IP (`192.168.15.131`):
```spl
index=main sourcetype=linux_secure "Failed password" "192.168.15.131"
```
**Result:** Detected **8** `Failed password` events.

![Splunk Failed Attempts](02_splunk_failed_attempts.png)

---

### 3. Detection of Successful Login (Splunk)
Filtered for accepted logins from the same source IP to confirm whether the brute force led to unauthorized access:
```spl
index=main sourcetype=linux_secure "Accepted password" "192.168.15.131"
```
**Result:** Detected **2** `Accepted password` events for user `linux`.

![Splunk Successful Login](03_splunk_successful_login.png)

---

### 4. Correlation & Attack Timeline (Splunk)
Correlated failed and successful authentication events to build a concise timeline confirming the brute-force-to-compromise progression:
```spl
index=main sourcetype=linux_secure "192.168.15.131" ("Failed password" OR "Accepted password")
| eval status=if(searchmatch("Accepted password"), "SUCCESS", "FAILED")
| stats count min(_time) as first_seen max(_time) as last_seen by status
| convert ctime(first_seen) ctime(last_seen)
```
**Result:** **8** `FAILED` and **2** `SUCCESS` events occurring between `01:36:46` and `01:37:02`.

![Splunk Attack Timeline](04_splunk_attack_timeline.png)

---

### 5. Incident Response & Containment (iptables)
Blocked all incoming traffic from the attacker IP (`192.168.15.131`) by inserting a `DROP` rule at the top of the `INPUT` chain:
```bash
sudo iptables -I INPUT -s 192.168.15.131 -j DROP
sudo iptables -L INPUT -n --line-numbers | head -n 5
```

![iptables IP Blocked](05_response_ip_blocked.png)

To roll back / unblock the IP after testing:
```bash
sudo iptables -D INPUT -s 192.168.15.131 -j DROP
```

---

## Recommendations & Hardening
- Enforce **SSH key-based authentication** and disable password authentication.
- Deploy **Fail2ban** to automatically ban repeated failed login sources.
- Restrict SSH access to trusted management IPs via firewall rules.
