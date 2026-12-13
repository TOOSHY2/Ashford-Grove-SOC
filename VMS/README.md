# Virtualization Infrastructure, Hardware Allocation & ISO Blueprint (`VMS/`)

<p align="center">
  <img alt="Hypervisor" src="https://img.shields.io/badge/Hypervisor-Oracle%20VirtualBox%207.2.8-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Virtual Machines" src="https://img.shields.io/badge/Virtual%20Machines-10%20Enterprise%20Nodes-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Provisioned RAM" src="https://img.shields.io/badge/Allocated%20RAM-57%20GB%20%2F%2064%20GB%20Host-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Storage" src="https://img.shields.io/badge/Lab%20Storage-415%20GB%20On--Disk%20(740%20GB%20Thin)-0F766E?style=for-the-badge&labelColor=0B1220">
  <img alt="Snapshots" src="https://img.shields.io/badge/Golden%20Snapshots-18%20Verified%20Checkpoints-0F766E?style=for-the-badge&labelColor=0B1220">
</p>

> **Purpose of This Directory:**  
> This folder documents the complete physical host baseline, virtual hardware partitioning, VirtualBox VM settings, isolated internal network wiring, golden snapshot hierarchy, and official OS ISO / SOC software download registry used to build and operate the **Ashford Grove Capital SOC Lab** (`10` enterprise VMs across `4` segmented networks).  
>  
> **Repository Hygiene Note:** Virtual disk images (`.vdi`), raw installation media (`.iso`), saved RAM states (`.sav`), UEFI NVRAM files (`.nvram`), and hypervisor logs (`VBox.log`) live exclusively on the local NVMe host (`C:\Users\toosh\Desktop\VMs\`) and are intentionally excluded from Git version control.

---

## 1. Physical Host Workstation Baseline

The entire 10-VM enterprise lab runs locally on a single high-memory workstation with zero cloud dependencies:

| Host Component | Verified Specification |
|:---|:---|
| **Processor (CPU)** | **AMD Ryzen 7 9700X** — `8` Physical Cores / `16` Logical Threads |
| **System Memory (RAM)** | **64 GB DDR5** (`61.6 GB` OS-addressable after iGPU reservation) |
| **Primary Storage** | **~1.8 TB NVMe SSD** (`C:` `1,767.7 GB` capacity — `414.9 GB` dedicated to `VMs\` + `ISOs\`) |
| **Host Operating System** | **Microsoft Windows 11 Pro** (`Version 10.0.26200`) |
| **Hypervisor** | **Oracle VirtualBox `7.2.8` (`r173730`)** with matching Guest Additions |
| **Virtualization Storage Root** | `C:\Users\toosh\Desktop\VMs\` |

---

## 2. Complete 10-VM Hardware Allocation Matrix

Every VM is right-sized to its real SOC workload — allocating heavy compute to SIEM/NSM analytics (`WAZUH-SIEM-01`, `SECURITY-ONION-01`) and domain services (`AD-DC-01`) while keeping client endpoints and perimeter routers lean:

| # | Virtual Machine | Segment & IP | Role | Guest OS | vCPU | RAM | Disk (Thin / On-Disk) | Firmware & Gfx | ParaVirt | Runtime Mode |
|---:|:---|:---|:---|:---|:---:|:---:|:---:|:---|:---:|:---|
| **01** | **`OPNsense-FW`** | `NAT` + `4` Internal GW (`.1`) | Perimeter Firewall & Core Router | FreeBSD `26.7` (64-bit) | `2` | `3 GB` | `20 GB` / `3.62 GB` | BIOS · `VBoxVGA` (`8 MB`) | `default` | **Headless** |
| **02** | **`AD-DC-01`** | `LAN-NET` (`10.10.10.10`) | Active Directory DC, DNS, GPO (`ashfordgrove.local`) | Windows Server 2022 Eval | `2` | `6 GB` | `80 GB` / `17.01 GB` | BIOS · `VBoxSVGA` (`128 MB`) | `default` | **Headless** |
| **03** | **`WAZUH-SIEM-01`** | `SOC-NET` (`10.10.30.10`) | Wazuh Manager, Indexer & Tier-1 Dashboard | Ubuntu `24.04.5` Server | `2` | `8 GB` | `120 GB` / `39.29 GB` | BIOS · `VMSVGA` (`16 MB`) | **`none`** *(NEM fix)* | **Headless** |
| **04** | **`SECURITY-ONION-01`** | `SOC-NET` + `LAN-NET` (`10.10.30.20`) | NSM, Zeek, Suricata IDS & Full PCAP | Security Onion `2.4.211` (OL) | `4` | `16 GB` | `200 GB` / `77.78 GB` | BIOS · `VMSVGA` (`32 MB`) | `kvm` | **On-Demand** |
| **05** | **`DMZ-LINUX-01`** | `DMZ-NET` (`10.10.20.10`) | Public-Facing DMZ Web Application Server | Ubuntu `24.04.5` Server | `2` | `4 GB` | `60 GB` / `5.27 GB` | BIOS · `VMSVGA` (`16 MB`) | `kvm` | **On-Demand** |
| **06** | **`EXT-ATTACKER-SIM`** | `EXT-SIM-NET` (`10.10.40.10`) | Isolated External Adversary (HTTP/DNS/SMTP Sinks) | Kali Linux `2026.2` | `2` | `4 GB` | `40 GB` / `2.92 GB` | BIOS · `VMSVGA` (`32 MB`) | `kvm` | **GUI** |
| **07** | **`COMPROMISED-HOST-01`** | `LAN-NET` (`10.10.10.103`) | Primary Victim Workstation (`michael.chen`, Sysmon) | Windows 11 `25H2` | `2` | `4 GB` | `60 GB` / `92.28 GB` | **UEFI** · `VBoxSVGA` (`128 MB`) | `default` | **GUI** |
| **08** | **`WIN-CLIENT-01`** | `LAN-NET` (`10.10.10.101`) | Corporate Employee Workstation (Lateral Target) | Windows 11 `25H2` | `2` | `4 GB` | `60 GB` / `49.60 GB` | **UEFI** · `VBoxSVGA` (`128 MB`) | `default` | **On-Demand** |
| **09** | **`WIN-CLIENT-02`** | `LAN-NET` (`10.10.10.102`) | Corporate Employee Workstation (Lateral Target) | Windows 11 `25H2` | `2` | `4 GB` | `60 GB` / `63.97 GB` | **UEFI** · `VBoxSVGA` (`128 MB`) | `default` | **On-Demand** |
| **10** | **`MGMT-GUI-TEMP`** | `LAN-NET` (`10.10.10.20`) | SOC Tier-1 Analyst Workstation (Wazuh & OPNsense UI) | Ubuntu `24.04.5` Desktop | `2` | `4 GB` | `40 GB` / `19.57 GB` | BIOS · `VMSVGA` (`128 MB`) | `kvm` | **GUI** |
| — | **TOTAL LAB FLEET** | **4 Isolated Segments** | **10 Full Enterprise Nodes** | **6 OS Families** | **`22` vCPU** | **`57 GB`** | **`740 GB` Thin / `371.3 GB` Used** | — | — | — |

> **Why On-Disk Size Can Exceed Thin Disk Capacity:** Windows 11 VMs (`COMPROMISED-HOST-01`, `WIN-CLIENT-01/02`) carry `3` differencing `.vdi` snapshots (`baseline` ➔ `pre-domain-rename` ➔ `post-domain-rename`) plus saved UEFI `.nvram` states, so combined parent + differencing VDI files total `49–92 GB` on the NVMe drive while each VM sees a `60 GB` virtual disk.

---

## 3. Operational Resource Budgeting (Active Execution Profiles)

Rather than booting all 10 VMs blindly, scenarios operate under calibrated power profiles to preserve host responsiveness and eliminate I/O contention:

| Operational Profile | Active Nodes | Active vCPUs | Active RAM | Host Headroom (`61.6 GB` Usable) | When Used |
|:---|:---|:---:|:---:|:---:|:---|
| **Profile A — Standard Purple Team (`6` VMs)** | `OPNsense-FW`, `AD-DC-01`, `WAZUH-SIEM-01` (**Headless**) + `EXT-ATTACKER-SIM`, `COMPROMISED-HOST-01`, `MGMT-GUI-TEMP` (**GUI**) | `12 / 16` | **`29 GB`** | **`+32.6 GB` free** | Phishing (`AGC-001`–`010`), Execution (`AGC-011`–`018`), Persistence, PrivEsc, Defense Evasion |
| **Profile B — Full NSM / PCAP Hunt (`7` VMs)** | Profile A + `SECURITY-ONION-01` (`16 GB`, `4 vCPU`) | `16 / 16` | **`45 GB`** | **`+16.6 GB` free** | C2 Beaconing, DNS Tunneling, Exfiltration, Suricata/Zeek Network Forensics |
| **Profile C — Lateral Movement / DMZ (`8` VMs)** | Profile A + `WIN-CLIENT-01` (`4 GB`) + `DMZ-LINUX-01` (`4 GB`) | `16 / 16` | **`37 GB`** | **`+24.6 GB` free** | DMZ Web Exploits, SMB/WMI/RDP Lateral Movement, Domain Compromise |

---

## 4. Isolated Virtual Network & Adapter Wiring Architecture

`OPNsense-FW` enforces strict **Default-Deny inter-VLAN routing** across 4 isolated VirtualBox Internal Networks — ensuring `EXT-ATTACKER-SIM` is **never** placed inside the corporate LAN and every egress packet crosses a logged firewall rule (`P14-RuleA`):

```mermaid
flowchart TB
    INET(("Host NAT<br/>NIC1 · WAN em0"))
    FW["OPNsense-FW · Core Firewall/Router<br/>3 GB RAM · 2 vCPU · 5 Virtual NICs"]

    subgraph EXT["EXT-SIM-NET · 10.10.40.0/24 (NIC5 · OPT3)"]
        KALI["EXT-ATTACKER-SIM (Kali 2026.2)<br/>10.10.40.10 · HTTP/DNS/SMTP Sinks"]
    end

    subgraph DMZ["DMZ-NET · 10.10.20.0/24 (NIC3 · OPT1)"]
        DMZL["DMZ-LINUX-01 (Ubuntu 24.04)<br/>10.10.20.10 · Public Web Tier"]
    end

    subgraph SOC["SOC-NET · 10.10.30.0/24 (NIC4 · OPT2)"]
        WAZUH["WAZUH-SIEM-01 (Ubuntu 24.04)<br/>10.10.30.10 · Manager + Dashboard"]
        SO["SECURITY-ONION-01 (2.4.211)<br/>10.10.30.20 · NIC1 SOC + NIC2 LAN Tap"]
    end

    subgraph LAN["LAN-NET · 10.10.10.0/24 (NIC2 · LAN em1)"]
        DC["AD-DC-01 (Win Server 2022)<br/>10.10.10.10 · ashfordgrove.local"]
        MGMT["MGMT-GUI-TEMP (Ubuntu Desktop)<br/>10.10.10.20 · SOC Tier-1 Console"]
        COMP["COMPROMISED-HOST-01 (Win11 25H2)<br/>10.10.10.103 · Sysmon + Wazuh Agent"]
        WC1["WIN-CLIENT-01 / 02 (Win11 25H2)<br/>10.10.10.101 – .102"]
    end

    INET --- FW
    FW --- EXT
    FW --- DMZ
    FW --- SOC
    FW --- LAN
    SO -.->|"NIC2 Passive Monitor"| LAN

    classDef fw fill:#2A1D0B,stroke:#F59E0B,color:#FEF3C7
    classDef red fill:#3B0D18,stroke:#F43F5E,color:#FFE4E6
    classDef blue fill:#0B1F2A,stroke:#2DD4BF,color:#CCFBF1
    class FW fw
    class KALI red
    class WAZUH,SO,MGMT,DC,COMP,WC1,DMZL blue
```

---

## 5. Official OS ISOs & SOC Tooling Download Registry

All operating systems and security platforms in this lab are **100% open-source or official Microsoft Evaluation images**. Total local ISO library size: **`43.58 GB`** stored under `C:\Users\toosh\Desktop\VMs\ISOs\`.

### 5.1 Operating System Installation Media (`ISOs/`)

| Folder | Exact ISO Filename | Size | Used For VM(s) | Official Download Source |
|:---|:---|:---:|:---|:---|
| `ISOs/Kali/` | `kali-linux-2026.2-installer-amd64.iso` | `4.47 GB` | `EXT-ATTACKER-SIM` | [kali.org/get-kali](https://www.kali.org/get-kali/#kali-installer-images) |
| `ISOs/OPNsense/` | `OPNsense-26.7-dvd-amd64.iso` *(+ `.bz2` `0.46 GB`)* | `1.96 GB` | `OPNsense-FW` | [opnsense.org/download](https://opnsense.org/download/) |
| `ISOs/SecurityOnion/` | `securityonion-2.4.211-20260407.iso` | `14.42 GB` | `SECURITY-ONION-01` | [github.com/Security-Onion-Solutions/securityonion](https://github.com/Security-Onion-Solutions/securityonion/wiki/Download) |
| `ISOs/Ubuntu-24.04-Desktop/` | `ubuntu-24.04.5-desktop-amd64.iso` | `5.88 GB` | `MGMT-GUI-TEMP` | [ubuntu.com/download/desktop](https://ubuntu.com/download/desktop) |
| `ISOs/Ubuntu-24.04-Server/` | `ubuntu-24.04.5-live-server-amd64.iso` | `3.80 GB` | `WAZUH-SIEM-01`, `DMZ-LINUX-01` | [ubuntu.com/download/server](https://ubuntu.com/download/server) |
| `ISOs/Windows/` | `SERVER_EVAL_x64FRE_en-us.iso` | `4.70 GB` | `AD-DC-01` | [microsoft.com/evalcenter (Windows Server 2022)](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022) |
| `ISOs/Windows/` | `Win11_25H2_English_x64_v2.iso` | `7.89 GB` | `COMPROMISED-HOST-01`, `WIN-CLIENT-01`, `WIN-CLIENT-02` | [microsoft.com/software-download/windows11](https://www.microsoft.com/en-us/software-download/windows11) |

### 5.2 Hypervisor & Core SOC Detection Stack

| Software / Component | Version / Role | Official Download / Documentation |
|:---|:---|:---|
| **Oracle VirtualBox + Extension Pack** | `7.2.8` Hypervisor & Guest Additions | [virtualbox.org/wiki/Downloads](https://www.virtualbox.org/wiki/Downloads) |
| **Wazuh All-in-One SIEM & Agents** | `4.14.x` (Manager, Indexer, OpenSearch Dashboards `2.19.5`) | [documentation.wazuh.com/quickstart](https://documentation.wazuh.com/current/quickstart.html) |
| **Microsoft Sysinternals Sysmon** | Endpoint process (`EID 1`), network (`EID 3`), file (`EID 11`), registry (`EID 13`), DNS (`EID 22`) telemetry | [learn.microsoft.com/sysinternals/downloads/sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) |
| **SwiftOnSecurity `sysmon-config`** | High-signal enterprise Sysmon XML baseline (`RuleName: EXE`, LOLBins, Temp drops) | [github.com/SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) |
| **MITRE ATT&CK Navigator** | Interactive coverage heatmap layer viewer (`attack-navigator-layer.json`) | [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/) |
| **Sigma Detection Format** | Vendor-neutral SIEM rule format (`detections/*.yml` ➔ Wazuh / Splunk / KQL) | [github.com/SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) |

---

## 6. Local Virtualization Storage Layout (`C:\Users\toosh\Desktop\VMs\`)

The physical host storage is cleanly separated into **10 isolated VM directories** (each holding its `.vbox` definition, base `.vdi`, differencing `Snapshots/`, and `Logs/`) plus one centralized `ISOs/` media archive:

```text
C:\Users\toosh\Desktop\VMs\                        (~414.9 GB total on NVMe SSD)
├── OPNsense-FW\                                   3.62 GB  (FreeBSD 26.7 Firewall · 5 NICs · 1 Snapshot)
│   ├── OPNsense-FW.vbox / OPNsense-FW.vdi
│   ├── Logs\                                      VBox.log .. VBox.log.3, VBoxHardening.log
│   └── Snapshots\                                 1 differencing .vdi (P05-OPNsense-FW-base-config)
├── AD-DC-01\                                     17.01 GB  (Windows Server 2022 DC · 3 Snapshots)
│   ├── AD-DC-01.vbox / AD-DC-01.vdi / Unattended-*
│   ├── Logs\
│   └── Snapshots\                                 3 differencing .vdi (baseline -> pre/post-domain-rename)
├── WAZUH-SIEM-01\                                39.29 GB  (Ubuntu 24.04.5 SIEM · 1 Snapshot)
│   ├── WAZUH-SIEM-01.vbox / WAZUH-SIEM-01.vdi / Unattended-*
│   ├── Logs\
│   └── Snapshots\                                 1 differencing .vdi (P07-WAZUH-SIEM-01-core-ready)
├── SECURITY-ONION-01\                            77.78 GB  (Security Onion 2.4.211 NSM · 1 Snapshot)
│   ├── SECURITY-ONION-01.vbox / SECURITY-ONION-01.vdi
│   ├── Logs\
│   └── Snapshots\                                 1 differencing .vdi (P10-SECURITY-ONION-01-base-config)
├── DMZ-LINUX-01\                                  5.27 GB  (Ubuntu 24.04.5 DMZ Web · 1 Snapshot)
│   ├── DMZ-LINUX-01.vbox / DMZ-LINUX-01.vdi / Unattended-*
│   ├── Logs\
│   └── Snapshots\                                 1 differencing .vdi (P06-DMZ-LINUX-01-base-config)
├── EXT-ATTACKER-SIM\                              2.92 GB  (Kali 2026.2 Adversary · 1 Snapshot)
│   ├── EXT-ATTACKER-SIM.vbox / EXT-ATTACKER-SIM.vdi
│   ├── Logs\
│   └── Snapshots\                                 2 differencing .vdi + .sav (PRE-P14-EXT-ATTACKER-SIM-ready)
├── COMPROMISED-HOST-01\                          92.28 GB  (Win11 25H2 Primary Victim · UEFI · 3 Snapshots)
│   ├── COMPROMISED-HOST-01.vbox / .vdi / .nvram
│   ├── Logs\
│   └── Snapshots\                                 3 differencing .vdi + 3 .nvram checkpoints
├── WIN-CLIENT-01\                                49.60 GB  (Win11 25H2 Corporate Client 01 · UEFI · 3 Snapshots)
│   ├── WIN-CLIENT-01.vbox / .vdi / .nvram
│   ├── Logs\
│   └── Snapshots\                                 3 differencing .vdi + 3 .nvram checkpoints
├── WIN-CLIENT-02\                                63.97 GB  (Win11 25H2 Corporate Client 02 · UEFI · 3 Snapshots)
│   ├── WIN-CLIENT-02.vbox / .vdi / .nvram
│   ├── Logs\
│   └── Snapshots\                                 3 differencing .vdi + 3 .nvram checkpoints
├── MGMT-GUI-TEMP\                                19.57 GB  (Ubuntu 24.04.5 SOC Analyst Console · 1 Snapshot)
│   ├── MGMT-GUI-TEMP.vbox / MGMT-GUI-TEMP.vdi / Unattended-*
│   ├── Logs\
│   └── Snapshots\                                 1 differencing .vdi (PRE-P07-MGMT-GUI-TEMP-base-config)
└── ISOs\                                         43.58 GB  (Centralized Read-Only OS Media Archive)
    ├── Kali\                                      kali-linux-2026.2-installer-amd64.iso (4.47 GB)
    ├── OPNsense\                                  OPNsense-26.7-dvd-amd64.iso (1.96 GB) + .bz2
    ├── SecurityOnion\                             securityonion-2.4.211-20260407.iso (14.42 GB)
    ├── Ubuntu-24.04-Desktop\                      ubuntu-24.04.5-desktop-amd64.iso (5.88 GB)
    ├── Ubuntu-24.04-Server\                       ubuntu-24.04.5-live-server-amd64.iso (3.80 GB)
    └── Windows\                                   SERVER_EVAL_x64FRE_en-us.iso (4.70 GB), Win11_25H2_English_x64_v2.iso (7.89 GB)
```

---

## 7. Golden Snapshot Governance & Rollback Architecture

All `10` VMs maintain clean, named milestone snapshots (`18` total) so destructive scenarios (ransomware simulation, account lockouts, log clearing, domain tampering) can be rolled back in seconds without rebuilding the lab:

| Virtual Machine | Snapshot Chain (Oldest ➔ Active Baseline) | Purpose |
|:---|:---|:---|
| `OPNsense-FW` | `P05-OPNsense-FW-base-config` | Clean 5-NIC routing, Default-Deny rules & `P14-RuleA` logging baseline |
| `DMZ-LINUX-01` | `P06-DMZ-LINUX-01-base-config` | Hardened Ubuntu 24.04 DMZ web tier before attack simulations |
| `WAZUH-SIEM-01` | `P07-WAZUH-SIEM-01-core-ready` | Clean Wazuh Manager + Indexer + Dashboard core (Tier-3 rules & dashboard layered cleanly on top) |
| `MGMT-GUI-TEMP` | `PRE-P07-MGMT-GUI-TEMP-base-config` | Clean Ubuntu Desktop SOC console with static LAN IP `10.10.10.20` |
| `AD-DC-01` | `P08-AD-DC-01-baseline-complete` ➔ `pre-domain-rename-2026-09-13` ➔ `post-domain-rename-2026-09-13` | Full Active Directory rollback across domain rename to `ashfordgrove.local` |
| `COMPROMISED-HOST-01` | `P09-COMPROMISED-HOST-01-baseline` ➔ `pre-domain-rename-2026-09-13` ➔ `post-domain-rename-2026-09-13` | Domain-joined Win11 25H2 victim with Sysmon + Wazuh Agent `004` |
| `WIN-CLIENT-01` | `P09-WIN-CLIENT-01-baseline` ➔ `pre-domain-rename-2026-09-13` ➔ `post-domain-rename-2026-09-13` | Domain-joined Win11 25H2 lateral-movement target #1 |
| `WIN-CLIENT-02` | `P09-WIN-CLIENT-02-baseline` ➔ `pre-domain-rename-2026-09-13` ➔ `post-domain-rename-2026-09-13` | Domain-joined Win11 25H2 lateral-movement target #2 |
| `SECURITY-ONION-01` | `P10-SECURITY-ONION-01-base-config` | Configured Zeek + Suricata + PCAP NSM node |
| `EXT-ATTACKER-SIM` | `PRE-P14-EXT-ATTACKER-SIM-ready` | Isolated Kali `10.10.40.10` with HTTP/DNS/SMTP Python listeners |

---

## 8. VirtualBox Tuning & Production Engineering Notes

Key low-level virtualization tuning decisions validated during live Phase-2 operations:

1. **Headless Core / GUI Client Execution Split:**  
   Core infrastructure servers (`OPNsense-FW`, `AD-DC-01`, `WAZUH-SIEM-01`) run `--type headless` to eliminate host GPU/desktop overhead, while interactive analyst, victim, and attacker workstations (`MGMT-GUI-TEMP`, `COMPROMISED-HOST-01`, `EXT-ATTACKER-SIM`) run `--type gui` for hands-on triage and live forensic screenshot capture.
2. **Staggered Boot Protocol (Zero Boot Contention):**  
   VMs boot sequentially with `20–25s` intervals between core servers (`OPNsense-FW` ➔ `AD-DC-01` ➔ `WAZUH-SIEM-01` ➔ clients) so network routing, AD DNS (`10.10.10.10`), and SIEM ingestion (`10.10.30.10:1514`) are online before endpoints initialize.
3. **Hyper-V NEM Paravirtualization Clock Fix (`WAZUH-SIEM-01`):**  
   On Windows 11 hosts where VirtualBox runs under Windows Hypervisor Platform (`NEM`), Ubuntu 24.04 with `--paravirtprovider kvm` can suffer severe `kvm-clock` / `TSC` drift (`>100s` lag triggering `systemd-logind` 3-minute watchdog kills). Switching to `--paravirtprovider none` (`VBoxManage modifyvm "WAZUH-SIEM-01" --paravirtprovider none`) eliminated the hang completely and reduced `WAZUH-SIEM-01` boot time to **`~26 seconds`**.
4. **Windows 11 25H2 Graphics & Firmware:**  
   All Windows 11 endpoints run **UEFI firmware (`EFI`)** with `VBoxSVGA` + `128 MB` VRAM for crisp 1080p desktop rendering, while Linux servers use `VMSVGA` (`16–32 MB` VRAM) and `OPNsense-FW` uses lightweight `VBoxVGA` (`8 MB`).
5. **Extended Wazuh Agent Event Channels (`COMPROMISED-HOST-01`):**  
   In addition to `Application`, `Security`, and `Microsoft-Windows-Sysmon/Operational`, the Windows Wazuh Agent (`ossec.conf`) forwards **`Microsoft-Windows-Windows Defender/Operational`** (for `AGC-018` EID `1116`/`1117` pipeline validation) and **`Microsoft-Windows-TaskScheduler/Operational`** (for `AGC-017` EID `106` COM-bypass task detection).

---

> **Related Documentation:** [Network Architecture (`docs/01-architecture.md`)](../docs/01-architecture.md) · [Wazuh SOC Dashboard & Tier-3 Rules (`docs/05-wazuh-soc-dashboard-and-rules.md`)](../docs/05-wazuh-soc-dashboard-and-rules.md) · [Main Portfolio Overview (`README.md`)](../README.md)
