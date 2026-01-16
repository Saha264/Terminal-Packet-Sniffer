---
### **README for Part B (C-Shark Sniffer)**

Copy the content below and save it as `README.md` inside your `B/` directory.

```markdown
# Project Part B: C-Shark Packet Sniffer

C-Shark is a command-line network packet sniffer developed in C. It leverages the `libpcap` library to capture live network traffic and provides a detailed, layer-by-layer dissection of the captured packets, from the Data Link Layer (L2) up to the Application Layer payload (L7).

## 📝 Features

-   **Device Discovery**: Scans and lists all available network interfaces for capture.
-   **Live Packet Capture**: Captures a live feed of network traffic on a user-selected interface.
-   **Detailed Packet Dissection**:
    -   **L2 (Ethernet)**: Parses source/destination MAC addresses and EtherType.
    -   **L3 (Network)**: Parses IPv4, IPv6, and ARP headers.
    -   **L4 (Transport)**: Parses TCP and UDP headers, identifying common ports (HTTP, HTTPS, DNS).
    -   **L7 (Payload)**: Identifies the application protocol and displays a hex dump of the payload.
-   **Packet Filtering**: Allows users to apply BPF filters to capture only specific protocols (e.g., `tcp`, `udp`, `arp`, `port 53`).
-   **Session Inspection**: Stores packets from the most recent capture session for in-depth, post-capture analysis.
-   **Graceful Controls**: Uses signal handling to stop captures with `Ctrl+C` without terminating the program.

## 🛠️ Dependencies & Compilation

### Dependencies
The project requires the `libpcap` development library. To install it on a Debian-based system (like Ubuntu):
```bash
sudo apt-get update
sudo apt-get install libpcap-dev

to compile:
make

to run:
sudo ./cshark