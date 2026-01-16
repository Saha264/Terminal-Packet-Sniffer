#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <signal.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#define MAX_PACKETS 1000 // Max packets to store for inspection
//############## LLM Generated Code Begins ##############


// --- Global Variables ---

// For storing packets (Phase 4)
struct packet_storage {
    struct pcap_pkthdr header;
    u_char packet[1518]; // Max Ethernet frame size
};
struct packet_storage stored_packets[MAX_PACKETS];
int stored_packet_count = 0;
int packet_id_counter = 0;

pcap_t *handle; // Global handle for pcap session

// --- Utility Functions ---

// Hex dump utility (for Phase 2.4 and Phase 5)
void print_payload(const u_char *payload, int len) {
    int len_rem = len;
    int line_width = 16;
    int line_len;
    int offset = 0;
    const u_char *ch = payload;

    if (len <= 0) return;

    printf("    Data (%d bytes):\n", len);
    while (len_rem > 0) {
        line_len = len_rem > line_width ? line_width : len_rem;
        printf("        %04x: ", offset);
        for (int i = 0; i < line_len; i++) {
            printf("%02x ", ch[i]);
        }
        if (line_len < line_width) {
            for (int i = line_len; i < line_width; i++) {
                printf("   ");
            }
        }
        printf(" | ");
        for (int i = 0; i < line_len; i++) {
            if (isprint(ch[i])) {
                printf("%c", ch[i]);
            } else {
                printf(".");
            }
        }
        printf("\n");
        len_rem -= line_len;
        ch += line_len;
        offset += line_width;
    }
}

// Function to map port numbers to common protocols
const char* port_to_protocol(int port) {
    switch (port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        case 20:
        case 21: return "FTP";
        case 22: return "SSH";
        case 25: return "SMTP";
        default: return "Unknown";
    }
}

// --- Packet Parsing Functions (Phase 2) ---

void parse_packet(const u_char *packet, struct pcap_pkthdr *header, int packet_id, int detail_level) {
    if (detail_level == 0) { // Phase 1 output
        printf("Packet #%d | Timestamp: %ld.%06ld | Captured Length: %d bytes\n",
               packet_id, header->ts.tv_sec, header->ts.tv_usec, header->caplen);
        printf("    Raw Data (first 16 bytes):\n        ");
        for (int i = 0; i < 16 && i < header->caplen; i++) {
            printf("%02x ", packet[i]);
        }
        printf("\n");
        return;
    }

    printf("-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",
           packet_id, header->ts.tv_sec, header->ts.tv_usec, header->len);

    const struct ether_header *eth_header = (struct ether_header *)packet;
    int ethertype = ntohs(eth_header->ether_type);
    
    // --- Phase 2.1: Data Link Layer (Ethernet) ---
    printf("L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x | ",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2], eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5],
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2], eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
    const char* ethertype_str = "Unknown";
    if (ethertype == ETHERTYPE_IP) ethertype_str = "IPv4";
    else if (ethertype == ETHERTYPE_IPV6) ethertype_str = "IPv6";
    else if (ethertype == ETHERTYPE_ARP) ethertype_str = "ARP";
    printf("EtherType: %s (0x%04x)\n", ethertype_str, ethertype);

    const u_char *ip_packet = packet + sizeof(struct ether_header);
    int ip_header_len = 0;
    int transport_protocol = 0;

    // --- Phase 2.2: Network Layer ---
    if (ethertype == ETHERTYPE_IP) {
        const struct ip *ip_header = (const struct ip *)ip_packet;
        ip_header_len = ip_header->ip_hl * 4;
        transport_protocol = ip_header->ip_p;
        printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %d | TTL: %d\n",
               inet_ntoa(ip_header->ip_src), inet_ntoa(ip_header->ip_dst), transport_protocol, ip_header->ip_ttl);
        printf("    ID: 0x%04x | Total Length: %d | Header Length: %d bytes\n",
               ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), ip_header_len);
    } else if (ethertype == ETHERTYPE_IPV6) {
        const struct ip6_hdr *ip6_header = (const struct ip6_hdr *)ip_packet;
        ip_header_len = sizeof(struct ip6_hdr);
        transport_protocol = ip6_header->ip6_nxt;
        char src_ip_str[INET6_ADDRSTRLEN];
        char dst_ip_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6_header->ip6_src, src_ip_str, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &ip6_header->ip6_dst, dst_ip_str, INET6_ADDRSTRLEN);
        printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip_str, dst_ip_str);
        printf("    Next Header: %d | Hop Limit: %d | Payload Length: %d\n",
               transport_protocol, ip6_header->ip6_hlim, ntohs(ip6_header->ip6_plen));
    } else if (ethertype == ETHERTYPE_ARP) {
        const struct ether_arp *arp_header = (const struct ether_arp *)ip_packet;
        printf("L3 (ARP): Operation: %s (%d) | Sender IP: %d.%d.%d.%d | Target IP: %d.%d.%d.%d\n",
               ntohs(arp_header->ea_hdr.ar_op) == ARPOP_REQUEST ? "Request" : "Reply", ntohs(arp_header->ea_hdr.ar_op),
               arp_header->arp_spa[0], arp_header->arp_spa[1], arp_header->arp_spa[2], arp_header->arp_spa[3],
               arp_header->arp_tpa[0], arp_header->arp_tpa[1], arp_header->arp_tpa[2], arp_header->arp_tpa[3]);
    }

    if (ip_header_len == 0) return; // Not an IP packet we can parse further

    const u_char *transport_packet = ip_packet + ip_header_len;
    int src_port = 0, dst_port = 0, transport_header_len = 0;

    // --- Phase 2.3: Transport Layer ---
    if (transport_protocol == IPPROTO_TCP) {
        const struct tcphdr *tcp_header = (const struct tcphdr *)transport_packet;
        src_port = ntohs(tcp_header->th_sport);
        dst_port = ntohs(tcp_header->th_dport);
        transport_header_len = tcp_header->th_off * 4;
        printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s) | Seq: %u | Ack: %u\n",
               src_port, port_to_protocol(src_port), dst_port, port_to_protocol(dst_port),
               ntohl(tcp_header->th_seq), ntohl(tcp_header->th_ack));
        printf("    Flags: [%s%s%s%s] | Window: %d | Header Length: %d bytes\n",
               (tcp_header->th_flags & TH_SYN) ? "SYN " : "",
               (tcp_header->th_flags & TH_ACK) ? "ACK " : "",
               (tcp_header->th_flags & TH_FIN) ? "FIN " : "",
               (tcp_header->th_flags & TH_RST) ? "RST " : "",
               ntohs(tcp_header->th_win), transport_header_len);
    } else if (transport_protocol == IPPROTO_UDP) {
        const struct udphdr *udp_header = (const struct udphdr *)transport_packet;
        src_port = ntohs(udp_header->uh_sport);
        dst_port = ntohs(udp_header->uh_dport);
        transport_header_len = sizeof(struct udphdr);
        printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s) | Length: %d\n",
               src_port, port_to_protocol(src_port), dst_port, port_to_protocol(dst_port), ntohs(udp_header->uh_ulen));
    }

    // --- Phase 2.4: Payload ---
    const char* app_protocol = strcmp(port_to_protocol(src_port), "Unknown") != 0 ? port_to_protocol(src_port) : port_to_protocol(dst_port);
    const u_char *payload = transport_packet + transport_header_len;
    int payload_len = header->caplen - (sizeof(struct ether_header) + ip_header_len + transport_header_len);
    
    if (payload_len > 0) {
        printf("L7 (Payload): Identified as %s - %d bytes\n", app_protocol, payload_len);
        print_payload(payload, payload_len > 64 ? 64 : payload_len);
    }
}

// --- pcap Callback & Signal Handler ---

// Callback for pcap_loop
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    int detail_level = *(int*)args;
    packet_id_counter++;

    // Phase 4: Store packet
    if (stored_packet_count < MAX_PACKETS) {
        stored_packets[stored_packet_count].header = *header;
        memcpy(stored_packets[stored_packet_count].packet, packet, header->caplen);
        stored_packet_count++;
    }

    if (detail_level == 0) { // Phase 1
        parse_packet(packet, (struct pcap_pkthdr*)header, packet_id_counter, 0);
    } else { // Phase 2+
        parse_packet(packet, (struct pcap_pkthdr*)header, packet_id_counter, 1);
    }
}

// Ctrl+C handler
void stop_capture(int signo) {
    printf("\n[C-Shark] Capture stopped. Returning to main menu.\n");
    if (handle) {
        pcap_breakloop(handle);
    }
}

// --- Main Program Logic ---

void start_sniffing(char *dev, char *filter_exp, int detail_level) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "[C-Shark] Error: Couldn't open device %s: %s\n", dev, errbuf);
        return;
    }

    if (filter_exp != NULL) {
        if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "[C-Shark] Error: Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
            return;
        }
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "[C-Shark] Error: Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
            return;
        }
    }

    printf("[C-Shark] Starting capture on '%s'. Press Ctrl+C to stop.\n", dev);
    // Phase 4: Clear previous session
    stored_packet_count = 0;
    packet_id_counter = 0;

    pcap_loop(handle, -1, packet_handler, (u_char*)&detail_level);

    pcap_close(handle);
    handle = NULL;
}

void inspect_session() {
    if (stored_packet_count == 0) {
        printf("[C-Shark] No packets in the last session to inspect.\n");
        return;
    }

    printf("[C-Shark] Last Session Summary (%d packets):\n", stored_packet_count);
    for (int i = 0; i < stored_packet_count; i++) {
        // Just a minimal summary for selection
        printf("    ID #%d: Length %d bytes\n", i + 1, stored_packets[i].header.len);
    }

    int choice = -1;
    char input[10];
    printf("Enter Packet ID to inspect (1-%d): ", stored_packet_count);
    if (fgets(input, sizeof(input), stdin) != NULL) {
        sscanf(input, "%d", &choice);
    }

    if (choice > 0 && choice <= stored_packet_count) {
        printf("\n[C-Shark] In-depth analysis of Packet #%d:\n", choice);
        parse_packet(stored_packets[choice - 1].packet, &stored_packets[choice - 1].header, choice, 1);
        // Full hex dump for Phase 5
        printf("\n    --- Full Packet Hex Dump ---\n");
        print_payload(stored_packets[choice-1].packet, stored_packets[choice-1].header.caplen);

    } else {
        printf("[C-Shark] Invalid Packet ID.\n");
    }
}

int main() {
    pcap_if_t *alldevs, *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    int dev_count = 0;
    char *selected_dev_name = NULL;

    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");

    // Phase 1.1: Device Discovery
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "[C-Shark] Error finding devices: %s\n", errbuf);
        return 1;
    }

    printf("[C-Shark] Searching for available interfaces... Found!\n\n");
    for (dev = alldevs; dev; dev = dev->next) {
        printf("%d. %s\n", ++dev_count, dev->name);
    }

    if (dev_count == 0) {
        printf("[C-Shark] No interfaces found! Make sure libpcap is installed and you have root privileges.\n");
        return 1;
    }
    
    int choice = -1;
    char input[10];
    while (choice < 1 || choice > dev_count) {
        printf("\nSelect an interface to sniff (1-%d): ", dev_count);
        if (fgets(input, sizeof(input), stdin) == NULL) { // Ctrl+D handler
            printf("\n[C-Shark] Exiting.\n");
            return 0;
        }
        sscanf(input, "%d", &choice);
    }

    dev = alldevs;
    for (int i = 0; i < choice - 1; i++) {
        dev = dev->next;
    }
    selected_dev_name = strdup(dev->name); // Make a safe copy of the name
    pcap_freealldevs(alldevs);             // Now it's safe to free the original list

    signal(SIGINT, stop_capture); // Register Ctrl+C handler

    // Phase 1.2: Main Menu
    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", selected_dev_name);
        printf("1. Start Sniffing (Detailed Analysis)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Start Sniffing (Basic - Phase 1 Mode)\n");
        printf("5. Exit C-Shark\n");
        printf("Select an option (1-5): ");

        if (fgets(input, sizeof(input), stdin) == NULL) { // Ctrl+D handler
            printf("\n[C-Shark] Exiting.\n");
            break;
        }
        sscanf(input, "%d", &choice);

        switch (choice) {
            case 1:
                start_sniffing(selected_dev_name, NULL, 1);
                break;
            case 2: // Phase 3
                printf("Select a filter:\n");
                printf("  1. TCP\n  2. UDP\n  3. ARP\n  4. HTTP\n  5. HTTPS\n  6. DNS\n");
                printf("Enter filter choice (1-6): ");
                if (fgets(input, sizeof(input), stdin) != NULL) {
                    int filter_choice;
                    sscanf(input, "%d", &filter_choice);
                    char* filter_str = NULL;
                    switch(filter_choice) {
                        case 1: filter_str = "tcp"; break;
                        case 2: filter_str = "udp"; break;
                        case 3: filter_str = "arp"; break;
                        case 4: filter_str = "port 80"; break;
                        case 5: filter_str = "port 443"; break;
                        case 6: filter_str = "port 53"; break;
                        default: printf("[C-Shark] Invalid filter choice.\n");
                    }
                    if (filter_str) start_sniffing(selected_dev_name, filter_str, 1);
                }
                break;
            case 3: // Phase 5
                inspect_session();
                break;
            case 4: // Kept Phase 1 sniffing for reference
                start_sniffing(selected_dev_name, NULL, 0);
                break;
            case 5:
                printf("[C-Shark] Exiting. Happy hunting!\n");
                return 0;
            default:
                printf("[C-Shark] Invalid option. Please try again.\n");
        }
    }
    free(selected_dev_name);
    return 0;
}

//############## LLM Generated Code Ends ################