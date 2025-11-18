// #include "cshark.h"
// #include "dissect.h"

// // --- Helper Function Prototypes ---
// static void print_ipv4_flags(u_short flags);
// static void print_tcp_flags(u_char flags);
// static const char* get_service_by_port(u_short port);
// static void print_hex_ascii_line(const u_char *payload, int len, int offset);
// static void print_payload(const u_char *payload, int len, int full_dump);

// // Dissection functions for each layer
// static void print_arp_header(const u_char *packet);
// static void print_ipv4_header(const u_char *packet, int verbose);
// static void print_ipv6_header(const u_char *packet, int verbose);
// static void print_tcp_header(const u_char *packet, int ip_header_len, int total_len, int verbose);
// static void print_udp_header(const u_char *packet, int ip_header_len, int total_len, int verbose);


// void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
//     (void)user_data;

//     // Store the packet if there is space
//     if (stored_packet_count < MAX_PACKETS) {
//         stored_packet_t *sp = malloc(sizeof(stored_packet_t));
//         if (sp) {
//             sp->header = *pkthdr;
//             sp->data = malloc(pkthdr->caplen);
//             if (sp->data) {
//                 memcpy(sp->data, packet, pkthdr->caplen);
//                 packet_storage[stored_packet_count] = sp;
//                 stored_packet_count++;
//             } else {
//                 free(sp);
//             }
//         }
//     }

//     // Perform live dissection and print
//     inspect_packet(packet_storage[stored_packet_count - 1]);
// }

// void summarize_packet(const stored_packet_t *packet, int id) {
//     char time_buf[64];
//     strftime(time_buf, sizeof(time_buf), "%H:%M:%S", localtime(&packet->header.ts.tv_sec));
//     printf("ID: %-5d | Time: %s.%06d | Length: %-5d bytes | ", 
//            id, time_buf, (int)packet->header.ts.tv_usec, packet->header.len);

//     struct ether_header *eth_header = (struct ether_header *) packet->data;
//     u_short ether_type = ntohs(eth_header->ether_type);
//     const u_char *ip_packet = packet->data + sizeof(struct ether_header);

//     if (ether_type == ETHERTYPE_IP) {
//         struct ip *ip_header = (struct ip *)ip_packet;
//         char src_ip_str[INET_ADDRSTRLEN], dst_ip_str[INET_ADDRSTRLEN];
//         inet_ntop(AF_INET, &ip_header->ip_src, src_ip_str, INET_ADDRSTRLEN);
//         inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip_str, INET_ADDRSTRLEN);
//         printf("IPv4 | %s -> %s", src_ip_str, dst_ip_str);
//     } else if (ether_type == ETHERTYPE_IPV6) {
//         printf("IPv6");
//     } else if (ether_type == ETHERTYPE_ARP) {
//         printf("ARP");
//     } else {
//         printf("Unknown");
//     }
//     printf("\n");
// }

// void inspect_packet(const stored_packet_t *sp) {
//     const struct pcap_pkthdr *pkthdr = &sp->header;
//     const u_char *packet = sp->data;
//     struct ether_header *eth_header = (struct ether_header *) packet;
//     u_short ether_type = ntohs(eth_header->ether_type);

//     char time_buf[64];
//     strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&pkthdr->ts.tv_sec));

//     printf("\n-----------------------------------------\n");
//     printf("Packet #%d | Timestamp: %s.%06d | Length: %d bytes\n", 
//            packet_id++, time_buf, (int)pkthdr->ts.tv_usec, pkthdr->len);

//     printf("L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x | ",
//            eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2], eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5],
//            eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2], eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);

//     const u_char *ip_packet = packet + sizeof(struct ether_header);

//     if (ether_type == ETHERTYPE_IP) {
//         printf("EtherType: IPv4 (0x%04x)\n", ether_type);
//         print_ipv4_header(ip_packet, 1);
//     } else if (ether_type == ETHERTYPE_IPV6) {
//         printf("EtherType: IPv6 (0x%04x)\n", ether_type);
//         print_ipv6_header(ip_packet, 1);
//     } else if (ether_type == ETHERTYPE_ARP) {
//         printf("EtherType: ARP (0x%04x)\n", ether_type);
//         print_arp_header(ip_packet);
//     } else {
//         printf("EtherType: Unknown (0x%04x)\n", ether_type);
//     }
    
//     // Full hex dump for inspection
//     printf("--- Full Packet Hex Dump ---\n");
//     print_payload(packet, pkthdr->caplen, 1);
// }

// static void print_ipv4_header(const u_char *packet, int verbose) {
//     struct ip *ip_header = (struct ip *)packet;
//     int header_len = ip_header->ip_hl * 4;
//     const char *protocol_str = "Unknown";
//     char src_ip_str[INET_ADDRSTRLEN], dst_ip_str[INET_ADDRSTRLEN];

//     inet_ntop(AF_INET, &ip_header->ip_src, src_ip_str, INET_ADDRSTRLEN);
//     inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip_str, INET_ADDRSTRLEN);

//     switch(ip_header->ip_p) {
//         case IPPROTO_TCP: protocol_str = "TCP"; break;
//         case IPPROTO_UDP: protocol_str = "UDP"; break;
//         case IPPROTO_ICMP: protocol_str = "ICMP"; break;
//     }

//     printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%d) | TTL: %d\n",
//            src_ip_str, dst_ip_str, protocol_str, ip_header->ip_p, ip_header->ip_ttl);
//     if (verbose) {
//         printf("    ID: 0x%04x | Total Length: %d | Header Length: %d bytes | Flags: ",
//                ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), header_len);
//         print_ipv4_flags(ntohs(ip_header->ip_off));
//         printf("\n");
//     }

//     if (ip_header->ip_p == IPPROTO_TCP) {
//         print_tcp_header(packet, header_len, ntohs(ip_header->ip_len), verbose);
//     } else if (ip_header->ip_p == IPPROTO_UDP) {
//         print_udp_header(packet, header_len, ntohs(ip_header->ip_len), verbose);
//     }
// }

// static void print_ipv6_header(const u_char *packet, int verbose) {
//     struct ip6_hdr *ip6_header = (struct ip6_hdr *)packet;
//     char src_ip_str[INET6_ADDRSTRLEN], dst_ip_str[INET6_ADDRSTRLEN];
//     const char *next_header_str = "Unknown";
//     u_int32_t flow_info = ntohl(ip6_header->ip6_flow);
//     u_int8_t traffic_class = (flow_info >> 20) & 0xFF;
//     u_int32_t flow_label = flow_info & 0xFFFFF;

//     inet_ntop(AF_INET6, &ip6_header->ip6_src, src_ip_str, INET6_ADDRSTRLEN);
//     inet_ntop(AF_INET6, &ip6_header->ip6_dst, dst_ip_str, INET6_ADDRSTRLEN);

//     switch(ip6_header->ip6_nxt) {
//         case IPPROTO_TCP: next_header_str = "TCP"; break;
//         case IPPROTO_UDP: next_header_str = "UDP"; break;
//     }

//     printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip_str, dst_ip_str);
//     if (verbose) {
//         printf("    Next Header: %s (%d) | Hop Limit: %d | Payload Length: %d\n", 
//                next_header_str, ip6_header->ip6_nxt, ip6_header->ip6_hlim, ntohs(ip6_header->ip6_plen));
//         printf("    Traffic Class: 0x%02x | Flow Label: 0x%05x\n", traffic_class, flow_label);
//     }

//     if (ip6_header->ip6_nxt == IPPROTO_TCP) {
//         print_tcp_header(packet, sizeof(struct ip6_hdr), ntohs(ip6_header->ip6_plen) + sizeof(struct ip6_hdr), verbose);
//     } else if (ip6_header->ip6_nxt == IPPROTO_UDP) {
//         print_udp_header(packet, sizeof(struct ip6_hdr), ntohs(ip6_header->ip6_plen) + sizeof(struct ip6_hdr), verbose);
//     }
// }

// static void print_arp_header(const u_char *packet) {
//     struct arphdr *arp_header = (struct arphdr *)packet;
//     const u_char *arp_data = (const u_char *)(arp_header + 1);
//     char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
//     const u_char *sender_mac, *target_mac;

//     sender_mac = arp_data;
//     inet_ntop(AF_INET, arp_data + arp_header->ar_hln, sender_ip, INET_ADDRSTRLEN);
//     target_mac = arp_data + arp_header->ar_hln + arp_header->ar_pln;
//     inet_ntop(AF_INET, arp_data + (2 * arp_header->ar_hln) + arp_header->ar_pln, target_ip, INET_ADDRSTRLEN);

//     printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n",
//            ntohs(arp_header->ar_op) == ARPOP_REQUEST ? "Request" : "Reply",
//            ntohs(arp_header->ar_op), sender_ip, target_ip);
//     printf("    Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x | Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
//            sender_mac[0], sender_mac[1], sender_mac[2], sender_mac[3], sender_mac[4], sender_mac[5],
//            target_mac[0], target_mac[1], target_mac[2], target_mac[3], target_mac[4], target_mac[5]);
//     printf("    HW Type: %d | Proto Type: 0x%04x | HW Len: %d | Proto Len: %d\n",
//            ntohs(arp_header->ar_hrd), ntohs(arp_header->ar_pro), arp_header->ar_hln, arp_header->ar_pln);
// }

// static void print_tcp_header(const u_char *packet, int ip_header_len, int total_len, int verbose) {
//     struct tcphdr *tcp_header = (struct tcphdr *)(packet + ip_header_len);
//     u_short src_port = ntohs(tcp_header->th_sport);
//     u_short dst_port = ntohs(tcp_header->th_dport);

//     printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s)",
//            src_port, get_service_by_port(src_port), dst_port, get_service_by_port(dst_port));
//     if (verbose) {
//         printf(" | Seq: %u | Ack: %u\n", ntohl(tcp_header->th_seq), ntohl(tcp_header->th_ack));
//         printf("    Flags: ");
//         print_tcp_flags(tcp_header->th_flags);
//         int tcp_header_len = tcp_header->th_off * 4;
//         printf(" | Window: %d | Checksum: 0x%04x | Header Length: %d bytes\n",
//                ntohs(tcp_header->th_win), ntohs(tcp_header->th_sum), tcp_header_len);

//         int payload_len = total_len - ip_header_len - tcp_header_len;
//         if (payload_len > 0) {
//             const u_char *payload = packet + ip_header_len + tcp_header_len;
//             printf("L7 (Payload): Identified as %s on port %d - %d bytes\n", 
//                    get_service_by_port(dst_port), dst_port, payload_len);
//             print_payload(payload, payload_len, 0);
//         }
//     } else {
//         printf("\n");
//     }
// }

// static void print_udp_header(const u_char *packet, int ip_header_len, int total_len, int verbose) {
//     (void)total_len;
//     struct udphdr *udp_header = (struct udphdr *)(packet + ip_header_len);
//     u_short src_port = ntohs(udp_header->uh_sport);
//     u_short dst_port = ntohs(udp_header->uh_dport);
//     int udp_len = ntohs(udp_header->uh_ulen);

//     printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s)",
//            src_port, get_service_by_port(src_port), dst_port, get_service_by_port(dst_port));
//     if (verbose) {
//         printf(" | Length: %d | Checksum: 0x%04x\n", udp_len, ntohs(udp_header->uh_sum));
//         int payload_len = udp_len - sizeof(struct udphdr);
//         if (payload_len > 0) {
//             const u_char *payload = (const u_char *)(udp_header + 1);
//             printf("L7 (Payload): Identified as %s on port %d - %d bytes\n", 
//                    get_service_by_port(dst_port), dst_port, payload_len);
//             print_payload(payload, payload_len, 0);
//         }
//     } else {
//         printf("\n");
//     }
// }

// static void print_payload(const u_char *payload, int len, int full_dump) {
//     if (!full_dump) {
//         printf("    Data (first 64 bytes):\n");
//         int len_to_print = len > 64 ? 64 : len;
//         for (int i = 0; i < len_to_print; i += 16) {
//             print_hex_ascii_line(payload, len_to_print, i);
//         }
//     } else {
//         for (int i = 0; i < len; i += 16) {
//             print_hex_ascii_line(payload, len, i);
//         }
//     }
// }

// // --- Helper Functions ---

// static void print_ipv4_flags(u_short flags) {
//     printf("[");
//     if (flags & IP_RF) printf("RF,");
//     if (flags & IP_DF) printf("DF,");
//     if (flags & IP_MF) printf("MF,");
//     printf("\b]");
// }

// static void print_hex_ascii_line(const u_char *payload, int len, int offset) {
//     printf("        ");
//     for (int i = 0; i < 16; i++) {
//         if (i + offset < len) printf("%02x ", payload[i + offset]);
//         else printf("   ");
//     }
//     printf(" ");
//     for (int i = 0; i < 16; i++) {
//         if (i + offset < len) {
//             printf("%c", isprint(payload[i + offset]) ? payload[i + offset] : '.');
//         }
//     }
//     printf("\n");
// }

// static const char* get_service_by_port(u_short port) {
//     switch(port) {
//         case 80: return "HTTP";
//         case 443: return "HTTPS";
//         case 53: return "DNS";
//         case 20: case 21: return "FTP";
//         case 22: return "SSH";
//         case 25: return "SMTP";
//         default: return "Unknown";
//     }
// }

// static void print_tcp_flags(u_char flags) {
//     printf("[");
//     if (flags & TH_FIN) printf("FIN,");
//     if (flags & TH_SYN) printf("SYN,");
//     if (flags & TH_RST) printf("RST,");
//     if (flags & TH_PUSH) printf("PSH,");
//     if (flags & TH_ACK) printf("ACK,");
//     if (flags & TH_URG) printf("URG,");
//     printf("\b]");
// }




// // For phase4 - we updated packet_handler() to allocate new memory for incoming packet, copy the packet's data into new memory and add it to packet_storage array

// // For phase5 - 
// // summarize_packet() → makes a one-line summary for session list view.
// // inspect_packet() → does full layer dissection + full hex dump.
// // packet_handler now uses inspect_packet() too, so live and saved views stay consistent.






#include "cshark.h"
#include "dissect.h"

// --- Helper Function Prototypes ---
static void print_ipv4_flags(u_short flags);
static void print_tcp_flags(u_char flags);
static const char* get_service_by_port(u_short port);
static void print_hex_ascii_line(const u_char *payload, int len, int offset);
static void print_payload(const u_char *payload, int len, int full_dump);

// Dissection functions for each layer
static void print_arp_header(const u_char *packet);
static void print_ipv4_header(const u_char *packet, int verbose);
static void print_ipv6_header(const u_char *packet, int verbose);
static void print_tcp_header(const u_char *packet, int ip_header_len, int total_len, int verbose);
static void print_udp_header(const u_char *packet, int ip_header_len, int total_len, int verbose);


// Primary callback for libpcap; processes each captured packet.
void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    (void)user_data; // Suppress unused parameter warning.

    // Store the packet if there is space.
    if (stored_packet_count < MAX_PACKETS) {
        stored_packet_t *sp = malloc(sizeof(stored_packet_t));
        if (sp) {
            sp->header = *pkthdr;
            // Allocate new memory and copy the packet data for storage.
            sp->data = malloc(pkthdr->caplen);
            if (sp->data) {
                memcpy(sp->data, packet, pkthdr->caplen);
                packet_storage[stored_packet_count] = sp;
                stored_packet_count++;
            } else {
                free(sp); // Clean up if data allocation fails.
            }
        }
    }

    // Perform live dissection for immediate feedback.
    inspect_packet(packet_storage[stored_packet_count - 1]);
}

// Generates a one-line summary for the session inspection list.
void summarize_packet(const stored_packet_t *packet, int id) {
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%H:%M:%S", localtime(&packet->header.ts.tv_sec));
    printf("ID: %-5d | Time: %s.%06d | Length: %-5d bytes | ", 
           id, time_buf, (int)packet->header.ts.tv_usec, packet->header.len);

    struct ether_header *eth_header = (struct ether_header *) packet->data;
    u_short ether_type = ntohs(eth_header->ether_type);
    const u_char *ip_packet = packet->data + sizeof(struct ether_header);

    // Identify and print basic Layer 3 info.
    if (ether_type == ETHERTYPE_IP) {
        struct ip *ip_header = (struct ip *)ip_packet;
        char src_ip_str[INET_ADDRSTRLEN], dst_ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &ip_header->ip_src, src_ip_str, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip_str, INET_ADDRSTRLEN);
        printf("IPv4 | %s -> %s", src_ip_str, dst_ip_str);
    } else if (ether_type == ETHERTYPE_IPV6) {
        printf("IPv6");
    } else if (ether_type == ETHERTYPE_ARP) {
        printf("ARP");
    } else {
        printf("Unknown");
    }
    printf("\n");
}

// Performs a full, multi-layer dissection of a single packet.
void inspect_packet(const stored_packet_t *sp) {
    const struct pcap_pkthdr *pkthdr = &sp->header;
    const u_char *packet = sp->data;
    struct ether_header *eth_header = (struct ether_header *) packet;
    u_short ether_type = ntohs(eth_header->ether_type);

    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&pkthdr->ts.tv_sec));

    printf("\n-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %s.%06d | Length: %d bytes\n", 
           packet_id++, time_buf, (int)pkthdr->ts.tv_usec, pkthdr->len);

    // Print Layer 2 (Ethernet) details.
    printf("L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x | ",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2], eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5],
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2], eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);

    // L3 packet starts after the Ethernet header.
    const u_char *ip_packet = packet + sizeof(struct ether_header);

    // Branch to the correct L3 dissector.
    if (ether_type == ETHERTYPE_IP) {
        printf("EtherType: IPv4 (0x%04x)\n", ether_type);
        print_ipv4_header(ip_packet, 1);
    } else if (ether_type == ETHERTYPE_IPV6) {
        printf("EtherType: IPv6 (0x%04x)\n", ether_type);
        print_ipv6_header(ip_packet, 1);
    } else if (ether_type == ETHERTYPE_ARP) {
        printf("EtherType: ARP (0x%04x)\n", ether_type);
        print_arp_header(ip_packet);
    } else {
        printf("EtherType: Unknown (0x%04x)\n", ether_type);
    }
    
    // Always show the full raw data dump.
    printf("--- Full Packet Hex Dump ---\n");
    print_payload(packet, pkthdr->caplen, 1);
}

// Dissects and prints the IPv4 header.
static void print_ipv4_header(const u_char *packet, int verbose) {
    struct ip *ip_header = (struct ip *)packet;
    int header_len = ip_header->ip_hl * 4; // Header length is in 4-byte words.
    const char *protocol_str = "Unknown";
    char src_ip_str[INET_ADDRSTRLEN], dst_ip_str[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &ip_header->ip_src, src_ip_str, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip_str, INET_ADDRSTRLEN);

    switch(ip_header->ip_p) {
        case IPPROTO_TCP: protocol_str = "TCP"; break;
        case IPPROTO_UDP: protocol_str = "UDP"; break;
        case IPPROTO_ICMP: protocol_str = "ICMP"; break;
    }

    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%d) | TTL: %d\n",
           src_ip_str, dst_ip_str, protocol_str, ip_header->ip_p, ip_header->ip_ttl);
    if (verbose) {
        printf("    ID: 0x%04x | Total Length: %d | Header Length: %d bytes | Flags: ",
               ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), header_len);
        print_ipv4_flags(ntohs(ip_header->ip_off));
        printf("\n");
    }

    // Hand off to the correct L4 dissector.
    if (ip_header->ip_p == IPPROTO_TCP) {
        print_tcp_header(packet, header_len, ntohs(ip_header->ip_len), verbose);
    } else if (ip_header->ip_p == IPPROTO_UDP) {
        print_udp_header(packet, header_len, ntohs(ip_header->ip_len), verbose);
    }
}

// Dissects and prints the IPv6 header.
static void print_ipv6_header(const u_char *packet, int verbose) {
    struct ip6_hdr *ip6_header = (struct ip6_hdr *)packet;
    char src_ip_str[INET6_ADDRSTRLEN], dst_ip_str[INET6_ADDRSTRLEN];
    const char *next_header_str = "Unknown";
    // Extract Traffic Class and Flow Label from the flow_info field.
    u_int32_t flow_info = ntohl(ip6_header->ip6_flow);
    u_int8_t traffic_class = (flow_info >> 20) & 0xFF;
    u_int32_t flow_label = flow_info & 0xFFFFF;

    inet_ntop(AF_INET6, &ip6_header->ip6_src, src_ip_str, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ip6_header->ip6_dst, dst_ip_str, INET6_ADDRSTRLEN);

    switch(ip6_header->ip6_nxt) {
        case IPPROTO_TCP: next_header_str = "TCP"; break;
        case IPPROTO_UDP: next_header_str = "UDP"; break;
    }

    printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip_str, dst_ip_str);
    if (verbose) {
        printf("    Next Header: %s (%d) | Hop Limit: %d | Payload Length: %d\n", 
               next_header_str, ip6_header->ip6_nxt, ip6_header->ip6_hlim, ntohs(ip6_header->ip6_plen));
        printf("    Traffic Class: 0x%02x | Flow Label: 0x%05x\n", traffic_class, flow_label);
    }

    // Hand off to the L4 dissector.
    if (ip6_header->ip6_nxt == IPPROTO_TCP) {
        print_tcp_header(packet, sizeof(struct ip6_hdr), ntohs(ip6_header->ip6_plen) + sizeof(struct ip6_hdr), verbose);
    } else if (ip6_header->ip6_nxt == IPPROTO_UDP) {
        print_udp_header(packet, sizeof(struct ip6_hdr), ntohs(ip6_header->ip6_plen) + sizeof(struct ip6_hdr), verbose);
    }
}

// Dissects and prints the ARP header.
static void print_arp_header(const u_char *packet) {
    struct arphdr *arp_header = (struct arphdr *)packet;
    // ARP addresses follow the fixed-size header.
    const u_char *arp_data = (const u_char *)(arp_header + 1);
    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    const u_char *sender_mac, *target_mac;

    // Use pointer arithmetic to locate sender/target MAC and IP addresses.
    sender_mac = arp_data;
    inet_ntop(AF_INET, arp_data + arp_header->ar_hln, sender_ip, INET_ADDRSTRLEN);
    target_mac = arp_data + arp_header->ar_hln + arp_header->ar_pln;
    inet_ntop(AF_INET, arp_data + (2 * arp_header->ar_hln) + arp_header->ar_pln, target_ip, INET_ADDRSTRLEN);

    printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n",
           ntohs(arp_header->ar_op) == ARPOP_REQUEST ? "Request" : "Reply",
           ntohs(arp_header->ar_op), sender_ip, target_ip);
    printf("    Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x | Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           sender_mac[0], sender_mac[1], sender_mac[2], sender_mac[3], sender_mac[4], sender_mac[5],
           target_mac[0], target_mac[1], target_mac[2], target_mac[3], target_mac[4], target_mac[5]);
    printf("    HW Type: %d | Proto Type: 0x%04x | HW Len: %d | Proto Len: %d\n",
           ntohs(arp_header->ar_hrd), ntohs(arp_header->ar_pro), arp_header->ar_hln, arp_header->ar_pln);
}

// Dissects and prints the TCP header and payload.
static void print_tcp_header(const u_char *packet, int ip_header_len, int total_len, int verbose) {
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + ip_header_len);
    u_short src_port = ntohs(tcp_header->th_sport);
    u_short dst_port = ntohs(tcp_header->th_dport);

    printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s)",
           src_port, get_service_by_port(src_port), dst_port, get_service_by_port(dst_port));
    if (verbose) {
        printf(" | Seq: %u | Ack: %u\n", ntohl(tcp_header->th_seq), ntohl(tcp_header->th_ack));
        printf("    Flags: ");
        print_tcp_flags(tcp_header->th_flags);
        int tcp_header_len = tcp_header->th_off * 4; // TCP header length is also in 4-byte words.
        printf(" | Window: %d | Checksum: 0x%04x | Header Length: %d bytes\n",
               ntohs(tcp_header->th_win), ntohs(tcp_header->th_sum), tcp_header_len);

        // Calculate and print the L7 payload if it exists.
        int payload_len = total_len - ip_header_len - tcp_header_len;
        if (payload_len > 0) {
            const u_char *payload = packet + ip_header_len + tcp_header_len;
            printf("L7 (Payload): Identified as %s on port %d - %d bytes\n", 
                   get_service_by_port(dst_port), dst_port, payload_len);
            print_payload(payload, payload_len, 0);
        }
    } else {
        printf("\n");
    }
}

// Dissects and prints the UDP header and payload.
static void print_udp_header(const u_char *packet, int ip_header_len, int total_len, int verbose) {
    (void)total_len;
    struct udphdr *udp_header = (struct udphdr *)(packet + ip_header_len);
    u_short src_port = ntohs(udp_header->uh_sport);
    u_short dst_port = ntohs(udp_header->uh_dport);
    int udp_len = ntohs(udp_header->uh_ulen);

    printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s)",
           src_port, get_service_by_port(src_port), dst_port, get_service_by_port(dst_port));
    if (verbose) {
        printf(" | Length: %d | Checksum: 0x%04x\n", udp_len, ntohs(udp_header->uh_sum));
        // Calculate payload length from UDP header length.
        int payload_len = udp_len - sizeof(struct udphdr);
        if (payload_len > 0) {
            const u_char *payload = (const u_char *)(udp_header + 1);
            printf("L7 (Payload): Identified as %s on port %d - %d bytes\n", 
                   get_service_by_port(dst_port), dst_port, payload_len);
            print_payload(payload, payload_len, 0);
        }
    } else {
        printf("\n");
    }
}

// Prints a hex dump of payload data.
static void print_payload(const u_char *payload, int len, int full_dump) {
    if (!full_dump) {
        // For summaries, print a snippet (first 64 bytes).
        printf("    Data (first 64 bytes):\n");
        int len_to_print = len > 64 ? 64 : len;
        for (int i = 0; i < len_to_print; i += 16) {
            print_hex_ascii_line(payload, len_to_print, i);
        }
    } else {
        // For full inspection, print everything.
        for (int i = 0; i < len; i += 16) {
            print_hex_ascii_line(payload, len, i);
        }
    }
}

// --- Helper Functions ---

// Decodes and prints IPv4 flags.
static void print_ipv4_flags(u_short flags) {
    printf("[");
    if (flags & IP_RF) printf("RF,"); // Reserved Flag
    if (flags & IP_DF) printf("DF,"); // Don't Fragment
    if (flags & IP_MF) printf("MF,"); // More Fragments
    printf("\b]"); // Neat trick to remove the last comma.
}

// Formats a single 16-byte line for a hex dump.
static void print_hex_ascii_line(const u_char *payload, int len, int offset) {
    printf("        ");
    // Print hex values.
    for (int i = 0; i < 16; i++) {
        if (i + offset < len) printf("%02x ", payload[i + offset]);
        else printf("   ");
    }
    printf(" ");
    // Print ASCII representation.
    for (int i = 0; i < 16; i++) {
        if (i + offset < len) {
            printf("%c", isprint(payload[i + offset]) ? payload[i + offset] : '.');
        }
    }
    printf("\n");
}

// Maps common port numbers to service names.
static const char* get_service_by_port(u_short port) {
    switch(port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        case 20: case 21: return "FTP";
        case 22: return "SSH";
        case 25: return "SMTP";
        default: return "Unknown";
    }
}

// Decodes and prints TCP flags.
static void print_tcp_flags(u_char flags) {
    printf("[");
    if (flags & TH_FIN) printf("FIN,");
    if (flags & TH_SYN) printf("SYN,");
    if (flags & TH_RST) printf("RST,");
    if (flags & TH_PUSH) printf("PSH,");
    if (flags & TH_ACK) printf("ACK,");
    if (flags & TH_URG) printf("URG,");
    printf("\b]");
}




// For phase4 - we updated packet_handler() to allocate new memory for incoming packet, copy the packet's data into new memory and add it to packet_storage array

// For phase5 - 
// summarize_packet() → makes a one-line summary for session list view.
// inspect_packet() → does full layer dissection + full hex dump.
// packet_handler now uses inspect_packet() too, so live and saved views stay consistent.