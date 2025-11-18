#ifndef DISSECT_H
#define DISSECT_H

#include "cshark.h"

// The main callback function for pcap_loop
void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet);

// Functions for inspecting stored packets (added for Phase5)
void summarize_packet(const stored_packet_t *packet, int id);
void inspect_packet(const stored_packet_t *packet);

#endif // DISSECT_H