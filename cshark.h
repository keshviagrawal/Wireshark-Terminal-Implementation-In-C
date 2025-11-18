#ifndef CSHARK_H
#define CSHARK_H

// Standard C libraries
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>
#include <ctype.h>

// Networking libraries
#include <pcap.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/if_arp.h>

// --- Constants ---
#define MAX_PACKETS 1000

// --- Structures ---
typedef struct {
    struct pcap_pkthdr header;
    u_char *data;
} stored_packet_t;

// --- Global Variables ---
extern pcap_t *pcap_handle;
extern volatile sig_atomic_t stop_capture;
extern int packet_id;

// Packet storage
extern stored_packet_t* packet_storage[MAX_PACKETS];
extern int stored_packet_count;

// --- Function Prototypes ---

// Main application flow
void list_devices();
void main_menu(const char *device);
void start_sniffing(const char *device, const char *filter_str);
char* get_user_choice(int dev_count, char **dev_names);

void inspect_session();     // added for Phase5

void free_storage();

// Signal handling
void sigint_handler(int signum);

#endif // CSHARK_H




// we additionally added MAX_PACKETS, struct stored_packet_t, packet_storage to implement phase4 (storing data)