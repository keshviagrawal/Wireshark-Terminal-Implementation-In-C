// #include "cshark.h"
// #include "dissect.h"

// // --- Global Variable Definitions ---
// pcap_t *pcap_handle;
// volatile sig_atomic_t stop_capture = 0;
// int packet_id = 1;

// // Packet storage
// stored_packet_t* packet_storage[MAX_PACKETS];
// int stored_packet_count = 0;

// // --- Forward Declarations ---
// static void start_sniffing_with_filter(const char *device);

// // --- Main Application Logic ---

// int main() {
//     list_devices();
//     free_storage(); // Clean up any leftover data on exit
//     return 0;
// }

// void list_devices() {
//     pcap_if_t *alldevs, *dev;
//     char errbuf[PCAP_ERRBUF_SIZE];
//     char **dev_names = NULL;
//     int dev_count = 0, i = 0;

//     printf("[C-Shark] The Command-Line Packet Predator\n");
//     printf("==============================================\n");
//     printf("[C-Shark] Searching for available interfaces... ");

//     if (pcap_findalldevs(&alldevs, errbuf) == -1) {
//         fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
//         exit(1);
//     }
//     printf("Found!\n\n");

//     for (dev = alldevs; dev; dev = dev->next) dev_count++;
//     dev_names = malloc(sizeof(char*) * dev_count);
//     if (dev_names == NULL) {
//         fprintf(stderr, "Memory allocation failed\n");
//         pcap_freealldevs(alldevs);
//         exit(1);
//     }

//     for (dev = alldevs, i = 0; dev; dev = dev->next, i++) {
//         printf("%d. %s%s%s\n", i + 1, dev->name, dev->description ? " (" : "", dev->description ? dev->description : "");
//         dev_names[i] = strdup(dev->name);
//     }

//     if (dev_count > 0) {
//         char *selected_dev = get_user_choice(dev_count, dev_names);
//         if (selected_dev) main_menu(selected_dev);
//     } else {
//         printf("[C-Shark] No interfaces found.\n");
//     }

//     pcap_freealldevs(alldevs);
//     for (i = 0; i < dev_count; i++) free(dev_names[i]);
//     free(dev_names);
// }

// char* get_user_choice(int dev_count, char **dev_names) {
//     int choice = 0;
//     char input[10];
//     while (1) {
//         printf("\nSelect an interface to sniff (1-%d): ", dev_count);
//         if (fgets(input, sizeof(input), stdin) == NULL) {
//             printf("\n[C-Shark] Ctrl+D detected. Exiting.\n");
//             return NULL;
//         }
//         if (sscanf(input, "%d", &choice) == 1 && choice >= 1 && choice <= dev_count) {
//             return dev_names[choice - 1];
//         } else {
//             printf("[C-Shark] Invalid selection.\n");
//         }
//     }
// }

// void main_menu(const char *device) {
//     int choice;
//     char input[10];
//     while (1) {
//         printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", device);
//         printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters)\n3. Inspect Last Session\n4. Exit C-Shark\n");
//         printf("Select an option (1-4): ");

//         if (fgets(input, sizeof(input), stdin) == NULL) {
//             printf("\n[C-Shark] Ctrl+D detected. Exiting.\n");
//             break;
//         }
//         if (sscanf(input, "%d", &choice) != 1) {
//             printf("[C-Shark] Invalid input.\n");
//             continue;
//         }
//         switch (choice) {
//             case 1: start_sniffing(device, NULL); break;
//             case 2: start_sniffing_with_filter(device); break;
//             case 3: inspect_session(); break;
//             case 4: printf("[C-Shark] Exiting. Stay vigilant!\n"); return;
//             default: printf("[C-Shark] Invalid option.\n");
//         }
//     }
// }

// static void start_sniffing_with_filter(const char* device) {
//     char input[10];
//     int choice;
//     const char* filter_str = NULL;

//     printf("\n--- Filter Options ---\n");
//     printf("1. TCP\n2. UDP\n3. HTTP\n4. HTTPS\n5. DNS\n6. ARP\n");
//     printf("Select a filter (1-6): ");

//     if (fgets(input, sizeof(input), stdin) == NULL) {
//         printf("\n[C-Shark] Ctrl+D detected. Returning to main menu.\n");
//         return;
//     }
//     if (sscanf(input, "%d", &choice) != 1) {
//         printf("[C-Shark] Invalid input.\n");
//         return;
//     }

//     switch(choice) {
//         case 1: filter_str = "tcp"; break;
//         case 2: filter_str = "udp"; break;
//         case 3: filter_str = "port 80"; break;
//         case 4: filter_str = "port 443"; break;
//         case 5: filter_str = "port 53"; break;
//         case 6: filter_str = "arp"; break;
//         default: printf("[C-Shark] Invalid filter option.\n"); return;
//     }
    
//     start_sniffing(device, filter_str);
// }

// void start_sniffing(const char *device, const char *filter_str) {
//     char errbuf[PCAP_ERRBUF_SIZE];
//     struct bpf_program fp;

//     free_storage(); // Clear previous session
//     packet_id = 1;
//     stop_capture = 0;

//     pcap_handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
//     if (pcap_handle == NULL) {
//         fprintf(stderr, "[C-Shark] Error: Couldn't open device %s: %s\n", device, errbuf);
//         return;
//     }

//     if (filter_str) {
//         if (pcap_compile(pcap_handle, &fp, filter_str, 0, PCAP_NETMASK_UNKNOWN) == -1) {
//             fprintf(stderr, "[C-Shark] Error: Couldn't parse filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
//             return;
//         }
//         if (pcap_setfilter(pcap_handle, &fp) == -1) {
//             fprintf(stderr, "[C-Shark] Error: Couldn't install filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
//             return;
//         }
//         printf("\n[C-Shark] Starting capture on '%s' with filter '%s'. Press Ctrl+C to stop.\n", device, filter_str);
//     } else {
//         printf("\n[C-Shark] Starting capture on '%s'. Press Ctrl+C to stop.\n", device);
//     }

//     signal(SIGINT, sigint_handler);
//     pcap_loop(pcap_handle, -1, packet_handler, NULL);
//     printf("\n[C-Shark] Capture stopped. Stored %d packets.\n", stored_packet_count);

//     pcap_close(pcap_handle);
//     pcap_handle = NULL;
//     if (filter_str) pcap_freecode(&fp);
//     signal(SIGINT, SIG_DFL);
// }

// void inspect_session() {
//     if (stored_packet_count == 0) {
//         printf("\n[C-Shark] No session has been recorded yet. Use a sniffing option first.\n");
//         return;
//     }

//     printf("\n--- Last Session Summary ---\n");
//     for (int i = 0; i < stored_packet_count; i++) {
//         summarize_packet(packet_storage[i], i + 1);
//     }

//     int choice = 0;
//     char input[10];
//     while (1) {
//         printf("\nEnter Packet ID to inspect (1-%d) or 0 to return: ", stored_packet_count);
//         if (fgets(input, sizeof(input), stdin) == NULL) {
//             printf("\n[C-Shark] Ctrl+D detected. Returning to main menu.\n");
//             return;
//         }
//         if (sscanf(input, "%d", &choice) == 1 && choice >= 0 && choice <= stored_packet_count) {
//             if (choice == 0) return;
//             inspect_packet(packet_storage[choice - 1]);
//         } else {
//             printf("[C-Shark] Invalid ID.\n");
//         }
//     }
// }

// void free_storage() {
//     for (int i = 0; i < stored_packet_count; i++) {
//         free(packet_storage[i]->data);
//         free(packet_storage[i]);
//     }
//     stored_packet_count = 0;
// }

// // --- Signal Handling ---

// void sigint_handler(int signum) {
//     (void)signum;
//     stop_capture = 1;
//     if (pcap_handle) {
//         pcap_breakloop(pcap_handle);
//     }
// }



// // For phase4 - we added free_storage() and modified start_sniffing() to call free_storage() at beginning of the session

// // For phase3 - we added start_sniffing_with_filter(), which displays a menu of protocols (TCP, UDP, HTTP, etc.) and gets the user's choice.
// // also we modified the start_sniffing() so it can accept a text-based filter (like "tcp" or "port 80").
// // Inside start_sniffing(), if a filter is provided, the code now uses pcap_compile() and pcap_setfilter() to instruct the capture library to only grab matching packets. 
// // Updated main_menu() to call the correct function for both filtered and unfiltered sniffing.


// // For phase5 - implemented inspect_session()
// // If no packets stored - show error.
// // List stored packets using summarize_packet().
// // Ask user for a Packet ID.
// // Show details with inspect_packet().




#include "cshark.h"
#include "dissect.h"

// --- Global Variable Definitions ---
pcap_t *pcap_handle; // Handle for the live packet capture session.
volatile sig_atomic_t stop_capture = 0; // Flag to stop capture on Ctrl+C.
int packet_id = 1; // Counter for displaying packet numbers.

// Packet storage for the most recent session.
stored_packet_t* packet_storage[MAX_PACKETS];
int stored_packet_count = 0;

// --- Forward Declarations ---
static void start_sniffing_with_filter(const char *device);

// --- Main Application Logic ---

// Program entry point.
int main() {
    list_devices();
    free_storage(); // Clean up any allocated memory before exiting.
    return 0;
}

// Scans for and displays all available network interfaces.
void list_devices() {
    pcap_if_t *alldevs, *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    char **dev_names = NULL;
    int dev_count = 0, i = 0;

    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
    printf("[C-Shark] Searching for available interfaces... ");

    // Use libpcap to find all network devices.
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        exit(1);
    }
    printf("Found!\n\n");

    // Count devices and allocate memory for their names.
    for (dev = alldevs; dev; dev = dev->next) dev_count++;
    dev_names = malloc(sizeof(char*) * dev_count);
    if (dev_names == NULL) {
        fprintf(stderr, "Memory allocation failed\n");
        pcap_freealldevs(alldevs);
        exit(1);
    }

    // Populate the list of device names.
    for (dev = alldevs, i = 0; dev; dev = dev->next, i++) {
        printf("%d. %s%s%s\n", i + 1, dev->name, dev->description ? " (" : "", dev->description ? dev->description : "");
        dev_names[i] = strdup(dev->name);
    }

    // Let the user choose a device, then show the main menu.
    if (dev_count > 0) {
        char *selected_dev = get_user_choice(dev_count, dev_names);
        if (selected_dev) main_menu(selected_dev);
    } else {
        printf("[C-Shark] No interfaces found.\n");
    }

    // Clean up allocated memory.
    pcap_freealldevs(alldevs);
    for (i = 0; i < dev_count; i++) free(dev_names[i]);
    free(dev_names);
}

// Prompts the user to select a network interface from the list.
char* get_user_choice(int dev_count, char **dev_names) {
    int choice = 0;
    char input[10];
    while (1) {
        printf("\nSelect an interface to sniff (1-%d): ", dev_count);
        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting.\n");
            return NULL;
        }
        // Validate user input.
        if (sscanf(input, "%d", &choice) == 1 && choice >= 1 && choice <= dev_count) {
            return dev_names[choice - 1];
        } else {
            printf("[C-Shark] Invalid selection.\n");
        }
    }
}

// Displays the main menu and handles user actions.
void main_menu(const char *device) {
    int choice;
    char input[10];
    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", device);
        printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters)\n3. Inspect Last Session\n4. Exit C-Shark\n");
        printf("Select an option (1-4): ");

        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting.\n");
            break;
        }
        if (sscanf(input, "%d", &choice) != 1) {
            printf("[C-Shark] Invalid input.\n");
            continue;
        }
        // Branch based on user's menu choice.
        switch (choice) {
            case 1: start_sniffing(device, NULL); break; // NULL filter for all packets.
            case 2: start_sniffing_with_filter(device); break;
            case 3: inspect_session(); break;
            case 4: printf("[C-Shark] Exiting. Stay vigilant!\n"); return;
            default: printf("[C-Shark] Invalid option.\n");
        }
    }
}

// Displays the filter menu and sets up a filtered capture.
static void start_sniffing_with_filter(const char* device) {
    char input[10];
    int choice;
    const char* filter_str = NULL;

    printf("\n--- Filter Options ---\n");
    printf("1. TCP\n2. UDP\n3. HTTP\n4. HTTPS\n5. DNS\n6. ARP\n");
    printf("Select a filter (1-6): ");

    if (fgets(input, sizeof(input), stdin) == NULL) {
        printf("\n[C-Shark] Ctrl+D detected. Returning to main menu.\n");
        return;
    }
    if (sscanf(input, "%d", &choice) != 1) {
        printf("[C-Shark] Invalid input.\n");
        return;
    }

    // Convert user choice to a BPF filter string.
    switch(choice) {
        case 1: filter_str = "tcp"; break;
        case 2: filter_str = "udp"; break;
        case 3: filter_str = "port 80"; break;
        case 4: filter_str = "port 443"; break;
        case 5: filter_str = "port 53"; break;
        case 6: filter_str = "arp"; break;
        default: printf("[C-Shark] Invalid filter option.\n"); return;
    }
    
    // Call the main sniffing function with the selected filter.
    start_sniffing(device, filter_str);
}

// The core function for capturing packets.
void start_sniffing(const char *device, const char *filter_str) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;

    free_storage(); // Clear previous session data.
    packet_id = 1;
    stop_capture = 0;

    // Open the selected device for live capture.
    pcap_handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
    if (pcap_handle == NULL) {
        fprintf(stderr, "[C-Shark] Error: Couldn't open device %s: %s\n", device, errbuf);
        return;
    }

    // If a filter is provided, compile and apply it.
    if (filter_str) {
        if (pcap_compile(pcap_handle, &fp, filter_str, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "[C-Shark] Error: Couldn't parse filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
            return;
        }
        if (pcap_setfilter(pcap_handle, &fp) == -1) {
            fprintf(stderr, "[C-Shark] Error: Couldn't install filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
            return;
        }
        printf("\n[C-Shark] Starting capture on '%s' with filter '%s'. Press Ctrl+C to stop.\n", device, filter_str);
    } else {
        printf("\n[C-Shark] Starting capture on '%s'. Press Ctrl+C to stop.\n", device);
    }

    signal(SIGINT, sigint_handler); // Set up Ctrl+C handler.
    pcap_loop(pcap_handle, -1, packet_handler, NULL); // Start the capture loop.
    printf("\n[C-Shark] Capture stopped. Stored %d packets.\n", stored_packet_count);

    pcap_close(pcap_handle);
    pcap_handle = NULL;
    if (filter_str) pcap_freecode(&fp);
    signal(SIGINT, SIG_DFL); // Restore default signal handler.
}

// Allows the user to inspect packets from the last session.
void inspect_session() {
    if (stored_packet_count == 0) {
        printf("\n[C-Shark] No session has been recorded yet. Use a sniffing option first.\n");
        return;
    }

    // Display a summary of all stored packets.
    printf("\n--- Last Session Summary ---\n");
    for (int i = 0; i < stored_packet_count; i++) {
        summarize_packet(packet_storage[i], i + 1);
    }

    int choice = 0;
    char input[10];
    while (1) {
        printf("\nEnter Packet ID to inspect (1-%d) or 0 to return: ", stored_packet_count);
        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Returning to main menu.\n");
            return;
        }
        if (sscanf(input, "%d", &choice) == 1 && choice >= 0 && choice <= stored_packet_count) {
            if (choice == 0) return; // Exit inspection loop.
            // Show detailed view of the selected packet.
            inspect_packet(packet_storage[choice - 1]);
        } else {
            printf("[C-Shark] Invalid ID.\n");
        }
    }
}

// Frees all memory allocated for packet storage.
void free_storage() {
    for (int i = 0; i < stored_packet_count; i++) {
        free(packet_storage[i]->data);
        free(packet_storage[i]);
    }
    stored_packet_count = 0;
}

// --- Signal Handling ---

// Handles the Ctrl+C (SIGINT) signal to gracefully stop the capture.
void sigint_handler(int signum) {
    (void)signum;
    stop_capture = 1;
    if (pcap_handle) {
        pcap_breakloop(pcap_handle); // Stop the pcap_loop.
    }
}



// For phase4 - we added free_storage() and modified start_sniffing() to call free_storage() at beginning of the session

// For phase3 - we added start_sniffing_with_filter(), which displays a menu of protocols (TCP, UDP, HTTP, etc.) and gets the user's choice.
// also we modified the start_sniffing() so it can accept a text-based filter (like "tcp" or "port 80").
// Inside start_sniffing(), if a filter is provided, the code now uses pcap_compile() and pcap_setfilter() to instruct the capture library to only grab matching packets. 
// Updated main_menu() to call the correct function for both filtered and unfiltered sniffing.


// For phase5 - implemented inspect_session()
// If no packets stored - show error.
// List stored packets using summarize_packet().
// Ask user for a Packet ID.
// Show details with inspect_packet().