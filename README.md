# C-Shark: The Terminal Packet Sniffer

In phase1 of this part we were printing time stamp, length and starting 16 bytes, now instead of 16 bytes we need to print other info of diff layers

------------------------------------------------------------------------------------------------------------------------
    void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
        (void)user_data;

        printf("\n--- Packet %d ---\n", packet_id++);
        
        char time_buf[64];
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&pkthdr->ts.tv_sec));
        printf("Timestamp:       %s.%06d\n", time_buf, (int)pkthdr->ts.tv_usec);

        printf("Captured Length: %d bytes\n", pkthdr->caplen);

        printf("Raw Data (Hex):  ");
        for (unsigned int i = 0; i < 16 && i < pkthdr->caplen; i++) {
            printf("%02x ", packet[i]);
        }
        printf("\n");
    }
------------------------------------------------------------------------------------------------------------------------










llm link - https://gemini.google.com/share/48be7513b5ef