#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <signal.h>
#include <pcap.h>
#include <arpa/inet.h>

#include "packet_headers.h"

#define DEFAULT_DEVICE "ens37"

pcap_t *handle = NULL;
unsigned int packet_count = 0;

void stop_capture(int sig)
{
  if (sig && handle != NULL) {
    pcap_breakloop(handle);
  }
}

void print_mac(const u_char *mac)
{
  printf("%02x:%02x:%02x:%02x:%02x:%02x",
         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_message(const u_char *data, int data_len)
{
  int i;

  printf("HTTP Message (%d bytes):\n", data_len);

  if (data_len == 0) {
    printf("(no payload)\n");
    return;
  }

  for (i = 0; i < data_len; i++) {
    if (data[i] == '\r') continue;

    if (data[i] == '\n' || data[i] == '\t' || isprint(data[i]))
      putchar(data[i]);
    else
      putchar('.');
  }

  if (data[data_len - 1] != '\n') putchar('\n');
}

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
  struct ethheader *eth;
  struct ipheader *ip;
  struct tcpheader *tcp;
  int ip_header_len, tcp_header_len;
  int ip_total_len, payload_len, captured_payload_len;
  int tcp_start, payload_start;
  unsigned short fragment;
  char source_ip[INET_ADDRSTRLEN];
  char dest_ip[INET_ADDRSTRLEN];

  (void)args;

  if (header->caplen < sizeof(struct ethheader)) return;

  eth = (struct ethheader *)packet;

  if (ntohs(eth->ether_type) != 0x0800) return;

  if (header->caplen < sizeof(struct ethheader) + sizeof(struct ipheader))
    return;

  ip = (struct ipheader *)(packet + sizeof(struct ethheader));

  if (ip->iph_ver != 4 || ip->iph_protocol != IPPROTO_TCP) return;

  ip_header_len = ip->iph_ihl * 4;
  if (ip_header_len < 20) return;
  if (header->caplen < sizeof(struct ethheader) + (unsigned int)ip_header_len)
    return;

  ip_total_len = ntohs(ip->iph_len);
  if (ip_total_len < ip_header_len + 20) return;

  memcpy(&fragment, packet + sizeof(struct ethheader) + 6, sizeof(fragment));
  if ((ntohs(fragment) & 0x1fff) != 0) return;

  tcp_start = sizeof(struct ethheader) + ip_header_len;
  if (header->caplen < (unsigned int)(tcp_start + 20)) return;

  tcp = (struct tcpheader *)(packet + tcp_start);

  tcp_header_len = TH_OFF(tcp) * 4;
  if (tcp_header_len < 20) return;
  if (header->caplen < (unsigned int)(tcp_start + tcp_header_len)) return;
  if (ip_total_len < ip_header_len + tcp_header_len) return;

  payload_start = tcp_start + tcp_header_len;
  payload_len = ip_total_len - ip_header_len - tcp_header_len;
  captured_payload_len = header->caplen - payload_start;

  if (payload_len > captured_payload_len)
    payload_len = captured_payload_len;

  if (inet_ntop(AF_INET, &ip->iph_sourceip,
                source_ip, sizeof(source_ip)) == NULL) return;
  if (inet_ntop(AF_INET, &ip->iph_destip,
                dest_ip, sizeof(dest_ip)) == NULL) return;

  packet_count++;

  printf("\n========== TCP Packet #%u ==========\n", packet_count);
  printf("Captured / Original Length : %u / %u bytes\n",
         header->caplen, header->len);

  printf("Ethernet Source MAC         : ");
  print_mac(eth->ether_shost);
  printf("\n");

  printf("Ethernet Destination MAC    : ");
  print_mac(eth->ether_dhost);
  printf("\n");

  printf("IP Source                   : %s\n", source_ip);
  printf("IP Destination              : %s\n", dest_ip);
  printf("TCP Source Port             : %u\n", ntohs(tcp->tcp_sport));
  printf("TCP Destination Port        : %u\n", ntohs(tcp->tcp_dport));
  printf("IP Header Length            : %d bytes\n", ip_header_len);
  printf("TCP Header Length           : %d bytes\n", tcp_header_len);

  print_message(packet + payload_start, payload_len);
  fflush(stdout);
}

void show_devices(void)
{
  pcap_if_t *alldevs, *dev;
  char errbuf[PCAP_ERRBUF_SIZE];

  if (pcap_findalldevs(&alldevs, errbuf) == -1) {
    printf("pcap error: %s\n", errbuf);
    return;
  }

  printf("Available interfaces:\n");
  for (dev = alldevs; dev != NULL; dev = dev->next)
    printf("  %s\n", dev->name);

  pcap_freealldevs(alldevs);
}

int main(int argc, char *argv[])
{
  char *device = DEFAULT_DEVICE;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct bpf_program fp;
  char filter_exp[] = "tcp";
  bpf_u_int32 net = PCAP_NETMASK_UNKNOWN;
  int result;

  if (argc == 2 && strcmp(argv[1], "--list") == 0) {
    show_devices();
    return 0;
  }

  if (argc == 2 &&
      (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
    printf("Usage: %s [interface]\n", argv[0]);
    printf("Default interface: %s\n", DEFAULT_DEVICE);
    return 0;
  }

  if (argc > 2) {
    printf("Usage: %s [interface]\n", argv[0]);
    return 1;
  }

  if (argc == 2) device = argv[1];

  handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
  if (handle == NULL) {
    printf("pcap_open_live error: %s\n", errbuf);
    return 1;
  }

  if (pcap_datalink(handle) != DLT_EN10MB) {
    printf("This program only supports Ethernet.\n");
    pcap_close(handle);
    return 1;
  }

  if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
    printf("pcap_compile error: %s\n", pcap_geterr(handle));
    pcap_close(handle);
    return 1;
  }

  if (pcap_setfilter(handle, &fp) != 0) {
    pcap_perror(handle, "Error:");
    pcap_freecode(&fp);
    pcap_close(handle);
    return 1;
  }

  signal(SIGINT, stop_capture);
  signal(SIGTERM, stop_capture);

  printf("Capturing TCP packets on %s\n", device);
  printf("Press Ctrl+C to stop.\n");

  result = pcap_loop(handle, -1, got_packet, NULL);

  if (result == -1)
    printf("pcap_loop error: %s\n", pcap_geterr(handle));

  pcap_freecode(&fp);
  pcap_close(handle);
  handle = NULL;

  printf("Capture stopped. Total TCP packets: %u\n", packet_count);
  return result == -1 ? 1 : 0;
}
