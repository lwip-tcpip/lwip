#include "test_udp.h"

#include "lwip/udp.h"
#include "lwip/stats.h"
#include "lwip/inet_chksum.h"
#if LWIP_SOCKET
#include "lwip/sockets.h"
#include "lwip/tcpip.h"
#endif /* LWIP_SOCKET */

#if !LWIP_STATS || !UDP_STATS || !MEMP_STATS
#error "This tests needs UDP- and MEMP-statistics enabled"
#endif

struct test_udp_rxdata {
  u32_t rx_cnt;
  u32_t rx_bytes;
  struct udp_pcb *pcb;
};

static struct netif test_netif1, test_netif2;
static ip4_addr_t test_gw1, test_ipaddr1, test_netmask1;
static ip4_addr_t test_gw2, test_ipaddr2, test_netmask2;
static int output_ctr, linkoutput_ctr;

/* Helper functions */
static void
udp_remove_all(void)
{
  struct udp_pcb *pcb = udp_pcbs;
  struct udp_pcb *pcb2;

  while(pcb != NULL) {
    pcb2 = pcb;
    pcb = pcb->next;
    udp_remove(pcb2);
  }
  fail_unless(MEMP_STATS_GET(used, MEMP_UDP_PCB) == 0);
}

static err_t
default_netif_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
  fail_unless((netif == &test_netif1) || (netif == &test_netif2));
  fail_unless(p != NULL);
  fail_unless(ipaddr != NULL);
  output_ctr++;
  return ERR_OK;
}

static err_t
default_netif_linkoutput(struct netif *netif, struct pbuf *p)
{
  fail_unless((netif == &test_netif1) || (netif == &test_netif2));
  fail_unless(p != NULL);
  linkoutput_ctr++;
  return ERR_OK;
}

static err_t
default_netif_init(struct netif *netif)
{
  fail_unless(netif != NULL);
  netif->output = default_netif_output;
  netif->linkoutput = default_netif_linkoutput;
  netif->mtu = 1500;
  netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
  netif->hwaddr_len = 6;
  return ERR_OK;
}

static void
default_netif_add(void)
{
  struct netif *n;

#if LWIP_HAVE_LOOPIF
  fail_unless(netif_list != NULL); /* the loopif */
  fail_unless(netif_list->next == NULL);
#else
  fail_unless(netif_list == NULL);
#endif
  fail_unless(netif_default == NULL);

  IP4_ADDR(&test_ipaddr1, 192,168,0,1);
  IP4_ADDR(&test_netmask1, 255,255,255,0);
  IP4_ADDR(&test_gw1, 192,168,0,254);
  n = netif_add(&test_netif1, &test_ipaddr1, &test_netmask1,
                &test_gw1, NULL, default_netif_init, NULL);
  fail_unless(n == &test_netif1);

  IP4_ADDR(&test_ipaddr2, 192,168,1,1);
  IP4_ADDR(&test_netmask2, 255,255,255,0);
  IP4_ADDR(&test_gw2, 192,168,1,254);
  n = netif_add(&test_netif2, &test_ipaddr2, &test_netmask2,
                &test_gw2, NULL, default_netif_init, NULL);
  fail_unless(n == &test_netif2);

  netif_set_default(&test_netif1);
  netif_set_up(&test_netif1);
  netif_set_up(&test_netif2);
}

static void
default_netif_remove(void)
{
  fail_unless(netif_default == &test_netif1);
  netif_remove(&test_netif1);
  netif_remove(&test_netif2);
  fail_unless(netif_default == NULL);
#if LWIP_HAVE_LOOPIF
  fail_unless(netif_list != NULL); /* the loopif */
  fail_unless(netif_list->next == NULL);
#else
  fail_unless(netif_list == NULL);
#endif
}
/* Setups/teardown functions */

static void
udp_setup(void)
{
  udp_remove_all();
  default_netif_add();
  lwip_check_ensure_no_alloc(SKIP_POOL(MEMP_SYS_TIMEOUT));
}

static void
udp_teardown(void)
{
  udp_remove_all();
  default_netif_remove();
  lwip_check_ensure_no_alloc(SKIP_POOL(MEMP_SYS_TIMEOUT));
}


/* Test functions */

START_TEST(test_udp_new_remove)
{
  struct udp_pcb* pcb;
  LWIP_UNUSED_ARG(_i);

  fail_unless(MEMP_STATS_GET(used, MEMP_UDP_PCB) == 0);

  pcb = udp_new();
  fail_unless(pcb != NULL);
  if (pcb != NULL) {
    fail_unless(MEMP_STATS_GET(used, MEMP_UDP_PCB) == 1);
    udp_remove(pcb);
    fail_unless(MEMP_STATS_GET(used, MEMP_UDP_PCB) == 0);
  }
}
END_TEST

static void test_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p,
    const ip_addr_t *addr, u16_t port)
{
  struct test_udp_rxdata *ctr = (struct test_udp_rxdata *)arg;

  LWIP_UNUSED_ARG(addr);
  LWIP_UNUSED_ARG(port);

  fail_unless(arg != NULL);
  fail_unless(ctr->pcb == pcb);

  ctr->rx_cnt++;
  ctr->rx_bytes += p->tot_len;

  if (p != NULL) {
    pbuf_free(p);
  }
}

static struct pbuf *
test_udp_create_test_packet(u16_t length, u16_t port, u32_t dst_addr)
{
  err_t err;
  u8_t ret;
  struct udp_hdr *uh;
  struct ip_hdr *ih;
  struct pbuf *p;
  const u8_t test_data[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf};

  p = pbuf_alloc(PBUF_TRANSPORT, length, PBUF_POOL);
  fail_unless(p != NULL);
  if (p == NULL) {
    return NULL;
  }
  fail_unless(p->next == NULL);
  err = pbuf_take(p, test_data, length);
  fail_unless(err == ERR_OK);

  /* add UDP header */
  ret = pbuf_add_header(p, sizeof(struct udp_hdr));
  fail_unless(!ret);
  uh = (struct udp_hdr *)p->payload;
  uh->chksum = 0;
  uh->dest = uh->src = lwip_htons(port);
  uh->len = lwip_htons(p->tot_len);
  /* add IPv4 header */
  ret = pbuf_add_header(p, sizeof(struct ip_hdr));
  fail_unless(!ret);
  ih = (struct ip_hdr *)p->payload;
  memset(ih, 0, sizeof(*ih));
  ih->dest.addr = dst_addr;
  ih->_len = lwip_htons(p->tot_len);
  ih->_ttl = 32;
  ih->_proto = IP_PROTO_UDP;
  IPH_VHL_SET(ih, 4, sizeof(struct ip_hdr) / 4);
  IPH_CHKSUM_SET(ih, inet_chksum(ih, sizeof(struct ip_hdr)));
  return p;
}

/* bind 2 pcbs to specific netif IP and test which one gets broadcasts */
START_TEST(test_udp_broadcast_rx_with_2_netifs)
{
  err_t err;
  struct udp_pcb *pcb1, *pcb2;
  const u16_t port = 12345;
  struct test_udp_rxdata ctr1, ctr2;
  struct pbuf *p;
#if SO_REUSE
  struct udp_pcb *pcb_any;
  struct test_udp_rxdata ctr_any;
#endif
  LWIP_UNUSED_ARG(_i);

  pcb1 = udp_new();
  fail_unless(pcb1 != NULL);
  pcb2 = udp_new();
  fail_unless(pcb2 != NULL);

#if SO_REUSE
  pcb_any = udp_new();
  fail_unless(pcb_any != NULL);

  ip_set_option(pcb1, SOF_REUSEADDR);
  ip_set_option(pcb2, SOF_REUSEADDR);
  ip_set_option(pcb_any, SOF_REUSEADDR);

  err = udp_bind(pcb_any, NULL, port);
  fail_unless(err == ERR_OK);
  memset(&ctr_any, 0, sizeof(ctr_any));
  ctr_any.pcb = pcb_any;
  udp_recv(pcb_any, test_recv, &ctr_any);
#endif

  err = udp_bind(pcb1, &test_netif1.ip_addr, port);
  fail_unless(err == ERR_OK);
  err = udp_bind(pcb2, &test_netif2.ip_addr, port);
  fail_unless(err == ERR_OK);

  memset(&ctr1, 0, sizeof(ctr1));
  ctr1.pcb = pcb1;
  memset(&ctr2, 0, sizeof(ctr2));
  ctr2.pcb = pcb2;

  udp_recv(pcb1, test_recv, &ctr1);
  udp_recv(pcb2, test_recv, &ctr2);

  /* unicast to netif1 */
  p = test_udp_create_test_packet(16, port, test_ipaddr1.addr);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif1);
  fail_unless(err == ERR_OK);
  fail_unless(ctr1.rx_cnt == 1);
  fail_unless(ctr1.rx_bytes == 16);
  fail_unless(ctr2.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr1.rx_cnt = ctr1.rx_bytes = 0;

  /* unicast to netif2 */
  p = test_udp_create_test_packet(16, port, test_ipaddr2.addr);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif2);
  fail_unless(err == ERR_OK);
  fail_unless(ctr2.rx_cnt == 1);
  fail_unless(ctr2.rx_bytes == 16);
  fail_unless(ctr1.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr2.rx_cnt = ctr2.rx_bytes = 0;

  /* broadcast to netif1-broadcast, input to netif2 */
  p = test_udp_create_test_packet(16, port, test_ipaddr1.addr | ~test_netmask1.addr);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif2);
  fail_unless(err == ERR_OK);
  fail_unless(ctr1.rx_cnt == 1);
  fail_unless(ctr1.rx_bytes == 16);
  fail_unless(ctr2.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr1.rx_cnt = ctr1.rx_bytes = 0;

  /* broadcast to netif2-broadcast, input to netif1 */
  p = test_udp_create_test_packet(16, port, test_ipaddr2.addr | ~test_netmask2.addr);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif1);
  fail_unless(err == ERR_OK);
  fail_unless(ctr2.rx_cnt == 1);
  fail_unless(ctr2.rx_bytes == 16);
  fail_unless(ctr1.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr2.rx_cnt = ctr2.rx_bytes = 0;

  /* broadcast to global-broadcast, input to netif1 */
  p = test_udp_create_test_packet(16, port, 0xffffffff);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif1);
  fail_unless(err == ERR_OK);
  fail_unless(ctr1.rx_cnt == 1);
  fail_unless(ctr1.rx_bytes == 16);
  fail_unless(ctr2.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr1.rx_cnt = ctr1.rx_bytes = 0;

  /* broadcast to global-broadcast, input to netif2 */
  p = test_udp_create_test_packet(16, port, 0xffffffff);
  EXPECT_RET(p != NULL);
  err = ip4_input(p, &test_netif2);
  fail_unless(err == ERR_OK);
  fail_unless(ctr2.rx_cnt == 1);
  fail_unless(ctr2.rx_bytes == 16);
  fail_unless(ctr1.rx_cnt == 0);
#if SO_REUSE
  fail_unless(ctr_any.rx_cnt == 0);
#endif
  ctr2.rx_cnt = ctr2.rx_bytes = 0;
}
END_TEST

START_TEST(test_udp_bind)
{
  struct udp_pcb* pcb1;
  struct udp_pcb* pcb2;
  ip_addr_t ip1;
  ip_addr_t ip2;
  err_t err1;
  err_t err2;
  LWIP_UNUSED_ARG(_i);

  /* bind on same port using different IP address types */
  ip_addr_set_any_val(0, ip1);
  ip_addr_set_any_val(1, ip2);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V4);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V6);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_OK);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* bind on same port using SAME IPv4 address type */
  ip_addr_set_any_val(0, ip1);
  ip_addr_set_any_val(0, ip2);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V4);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V4);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_USE);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* bind on same port using SAME IPv6 address type */
  ip_addr_set_any_val(1, ip1);
  ip_addr_set_any_val(1, ip2);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V6);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V6);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_USE);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* Bind with different IP address type */
  ip_addr_set_any_val(0, ip1);
  ip_addr_set_any_val(1, ip2);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V6);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V4);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_OK);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* Bind with different IP numbers */
  IP_ADDR4(&ip1, 1, 2, 3, 4);
  IP_ADDR4(&ip2, 4, 3, 2, 1);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V6);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V4);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_OK);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* Bind with same IP numbers */
  IP_ADDR4(&ip1, 1, 2, 3, 4);
  IP_ADDR4(&ip2, 1, 2, 3, 4);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_V6);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V4);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_USE);

  udp_remove(pcb1);
  udp_remove(pcb2);

  /* bind on same port using ANY + IPv4 */
  ip1 = *IP_ANY_TYPE;
  IP_ADDR4(&ip2, 1, 2, 3, 4);

  pcb1 = udp_new_ip_type(IPADDR_TYPE_ANY);
  pcb2 = udp_new_ip_type(IPADDR_TYPE_V4);

  err1 = udp_bind(pcb1, &ip1, 2105);
  err2 = udp_bind(pcb2, &ip2, 2105);

  fail_unless(err1 == ERR_OK);
  fail_unless(err2 == ERR_USE);

  udp_remove(pcb1);
  udp_remove(pcb2);
}
END_TEST

#if LWIP_IPV4
static u16_t test_udp_output_flags;

static err_t
test_udp_dontfrag_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
  const struct ip_hdr *hdr = (const struct ip_hdr *)p->payload;

  fail_unless(p->len >= IP_HLEN);
  fail_unless(inet_chksum(hdr, IPH_HL_BYTES(hdr)) == 0);
  test_udp_output_flags = lwip_ntohs(IPH_OFFSET(hdr));
  return default_netif_output(netif, p, ipaddr);
}

static void
test_udp_dontfrag_send(struct udp_pcb *pcb, const ip_addr_t *dest, pbuf_layer layer,
                       u16_t len, err_t expected)
{
  struct pbuf *p = pbuf_alloc(layer, len, PBUF_RAM);

  fail_unless(p != NULL);
  if (len != 0) {
    memset(p->payload, 0, len);
  }
  fail_unless(udp_sendto(pcb, p, dest, 1234) == expected);
  if (expected == ERR_MSGSIZE) {
    fail_unless(p->tot_len == len);
  }
  pbuf_free(p);
}

START_TEST(test_udp_dontfrag)
{
  struct udp_pcb *pcb;
  ip_addr_t dest1, dest2;
  u16_t payload_len = 100;
  LWIP_UNUSED_ARG(_i);

  test_netif1.mtu = 128;
  test_netif2.mtu = 256;
  test_netif1.output = test_udp_dontfrag_output;
  test_netif2.output = test_udp_dontfrag_output;
  IP_ADDR4(&dest1, 192, 168, 0, 2);
  IP_ADDR4(&dest2, 192, 168, 1, 2);
  pcb = udp_new();
  fail_unless(pcb != NULL);

  /* Default output is unchanged. */
  output_ctr = 0;
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len, ERR_OK);
  fail_unless(output_ctr == 1);
  fail_unless((test_udp_output_flags & IP_DF) == 0);

  udp_set_flags(pcb, UDP_FLAGS_DONTFRAG);

  /* Both in-place and separate UDP header allocation preserve DF. */
  output_ctr = 0;
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len, ERR_OK);
  fail_unless(output_ctr == 1);
  fail_unless(test_udp_output_flags == IP_DF);
  test_udp_dontfrag_send(pcb, &dest1, PBUF_RAW, payload_len, ERR_OK);
  fail_unless(output_ctr == 2);
  fail_unless(test_udp_output_flags == IP_DF);
  test_udp_dontfrag_send(pcb, &dest1, PBUF_RAW, 0, ERR_OK);
  fail_unless(output_ctr == 3);
  fail_unless(test_udp_output_flags == IP_DF);

  /* A datagram one byte over the selected interface MTU is not sent. */
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len + 1, ERR_MSGSIZE);
  test_udp_dontfrag_send(pcb, &dest1, PBUF_RAW, payload_len + 1, ERR_MSGSIZE);
  fail_unless(output_ctr == 3);

  /* The same datagram fits through a different interface. */
  test_udp_dontfrag_send(pcb, &dest2, PBUF_TRANSPORT, payload_len + 1, ERR_OK);
  fail_unless(output_ctr == 4);
  fail_unless(test_udp_output_flags == IP_DF);

  /* A zero interface MTU imposes no additional limit on valid datagrams. */
  test_netif1.mtu = 0;
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len + 1, ERR_OK);
  fail_unless(output_ctr == 5);
  fail_unless(test_udp_output_flags == IP_DF);
  {
    /* IPv4 allows a maximum UDP payload of 65507 bytes. */
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 65508, PBUF_POOL);
    fail_unless(p != NULL);
    fail_unless(udp_sendto(pcb, p, &dest1, 1234) == ERR_MSGSIZE);
    fail_unless(p->tot_len == 65508);
    fail_unless(output_ctr == 5);
    pbuf_free(p);
  }
  test_netif1.mtu = 128;

  /* A disabled DF request restores the previous behaviour. */
  udp_clear_flags(pcb, UDP_FLAGS_DONTFRAG);
  output_ctr = 0;
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len, ERR_OK);
  fail_unless(output_ctr == 1);
  fail_unless((test_udp_output_flags & IP_DF) == 0);
#if IP_FRAG
  output_ctr = 0;
  test_udp_dontfrag_send(pcb, &dest1, PBUF_TRANSPORT, payload_len + 1, ERR_OK);
  fail_unless(output_ctr > 1);
  fail_unless((test_udp_output_flags & IP_DF) == 0);
#endif /* IP_FRAG */

  udp_remove(pcb);
}
END_TEST

#if LWIP_SOCKET && defined(IP_MTU_DISCOVER) && \
    defined(IP_PMTUDISC_DONT) && defined(IP_PMTUDISC_DO)
START_TEST(test_udp_dontfrag_socket)
{
  int s, mode;
  int value;
  socklen_t optlen;
  struct sockaddr_in dest;
  struct iovec iov[2];
  struct msghdr msg;
  u8_t payload[101] = {0};
  LWIP_UNUSED_ARG(_i);

  test_netif1.mtu = 128;
  test_netif1.output = test_udp_dontfrag_output;
  memset(&dest, 0, sizeof(dest));
  dest.sin_family = AF_INET;
  dest.sin_port = PP_HTONS(1234);
  dest.sin_addr.s_addr = PP_HTONL(LWIP_MAKEU32(192, 168, 0, 2));

  s = lwip_socket(AF_INET, SOCK_DGRAM, 0);
  fail_unless(s >= 0);

  optlen = sizeof(value);
  fail_unless(lwip_getsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &value, &optlen) == 0);
  fail_unless(value == IP_PMTUDISC_DONT);

  mode = IP_PMTUDISC_DO;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == 0);
  mode = -1;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == -1);
  fail_unless(errno == EINVAL);
  /* Linux's per-route (WANT) and probing modes are not implemented. */
  mode = 1;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == -1);
  fail_unless(errno == EINVAL);
  mode = 3;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == -1);
  fail_unless(errno == EINVAL);
  optlen = sizeof(value);
  fail_unless(lwip_getsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &value, &optlen) == 0);
  fail_unless(value == IP_PMTUDISC_DO);

  output_ctr = 0;
  fail_unless(lwip_sendto(s, payload, 100, 0, (struct sockaddr *)&dest, sizeof(dest)) == 100);
  fail_unless(output_ctr == 1 && test_udp_output_flags == IP_DF);
  fail_unless(lwip_sendto(s, payload, sizeof(payload), 0, (struct sockaddr *)&dest, sizeof(dest)) == -1);
  fail_unless(errno == EMSGSIZE && output_ctr == 1);

  memset(&msg, 0, sizeof(msg));
  iov[0].iov_base = payload;
  iov[0].iov_len = 50;
  iov[1].iov_base = payload + 50;
  iov[1].iov_len = 51;
  msg.msg_iov = iov;
  msg.msg_iovlen = 2;
  msg.msg_name = &dest;
  msg.msg_namelen = sizeof(dest);
  fail_unless(lwip_sendmsg(s, &msg, 0) == -1);
  fail_unless(errno == EMSGSIZE && output_ctr == 1);
  iov[1].iov_len = 50;
  fail_unless(lwip_sendmsg(s, &msg, 0) == 100);
  fail_unless(output_ctr == 2 && test_udp_output_flags == IP_DF);

  /* Connected send and subsequent successful transmission. */
  fail_unless(lwip_connect(s, (struct sockaddr *)&dest, sizeof(dest)) == 0);
  fail_unless(lwip_send(s, payload, sizeof(payload), 0) == -1);
  fail_unless(errno == EMSGSIZE && output_ctr == 2);
  fail_unless(lwip_send(s, payload, 100, 0) == 100);
  fail_unless(output_ctr == 3 && test_udp_output_flags == IP_DF);

  mode = IP_PMTUDISC_DONT;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == 0);
  optlen = sizeof(value);
  fail_unless(lwip_getsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &value, &optlen) == 0);
  fail_unless(value == IP_PMTUDISC_DONT);
  fail_unless(lwip_send(s, payload, 100, 0) == 100);
  fail_unless(output_ctr == 4 && (test_udp_output_flags & IP_DF) == 0);
  fail_unless(lwip_close(s) == 0);
#if LWIP_TCP
  s = lwip_socket(AF_INET, SOCK_STREAM, 0);
  fail_unless(s >= 0);
  mode = IP_PMTUDISC_DO;
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == -1);
  fail_unless(errno == ENOPROTOOPT);
  fail_unless(lwip_close(s) == 0);
#endif /* LWIP_TCP */
}
END_TEST

#if LWIP_IPV6 && LWIP_HAVE_LOOPIF
START_TEST(test_udp_dontfrag_ipv6)
{
  int s, mode = IP_PMTUDISC_DO;
  struct sockaddr_in6 addr;
  struct in6_addr loopback = IN6ADDR_LOOPBACK_INIT;
  socklen_t addrlen;
  const u8_t data = 0x42;
  u8_t received;
  LWIP_UNUSED_ARG(_i);

  s = lwip_socket(AF_INET6, SOCK_DGRAM, 0);
  fail_unless(s >= 0);
  memset(&addr, 0, sizeof(addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_addr = loopback;
  fail_unless(lwip_bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  addrlen = sizeof(addr);
  fail_unless(lwip_getsockname(s, (struct sockaddr *)&addr, &addrlen) == 0);

  /* The IPv4 option must not change normal IPv6 sends. */
  fail_unless(lwip_setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) == 0);
  fail_unless(lwip_sendto(s, &data, sizeof(data), 0, (struct sockaddr *)&addr, addrlen) == sizeof(data));
  tcpip_thread_poll_one();
  fail_unless(lwip_recv(s, &received, sizeof(received), MSG_DONTWAIT) == sizeof(received));
  fail_unless(received == data);
  fail_unless(lwip_close(s) == 0);
}
END_TEST
#endif /* LWIP_IPV6 && LWIP_HAVE_LOOPIF */
#endif /* LWIP_SOCKET and IP_MTU_DISCOVER */
#endif /* LWIP_IPV4 */

/** Create the suite including all tests for this module */
Suite *
udp_suite(void)
{
  testfunc tests[] = {
    TESTFUNC(test_udp_new_remove),
    TESTFUNC(test_udp_broadcast_rx_with_2_netifs),
    TESTFUNC(test_udp_bind),
#if LWIP_IPV4
    TESTFUNC(test_udp_dontfrag),
#if LWIP_SOCKET && defined(IP_MTU_DISCOVER) && \
    defined(IP_PMTUDISC_DONT) && defined(IP_PMTUDISC_DO)
    TESTFUNC(test_udp_dontfrag_socket),
#if LWIP_IPV6 && LWIP_HAVE_LOOPIF
    TESTFUNC(test_udp_dontfrag_ipv6),
#endif /* LWIP_IPV6 && LWIP_HAVE_LOOPIF */
#endif /* LWIP_SOCKET and IP_MTU_DISCOVER */
#endif /* LWIP_IPV4 */
  };
  return create_suite("UDP", tests, sizeof(tests)/sizeof(testfunc), udp_setup, udp_teardown);
}
