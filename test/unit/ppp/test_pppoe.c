#include "test_pppoe.h"

#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "lwip/prot/ethernet.h"
#include "netif/ethernet.h"
#include "netif/ppp/pppoe.h"
#include "netif/ppp/ppp.h"

#if PPP_SUPPORT && PPPOE_SUPPORT
#ifdef PPP_INCLUDE_SETTINGS_HEADER
#undef PPP_INCLUDE_SETTINGS_HEADER /* including ppp_settings.h does not work at least for win32 port */
#endif
#include "netif/ppp/ppp_impl.h"
#include <string.h>

#define TEST_SESSION_ID 0x1234

static struct netif eth_netif;
static struct netif ppp_netif;
static ppp_pcb *ppp;
static int free_in_status_cb;

static int tx_count;
static int tx_padt_count;
static int status_count;
static int status_err;

static err_t test_linkoutput(struct netif *netif, struct pbuf *p)
{
  u8_t *data = (u8_t *)p->payload;
  LWIP_UNUSED_ARG(netif);

  tx_count++;
  if (data[SIZEOF_ETH_HDR + 1] == PPPOE_CODE_PADT) {
    tx_padt_count++;
  }
  return ERR_OK;
}

static err_t test_eth_init(struct netif *netif)
{
  netif->linkoutput = test_linkoutput;
  netif->mtu = 1500;
  netif->hwaddr_len = ETH_HWADDR_LEN;
  netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHERNET | NETIF_FLAG_LINK_UP;
  return ERR_OK;
}

static void test_status_cb(ppp_pcb *pcb, int err_code, void *ctx)
{
  LWIP_UNUSED_ARG(ctx);
  status_count++;
  status_err = err_code;
  if (free_in_status_cb) {
    fail_unless(ppp_free(pcb) == ERR_OK);
    ppp = NULL;
  }
}

/* Let the access concentrator answer with a PADO or PADS */
static void test_disc_input(u8_t code, u16_t session)
{
  struct pppoe_softc *sc = (struct pppoe_softc *)ppp->link_ctx_cb;
  u16_t len = 4 + sizeof(sc);
  struct pbuf *p = pbuf_alloc(PBUF_RAW, SIZEOF_ETH_HDR + 6 + len, PBUF_RAM);
  u8_t *data;

  fail_unless(p != NULL);
  data = (u8_t *)p->payload;
  memset(data, 0, p->len);
  data += SIZEOF_ETH_HDR;
  data[0] = PPPOE_VERTYPE;
  data[1] = code;
  data[2] = (u8_t)(session >> 8);
  data[3] = (u8_t)session;
  data[5] = (u8_t)len;
  data[6] = (u8_t)(PPPOE_TAG_HUNIQUE >> 8);
  data[7] = (u8_t)PPPOE_TAG_HUNIQUE;
  data[9] = sizeof(sc);
  memcpy(&data[10], &sc, sizeof(sc));
  pppoe_disc_input(&eth_netif, p);
}

static void test_open_session(void)
{
  struct pppoe_softc *sc = (struct pppoe_softc *)ppp->link_ctx_cb;
  test_disc_input(PPPOE_CODE_PADO, 0);
  test_disc_input(PPPOE_CODE_PADS, TEST_SESSION_ID);
  fail_unless(sc->sc_state == PPPOE_STATE_SESSION);
  fail_unless(ppp->phase == PPP_PHASE_ESTABLISH);
}

/* Remove the ethernet netif and make any later access to it visible */
static void test_remove_eth_netif(void)
{
  netif_remove(&eth_netif);
  memset(&eth_netif, 0, sizeof(eth_netif));
}

static void test_run_timers(u32_t seconds)
{
  while (seconds-- > 0) {
    lwip_sys_now += 1000;
    sys_check_timeouts();
  }
}

static void pppoe_setup(void)
{
  fail_if(ppp != NULL);
  free_in_status_cb = 0;
  tx_count = tx_padt_count = status_count = status_err = 0;
  fail_unless(netif_add_noaddr(&eth_netif, NULL, test_eth_init, ethernet_input) != NULL);
  netif_set_up(&eth_netif);
  ppp = pppoe_create(&ppp_netif, &eth_netif, NULL, NULL, test_status_cb, NULL);
  fail_if(ppp == NULL);
  fail_unless(ppp_connect(ppp, 0) == ERR_OK);
  fail_unless(tx_count == 1);
}

static void pppoe_teardown(void)
{
  if (ppp != NULL) {
    fail_unless(ppp_free(ppp) == ERR_OK);
    ppp = NULL;
  }
}

START_TEST(test_pppoe_netif_removed_discovery)
{
  LWIP_UNUSED_ARG(_i);

  test_remove_eth_netif();
  fail_unless(status_count == 1);
  fail_unless(status_err == PPPERR_USER);
  fail_unless(ppp->phase == PPP_PHASE_DEAD);

  test_run_timers(60);
  fail_unless(tx_count == 1);
  fail_unless(status_count == 1);

  /* there is no interface to connect through any more */
  fail_unless(ppp_connect(ppp, 0) == ERR_OK);
  fail_unless(status_count == 2);
  fail_unless(status_err == PPPERR_OPEN);
  fail_unless(tx_count == 1);
}
END_TEST

START_TEST(test_pppoe_netif_removed_session)
{
  int sent;
  LWIP_UNUSED_ARG(_i);

  test_open_session();
  sent = tx_count;
  test_remove_eth_netif();
  fail_unless(tx_padt_count == 1);
  fail_unless(tx_count == sent + 1);

  /* LCP gives up on the Terminate-Request */
  test_run_timers(60);
  fail_unless(tx_count == sent + 1);
  fail_unless(status_count == 1);
  fail_unless(status_err == PPPERR_USER);
  fail_unless(ppp->phase == PPP_PHASE_DEAD);
}
END_TEST

START_TEST(test_pppoe_netif_removed_running)
{
  int sent;
  LWIP_UNUSED_ARG(_i);

  test_open_session();
  ppp->phase = PPP_PHASE_RUNNING; /* skip the negotiation */
  sent = tx_count;
  test_remove_eth_netif();
  fail_unless(tx_padt_count == 1);
  fail_unless(tx_count == sent + 1);
  fail_unless(status_count == 1);
  fail_unless(ppp->phase == PPP_PHASE_DEAD);

  test_run_timers(60);
  fail_unless(tx_count == sent + 1);
}
END_TEST

START_TEST(test_pppoe_netif_removed_free_in_callback)
{
  LWIP_UNUSED_ARG(_i);

  free_in_status_cb = 1;
  test_remove_eth_netif();
  fail_unless(status_count == 1);
  fail_unless(ppp == NULL);
  test_run_timers(60);
  fail_unless(tx_count == 1);
}
END_TEST

/** Create the suite including all tests for this module */
Suite *
pppoe_suite(void)
{
  testfunc tests[] = {
    TESTFUNC(test_pppoe_netif_removed_discovery),
    TESTFUNC(test_pppoe_netif_removed_session),
    TESTFUNC(test_pppoe_netif_removed_running),
    TESTFUNC(test_pppoe_netif_removed_free_in_callback)
  };
  return create_suite("PPPOE", tests, sizeof(tests)/sizeof(testfunc), pppoe_setup, pppoe_teardown);
}

#endif /* PPP_SUPPORT && PPPOE_SUPPORT */
