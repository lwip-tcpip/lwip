#ifndef LWIP_HDR_TEST_PPPOE_H
#define LWIP_HDR_TEST_PPPOE_H

#include "../lwip_check.h"
#include "netif/ppp/ppp.h"

#if PPP_SUPPORT && PPPOE_SUPPORT

Suite* pppoe_suite(void);

#endif /* PPP_SUPPORT && PPPOE_SUPPORT */

#endif /* LWIP_HDR_TEST_PPPOE_H */
