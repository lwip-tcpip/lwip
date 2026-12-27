/*
 * lwIP options of lwip_unix_port_tests, the tests of the unix port's
 * sys_arch.c: with NO_SYS, it needs nothing else from lwIP.
 */
#ifndef LWIP_HDR_LWIPOPTS_H
#define LWIP_HDR_LWIPOPTS_H

#define NO_SYS          1
#define LWIP_NETCONN    0
#define LWIP_SOCKET     0
#define LWIP_STATS      0

#endif /* LWIP_HDR_LWIPOPTS_H */
