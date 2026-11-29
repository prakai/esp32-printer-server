#ifndef NET_UTIL_H
#define NET_UTIL_H
// Pure IPv4 checks for the static-IP setting (unit-tested on the host).
// Addresses are host-order uint32: a.b.c.d -> (a<<24)|(b<<16)|(c<<8)|d.
#include <stdint.h>

inline uint32_t ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
  return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | d;
}

// Contiguous netmask between /8 and /30.
inline bool validNetmask(uint32_t m) {
  uint32_t host = ~m;
  if ((host & (host + 1)) != 0) return false;           // ones must be contiguous from the top
  return m >= 0xFF000000u && m <= 0xFFFFFFFCu;
}

// Host address inside the subnet: not the network or broadcast address.
inline bool validHost(uint32_t ip, uint32_t mask) {
  uint32_t h = ip & ~mask;
  return h != 0 && h != ~mask && (ip >> 24) != 0 && (ip >> 24) < 224 && (ip >> 24) != 127;
}

// Static IP + mask + gateway make a usable combination.
inline bool validStaticIp(uint32_t ip, uint32_t mask, uint32_t gw) {
  return validNetmask(mask) && validHost(ip, mask) && validHost(gw, mask) &&
         (ip & mask) == (gw & mask) && ip != gw;
}

#endif // NET_UTIL_H
