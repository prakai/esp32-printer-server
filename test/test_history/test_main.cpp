// Runs on the PC (pio test -e native) or on the board (pio test -e n16r8)
#include <unity.h>
#include "../../src/job_history.h"
#include "../../src/status_led.h"
#include "../../src/net_util.h"

void setUp() {}
void tearDown() {}

static JobRecord rec(uint32_t b) { JobRecord r = {}; r.bytes = b; return r; }

void test_ring_wraps_newest_first() {
  JobHistory<3> h;
  TEST_ASSERT_EQUAL(0, h.count());
  for (uint32_t i = 1; i <= 5; i++) h.add(rec(i));   // 5 adds into 3 slots
  TEST_ASSERT_EQUAL(3, h.count());
  TEST_ASSERT_EQUAL(5, h.at(0).bytes);
  TEST_ASSERT_EQUAL(4, h.at(1).bytes);
  TEST_ASSERT_EQUAL(3, h.at(2).bytes);
}

void test_led_patterns() {
  TEST_ASSERT_TRUE(ledPatOn(PAT_BEACON5, 0));
  TEST_ASSERT_TRUE(ledPatOn(PAT_BEACON5, 79));
  TEST_ASSERT_FALSE(ledPatOn(PAT_BEACON5, 80));
  TEST_ASSERT_FALSE(ledPatOn(PAT_BEACON5, 2500));
  TEST_ASSERT_TRUE(ledPatOn(PAT_BEACON5, 5000));
  TEST_ASSERT_TRUE(ledPatOn(PAT_DOUBLE3, 0));
  TEST_ASSERT_FALSE(ledPatOn(PAT_DOUBLE3, 100));
  TEST_ASSERT_TRUE(ledPatOn(PAT_DOUBLE3, 200));
  TEST_ASSERT_FALSE(ledPatOn(PAT_DOUBLE3, 300));
  TEST_ASSERT_TRUE(ledPatOn(PAT_DOUBLE3, 3000));
  TEST_ASSERT_TRUE(ledPatOn(PAT_LONG1, 500));
  TEST_ASSERT_FALSE(ledPatOn(PAT_LONG1, 1500));
  TEST_ASSERT_TRUE(ledPatOn(PAT_FAST, 0));
  TEST_ASSERT_FALSE(ledPatOn(PAT_FAST, 100));
  TEST_ASSERT_TRUE(ledPatOn(PAT_FAST, 200));
  TEST_ASSERT_TRUE(ledPatOn(PAT_STEADY, 12345));
  TEST_ASSERT_FALSE(ledPatOn(PAT_OFF, 0));
}

void test_static_ip() {
  const uint32_t m24 = ipv4(255, 255, 255, 0);
  TEST_ASSERT_TRUE(validStaticIp(ipv4(192, 168, 1, 50), m24, ipv4(192, 168, 1, 1)));
  TEST_ASSERT_TRUE(validStaticIp(ipv4(10, 0, 5, 9), ipv4(255, 0, 0, 0), ipv4(10, 0, 0, 1)));
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 2, 50), m24, ipv4(192, 168, 1, 1)));   // other subnet
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 1, 1), m24, ipv4(192, 168, 1, 1)));    // ip == gw
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 1, 0), m24, ipv4(192, 168, 1, 1)));    // network addr
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 1, 255), m24, ipv4(192, 168, 1, 1)));  // broadcast
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 1, 50), ipv4(255, 0, 255, 0), ipv4(192, 168, 1, 1)));  // holes
  TEST_ASSERT_FALSE(validStaticIp(ipv4(192, 168, 1, 50), 0, ipv4(192, 168, 1, 1)));     // /0
  TEST_ASSERT_FALSE(validStaticIp(ipv4(127, 0, 0, 5), ipv4(255, 0, 0, 0), ipv4(127, 0, 0, 1)));  // loopback
}

void test_server_name() {
  TEST_ASSERT_TRUE(validServerName("printserver"));
  TEST_ASSERT_TRUE(validServerName("printer-cab92c"));   // default = lowercase AP SSID
  TEST_ASSERT_TRUE(validServerName("office-printer-2"));
  TEST_ASSERT_TRUE(validServerName("a"));
  TEST_ASSERT_FALSE(validServerName(""));
  TEST_ASSERT_FALSE(validServerName("-abc"));
  TEST_ASSERT_FALSE(validServerName("abc-"));
  TEST_ASSERT_FALSE(validServerName("My_Printer!"));
  TEST_ASSERT_FALSE(validServerName("UPPER"));
  TEST_ASSERT_FALSE(validServerName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")); // 64
}

static int runAll() {
  UNITY_BEGIN();
  RUN_TEST(test_ring_wraps_newest_first);
  RUN_TEST(test_server_name);
  RUN_TEST(test_led_patterns);
  RUN_TEST(test_static_ip);
  return UNITY_END();
}

#ifdef ARDUINO   // on the board: pio test -e n16r8
#include <Arduino.h>
void setup() { delay(2000); runAll(); }
void loop() {}
#else            // on the PC: pio test -e native (needs gcc/g++)
int main() { return runAll(); }
#endif
