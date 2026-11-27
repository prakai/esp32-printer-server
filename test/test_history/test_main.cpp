// Runs on the PC (pio test -e native) or on the board (pio test -e usb)
#include <unity.h>
#include "../../src/job_history.h"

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

void test_server_name() {
  TEST_ASSERT_TRUE(validServerName("printserver"));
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
  return UNITY_END();
}

#ifdef ARDUINO   // on the board: pio test -e usb
#include <Arduino.h>
void setup() { delay(2000); runAll(); }
void loop() {}
#else            // on the PC: pio test -e native (needs gcc/g++)
int main() { return runAll(); }
#endif
