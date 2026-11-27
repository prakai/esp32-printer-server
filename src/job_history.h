#ifndef JOB_HISTORY_H
#define JOB_HISTORY_H
// Plain C++ (no Arduino deps) so it can be unit-tested with `pio test -e native`.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct JobRecord {
  uint32_t endUptimeS;   // device uptime when the job ended
  uint32_t bytes;
  uint32_t durationMs;
  char     client[16];
  char     proto[5];     // "RAW" / "IPP"
  bool     ok;
};

// Fixed ring of the last N jobs. Not thread-safe: the owner guards it.
template <size_t N>
class JobHistory {
public:
  void add(const JobRecord& r) {
    _r[_head] = r;
    _head = (_head + 1) % N;
    if (_count < N) _count++;
  }
  size_t count() const { return _count; }
  // i = 0 is the newest record
  const JobRecord& at(size_t i) const { return _r[(_head + N - 1 - i) % N]; }

private:
  JobRecord _r[N] = {};
  size_t _head = 0, _count = 0;
};

// Valid DNS label: a-z 0-9 '-', 1..63 chars, no leading/trailing '-'.
inline bool validServerName(const char* s) {
  size_t n = s ? strlen(s) : 0;
  if (n < 1 || n > 63 || s[0] == '-' || s[n - 1] == '-') return false;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
  }
  return true;
}

#endif // JOB_HISTORY_H
