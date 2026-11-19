// Disable LeakSanitizer at build time (leaks are not the bug class fuzzed here); ASan and UBSan
// stay fully active. Linked into every fuzz and -standalone binary by mayhem/build.sh.
extern "C" int __lsan_is_turned_off() { return 1; }
