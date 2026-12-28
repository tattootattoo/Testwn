#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../driver/wm_policy.h"

static unsigned w(wm_char *d, const char *s) { unsigned n = 0; while ((d[n] = (unsigned char)s[n])) n++; return n; }
static wm_policy one(const char *s) { wm_policy p = {WM_VERSION, 1, {{0}}}; w(p.names[0], s); return p; }
static int blocked(const wm_policy *p, const char *path) { wm_char b[256]; unsigned n = w(b, path); return wm_blocked(p, b, n); }

int main(void)
{
    wm_policy p = one("Tool.exe"), bad;
    assert(sizeof(wm_policy) == 4104);
    assert(wm_valid(&p));
    assert(blocked(&p, "\\??\\C:\\x\\tool.EXE"));
    assert(blocked(&p, "tool.exe"));
    assert(!blocked(&p, "C:\\x\\mytool.exe"));
    assert(!blocked(&p, "C:\\x\\tool.exe.bak"));
    assert(!blocked(&p, "C:\\tool.exe\\"));
    assert(!blocked(&p, ""));
    bad = p; bad.version = 2; assert(!wm_valid(&bad));
    bad = p; bad.count = 33; assert(!wm_valid(&bad));
    bad = one(""); assert(!wm_valid(&bad));
    bad = one("a\\b"); assert(!wm_valid(&bad));
    bad = one("LSASS.exe"); assert(!wm_valid(&bad));
    bad = one("userinit.exe"); assert(!wm_valid(&bad));
    bad = one("WM-Agent.exe"); assert(!wm_valid(&bad));
    memset(bad.names[0], 1, sizeof(bad.names[0])); assert(!wm_valid(&bad));
    puts("C policy tests: OK");
    return 0;
}
