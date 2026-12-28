/* Pure policy logic: no kernel calls, so it is unit-testable on any host. */
#pragma once
#define WM_VERSION 1u
#define WM_MAX_RULES 32u
#define WM_NAME_LEN 64u

typedef unsigned short wm_char;
typedef struct {
    unsigned int version;
    unsigned int count;
    wm_char names[WM_MAX_RULES][WM_NAME_LEN];
} wm_policy;

static const char *const wm_critical[] = {
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe",
    "userinit.exe", "logonui.exe", "dwm.exe", "wm-agent.exe"
};

static wm_char wm_lower(wm_char c) { return (c >= 'A' && c <= 'Z') ? (wm_char)(c + 32) : c; }

/* Compares a counted string with a NUL-terminated rule, ASCII case-insensitive. */
static int wm_equal(const wm_char *name, unsigned len, const wm_char *rule)
{
    unsigned i;
    if (len >= WM_NAME_LEN) return 0;
    for (i = 0; i < len; i++)
        if (!rule[i] || wm_lower(name[i]) != wm_lower(rule[i])) return 0;
    return rule[len] == 0;
}

/* The kernel never trusts the caller: validate again here. */
static int wm_valid(const wm_policy *p)
{
    unsigned r, i, c;
    if (p->version != WM_VERSION || p->count > WM_MAX_RULES) return 0;
    for (r = 0; r < p->count; r++) {
        for (i = 0; i < WM_NAME_LEN && p->names[r][i]; i++)
            if (p->names[r][i] == '\\' || p->names[r][i] == '/') return 0;
        if (i == 0 || i == WM_NAME_LEN) return 0;
        for (c = 0; c < sizeof(wm_critical) / sizeof(wm_critical[0]); c++) {
            const char *k = wm_critical[c];
            unsigned n = 0;
            while (k[n] && wm_lower(p->names[r][n]) == (wm_char)k[n]) n++;
            if (!k[n] && !p->names[r][n]) return 0;
        }
    }
    return 1;
}

static int wm_blocked(const wm_policy *p, const wm_char *path, unsigned len)
{
    unsigned r, start = len;
    while (start && path[start - 1] != '\\') start--;
    for (r = 0; r < p->count; r++)
        if (wm_equal(path + start, len - start, p->names[r])) return 1;
    return 0;
}
