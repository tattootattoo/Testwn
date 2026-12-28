/* Random inputs under ASan/UBSan: validation and matching must stay in bounds. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../driver/wm_policy.h"

int main(void)
{
    static wm_policy p;
    const char set[] = "aA.\\/e";
    int it, accepted = 0;
    unsigned r, i;
    srand(1);
    for (it = 0; it < 50000; it++) {
        unsigned len = rand() % 100;
        wm_char *path = malloc(len * sizeof(wm_char) + 1); /* tight buffer */
        p.version = 1;
        p.count = rand() % 4;
        for (r = 0; r < p.count; r++) {
            unsigned n = rand() % 8 ? (unsigned)rand() % 5u : WM_NAME_LEN;
            for (i = 0; i < WM_NAME_LEN; i++) p.names[r][i] = i < n ? set[rand() % 6] : 0;
        }
        for (i = 0; i < len; i++) path[i] = set[rand() % 6];
        if (wm_valid(&p)) { accepted++; (void)wm_blocked(&p, path, len); }
        free(path);
    }
    assert(accepted > 0);
    printf("fuzz: OK (%d accepted)\n", accepted);
    return 0;
}
