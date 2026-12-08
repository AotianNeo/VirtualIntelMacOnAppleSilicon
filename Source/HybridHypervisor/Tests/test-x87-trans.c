// Host driver for Monitor/x87_trans.h & x87_sincos_q127. Tests/test-x87-trans.py checks results against 140-digit Decimal.
#include <stdio.h>
#include <string.h>
#include "../Monitor/x87_trans.h"

static void print_res(bool ok, int neg, int e, trig_u128 mag) {
    if (!ok) {
        printf("fallback\n");
        return;
    }
    printf("ok %d %d %016llx %016llx\n", neg, e, (unsigned long long)(mag >> 64), (unsigned long long)mag);
}

int main(void) {
    char cmd[32];
    while (scanf("%31s", cmd) == 1) {
        if (!strcmp(cmd, "sincos")) {
            unsigned long long m;
            int e;
            if (scanf("%llx %d", &m, &e) != 2) return 2;
            trig_u128 sm, cm;
            bool sn, cn;
            if (x87_sincos_q127(m, e, &sm, &sn, &cm, &cn))
                printf("ok %d %016llx %016llx %d %016llx %016llx\n",
                       sn, (unsigned long long)(sm >> 64), (unsigned long long)sm,
                       cn, (unsigned long long)(cm >> 64), (unsigned long long)cm);
            else
                printf("fallback\n");
        } else if (!strcmp(cmd, "tan")) {
            unsigned long long m;
            int e;
            if (scanf("%llx %d", &m, &e) != 2) return 2;
            trig_u128 mag;
            int eo;
            bool neg;
            bool ok = x87_fptan_q127(m, e, &mag, &eo, &neg);
            print_res(ok, neg, eo, mag);
        } else if (!strcmp(cmd, "atan2")) {
            unsigned long long my, mx;
            int ey, ex, xneg;
            if (scanf("%llx %d %llx %d %d", &my, &ey, &mx, &ex, &xneg) != 5) return 2;
            trig_u128 mag;
            int eo;
            bool ok = x87_fpatan_q126(my, ey, mx, ex, xneg != 0, &mag, &eo);
            print_res(ok, 0, eo, mag);
        } else if (!strcmp(cmd, "log2")) {
            unsigned long long m;
            int e;
            if (scanf("%llx %d", &m, &e) != 2) return 2;
            trig_u128 mag;
            int eo;
            bool neg;
            bool ok = x87_log2_q127(m, e, &mag, &eo, &neg);
            print_res(ok, neg, eo, mag);
        } else if (!strcmp(cmd, "log2p1")) {
            unsigned long long m;
            int e, xneg;
            if (scanf("%llx %d %d", &m, &e, &xneg) != 3) return 2;
            trig_u128 mag;
            int eo;
            bool neg;
            bool ok = x87_log2p1_q127(m, e, xneg != 0, &mag, &eo, &neg);
            print_res(ok, neg, eo, mag);
        } else if (!strcmp(cmd, "f2xm1")) {
            unsigned long long m;
            int e, xneg;
            if (scanf("%llx %d %d", &m, &e, &xneg) != 3) return 2;
            trig_u128 mag;
            int eo;
            bool ok = x87_f2xm1_q127(m, e, xneg != 0, &mag, &eo);
            print_res(ok, xneg != 0, eo, mag);
        } else {
            return 2;
        }
    }
    return 0;
}
