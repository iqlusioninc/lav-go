/* Optional test adapter. Link against the pinned, unmodified C implementation.
 * The length-delimited input is local to this test, on the x86 C reference. */
#include "lav.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define READ(ptr, count) do { \
    if (fread((ptr), sizeof *(ptr), (count), stdin) != (count)) return 2; \
} while (0)

int main(void) {
    uint8_t param_seed[32], msg[256];
    uint32_t len;
    static LAV_PP pp;
    LAV_PK pk;

    LAV_VRF out = {0};
    LANES_PLUS_Rq z[LAV_L];
    int64_t gamma[2 * LANES_PLUS_D];
    LANES_PROOF *p = &out.sigma.pi.lanes_proof;
    aes256ctr_ctx rng;

    READ(param_seed, 32);
    for (size_t i = 0; i < LAV_N; ++i) {
        for (size_t j = 0; j < LANES_PLUS_D; ++j) {
            uint32_t x;
            READ(&x, 1);
            if (x >= UINT32_C(2281701377)) return 2;
            pk.t[i].poly[j] = x;
        }
    }
    READ(&len, 1);
    if (len > sizeof msg) return 2;
    READ(msg, len);
    aes256ctr_init(&rng, param_seed, 0);
    lav_paramgen(&pp, &rng);

    out.sigma.pi.z = z;
    p->gamma = gamma;
    READ(&out.v, 1);
    READ(out.sigma.t.t0, LANES_LHAT);
    READ(out.sigma.t.t, LANES_N);
    READ(&out.sigma.pi.c, 1);
    READ(z, LAV_L);
    READ(&out.sigma.pi.f, 1);
    READ(p->tN, 3);
    READ(p->w, LANES_LHAT);
    READ(p->alpha, 4);
    READ(gamma, 2 * LANES_PLUS_D);
    READ(&p->h, 1);
    READ(&p->v, 1);
    READ(&p->v_prime, 1);
    READ(&p->c, 1);
    READ(p->z, LANES_SECRET_DIM);
    if (fgetc(stdin) != EOF || ferror(stdin)) return 2;
    return lav_verify(&pp, &pk, msg, len, &out) == 1 ? 0 : 1;
}
