/* Evaluate validated read-only six-class arrays. No access to clocks or labels. */
#include <stdint.h>
#ifdef _WIN32
__declspec(dllexport)
#endif
int accumulate(const double *nodes, const int32_t *offset, int length,
               const double *x, int cols, double *out) {
    for (int i = 0; i < 480; ++i) {
        int begin = offset[i], end = offset[i+1];
        if (begin < 0 || begin >= end || end > length) return 1;
        int j = begin;
        for (;;) {
            const double *node = nodes + j*5;
            int k = (int)node[0];
            if (k == -1) {
                out[i%6] += node[4];
                break;
            }
            if (k < 0 || k >= cols) return 2;
            int child = begin + (int)node[x[k] <= node[1] ? 2 : 3];
            if (child <= j || child >= end) return 3;
            j = child;
        }
    }
    return 0;
}
