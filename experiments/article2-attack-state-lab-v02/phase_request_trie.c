/* Exact joint projection of a partially observed per-task history.
   Frozen after build. One reader per model instance (private scratch).
   Each training position enters one branch per depth, even on group lookups. */
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define API __declspec(dllexport)
#else
#define API
#endif

enum { OPS=8, WIDTH=18, DEPTH=32, MIN_N=12, ALL=63 };
typedef struct {
    uint32_t first, next, n, rows[12], line;
    unsigned symbol, phases;
} Node;
typedef struct {
    Node *pool;
    uint32_t used, capacity, *buffer[2];
} Index;

API void projection_free(Index *t) {
    if (t) {
        free(t->pool);
        free(t->buffer[0]);
        free(t->buffer[1]);
        free(t);
    }
}

static void add(Node *node, unsigned y, uint32_t line) {
    if (!node->n) node->line = line;
    else if (node->line != line) node->line = 0;
    ++node->n;
    ++node->rows[y];
    node->phases |= 1U << (y%6);
}

/* Dense training triples in four bytes: op, success, label+6*source, start.
   Index 0 is null, 1..8 are roots. */
API Index *projection_build(const unsigned char *data, uint32_t count) {
    if (count > 4000000 || (count && (!data || !data[3]))) return NULL;
    Index *t = calloc(1,sizeof *t);
    if (!t) return NULL;
    t->capacity = OPS+1+DEPTH*count;
    t->pool = calloc(t->capacity,sizeof(Node));
    t->used = OPS+1;
    for (int k=0;k<2;k++) t->buffer[k] = malloc(sizeof(uint32_t)*(count+OPS));
    if (!t->pool || !t->buffer[0] || !t->buffer[1]) goto fail;
    uint32_t start=0;
    for (uint32_t j=0;j<count;j++) {
        const unsigned char *v=data+4*j;
        if (v[0]>=OPS || v[1]>1 || v[2]>=12 || v[3]>1) goto fail;
        if (v[3]) start=j;
        Node *node=t->pool+1+v[0];
        add(node,v[2],start+1);
        for (unsigned d=0;d<DEPTH;d++) {
            unsigned sym=0;
            if (j-start>d) {
                const unsigned char *h=data+4*(j-d-1);
                sym=2+2*h[0]+h[1];
            }
            uint32_t n=node->first;
            while (n && t->pool[n].symbol!=sym) n=t->pool[n].next;
            if (!n) {
                if (t->used>=t->capacity) goto fail;
                n=t->used++;
                t->pool[n].symbol=sym;
                t->pool[n].next=node->first;
                node->first=n;
            }
            node=t->pool+n;
            add(node,v[2],start+1);
            if (!sym) break;
        }
    }
    return t;
fail:
    projection_free(t);
    return NULL;
}

API unsigned projection_nodes(Index *t) {return t ? t->used-1 : 0;}

static unsigned project(const Index *t, const uint32_t *ids, unsigned size, unsigned total) {
    unsigned f[6]={0}, top[2]={0}, leaders[2]={0};
    uint32_t hist[12]={0};
    for (unsigned j=0;j<size;j++) {
        const Node *node=t->pool+ids[j];
        for (unsigned q=0;q<12;q++) hist[q]+=node->rows[q];
    }
    for (unsigned q=0;q<12;q++) {
        unsigned i=q/6, b=1U<<(q%6);
        f[q%6]+=hist[q];
        if (hist[q]>top[i]) {top[i]=hist[q]; leaders[i]=0;}
        if (hist[q] && hist[q]==top[i]) leaders[i]|=b;
    }
    unsigned answer=leaders[0]|leaders[1];
    /* Include q exactly when the mass strictly above it is below 95%. */
    for (unsigned q=0;q<6;q++) {
        unsigned above=0;
        for (unsigned r=0;r<6;r++) if (f[r]>f[q]) above+=f[r];
        if (20*above<19*total) answer|=1U<<q;
    }
    return answer;
}

API unsigned projection_get(Index *t, unsigned group, const uint32_t *history, unsigned depth) {
    if (!t || group==0 || group>=256 || depth>DEPTH || (depth && !history)) return 0;
    unsigned size=0, total=0, extra=0;
    uint32_t *cur=t->buffer[0], *next=t->buffer[1];
    for (unsigned i=0;i<OPS;i++) if (group&(1U<<i)) {
        if (t->pool[i+1].n) cur[size++]=i+1;
        total+=t->pool[i+1].n;
    }
    if (total<MIN_N) return ALL|(ALL<<6);
    for (unsigned d=0;d<depth;d++) {
        unsigned bits=history[d], n=0, count=0, phases=0, line=0;
        if (!bits || bits>=(1U<<WIDTH) || (bits&2)) return 0;
        for (unsigned j=0;j<size;j++) {
            for (uint32_t k=t->pool[cur[j]].first;k;k=t->pool[k].next) {
                const Node *node=t->pool+k;
                if (!(bits&(1U<<node->symbol))) continue;
                if (!n) line=node->line;
                else if (line!=node->line) line=0;
                next[n++]=k;
                count+=node->n;
                phases|=node->phases;
            }
        }
        if (count<MIN_N) {
            if (!line && !(phases&(phases-1))) extra=phases;
            break;
        }
        if (!(phases&(phases-1))) return phases|(phases<<6);
        uint32_t *swap=cur; cur=next; next=swap;
        size=n; total=count;
    }
    unsigned mask=project(t,cur,size,total);
    return mask|((mask|extra)<<6);
}

#ifdef _WIN32
/* One aligned process-shared word, one trusted publisher, one read per call.
   The caller allocates a different cell per connection and never reuses ids. */
API uint64_t phase_load(volatile LONG64 *slot) {
    return (uint64_t)InterlockedCompareExchange64(slot,0,0);
}
API void phase_store(volatile LONG64 *slot, uint64_t value) {
    InterlockedExchange64(slot,(LONG64)value);
}
#endif
