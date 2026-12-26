/* Passive SQLite timing harness, shared sample for three simultaneous forecasts.
   Derived from phase_request_sqlite_probe.c. Two processes on one Windows clock.
   The host serializes group dispatch, finishing publication AND receipt
   before reusing the cell. No SQL, addresses or pointers from the trace. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "sqlite3.h"

typedef uint64_t U;
#define API __declspec(dllexport)
#define WIDTH 4096
#define DEADLINE 250000000ULL
#define ALL 63
#define ALL_THREE (ALL | (ALL << 6) | (ALL << 12))
/* Keep the cell size and the serial number space. Tag the count, not the
   generation: one scalar publication can never satisfy a comparison read. */
#define COMPARISON (UINT64_C(1) << 63)
#define SQL "SELECT v FROM t WHERE k < ? ORDER BY k"
enum { ATTEMPT, BEGIN, START, SAMPLE, LEAVE, ROW, RETURNED, FETCHED,
       LOW, HIGH, DONE, MASK, PRESENT, FIELDS };
enum { GEN, FIRST, OPEN, ISSUE, COUNT, READY, VALUES };

typedef struct {
    sqlite3 *db;
    sqlite3_stmt *stmt;
    U *cell, *record;
    U opened, generation, first, width, pos, issued;
    unsigned char answer;
    int mode, rows, entries, failed;
} Reader;

static U stamp(void) {
    LARGE_INTEGER tick;
    QueryPerformanceCounter(&tick);
    return (U)tick.QuadPart * 100;
}

API U read_ns(void) {
    LARGE_INTEGER freq;
    return QueryPerformanceFrequency(&freq) && freq.QuadPart == 10000000 ? stamp() : 0;
}

static U generation(U *cell) {
    return (U)InterlockedCompareExchange64((volatile LONG64 *)cell, 0, 0);
}

/* No reader can inspect non-atomic fields until the exact generation
   is committed. Old generations may never be read again or recycled. */
API U publish_answers(U *cell, U gen, U first, U opened, U issued,
                      U width, const unsigned char *masks) {
    if (!cell || (uintptr_t)cell % 8 || !gen || !first || !width || width > WIDTH ||
        first > UINT64_MAX - (width-1) || !opened || opened > issued ||
        issued > stamp() || gen <= generation(cell) || !masks) return 0;
    for (U j=0; j<width; ++j)
        if (!masks[j] || masks[j]>ALL) return 0;
    cell[FIRST]=first;
    cell[OPEN]=opened;
    cell[ISSUE]=issued;
    cell[COUNT]=width;
    for (U j=0; j<width; ++j) cell[VALUES+j]=masks[j];
    U ready=stamp();
    cell[READY]=ready;
    InterlockedExchange64((volatile LONG64 *)cell, (LONG64)gen);
    return ready;
}

/* The caller owns exactly 3*width bytes, one consecutive triple per
   attempt: base, missing_only, chosen. Validate the entire input before
   touching shared metadata. Commit the whole group with one exchange. */
API U publish_comparison(U *cell, U gen, U first, U opened, U issued,
                         U width, const unsigned char *masks) {
    if (!cell || (uintptr_t)cell % 8 || !gen || !first || !width || width > WIDTH ||
        first > UINT64_MAX - (width-1) || !opened || opened > issued ||
        issued > stamp() || gen <= generation(cell) || !masks) return 0;
    for (U j=0; j<3*width; ++j)
        if (!masks[j] || masks[j]>ALL) return 0;
    cell[FIRST]=first;
    cell[OPEN]=opened;
    cell[ISSUE]=issued;
    cell[COUNT]=COMPARISON | width;
    for (U j=0; j<width; ++j) {
        const unsigned char *p=masks+3*j;
        cell[VALUES+j]=(U)p[0] | ((U)p[1]<<6) | ((U)p[2]<<12);
    }
    U ready=stamp();
    cell[READY]=ready;
    InterlockedExchange64((volatile LONG64 *)cell, (LONG64)gen);
    return ready;
}

static int observe(unsigned event, void *owner, void *statement, void *text) {
    Reader *r=owner;
    U *x=r->record;
    if (!x || r->stmt!=statement) {
        r->failed=1;
        return 0;
    }
    if (event==SQLITE_TRACE_ROW) {
        if (r->rows++==0) x[ROW]=stamp();
        if (r->entries!=1) r->failed=1;
        return 0;
    }
    U start=stamp();
    if (event!=SQLITE_TRACE_STMT || ++r->entries!=1 || !text ||
        strcmp(text,SQL)!=0 || r->rows || r->pos>=r->width ||
        x[ATTEMPT]!=r->first+r->pos) {
        r->failed=1;
        return 0;
    }
    x[START]=start;
    U mask=0;
    if (r->mode==2 && r->issued<=start) mask=r->answer;
    if (r->mode==3 || r->mode==4) {
        U *c=r->cell;
        U count=r->mode==4 ? (COMPARISON | r->width) : r->width;
        if (generation(c)==r->generation && c[FIRST]==r->first &&
            c[COUNT]==count && c[OPEN]==r->opened &&
            r->opened<=c[ISSUE] && c[ISSUE]<=c[READY] && c[READY]<=start &&
            c[FIRST]+r->pos==x[ATTEMPT]) mask=c[VALUES+r->pos];
    }
    if (r->mode==4) {
        /* A malformed component invalidates all three results. Check upper
           bits too, rather than silently truncating an invalid word. */
        x[PRESENT]=mask<=ALL_THREE && (mask & ALL) &&
                   ((mask>>6) & ALL) && ((mask>>12) & ALL);
        x[MASK]=x[PRESENT] ? mask : ALL_THREE;
    } else if (r->mode>=2) {
        x[PRESENT]=mask>=1 && mask<=ALL;
        x[MASK]=x[PRESENT] ? mask : ALL;
    }
    x[SAMPLE]=stamp();
    if (r->mode>=2 && x[SAMPLE]-r->opened>=DEADLINE) {
        x[MASK]=r->mode==4 ? ALL_THREE : ALL;
        x[PRESENT]=0;
    }
    x[LEAVE]=stamp();
    return 0;
}

static Reader readers[2];
static U last_gen, last_attempt;

API void finish_probe(void) {
    for (int j=0; j<2; ++j) {
        Reader *r=readers+j;
        if (r->stmt) sqlite3_finalize(r->stmt);
        if (r->db) sqlite3_close(r->db);
        memset(r,0,sizeof(*r));
    }
}

API int init_probe(U *cell) {
    if (!cell || (uintptr_t)cell % 8 || readers[0].db || !read_ns() ||
        sqlite3_libversion_number()!=3055000 || generation(cell)) return 0;
    for (int j=0; j<2; ++j) {
        Reader *r=readers+j;
        r->cell=cell;
        if (sqlite3_open(":memory:",&r->db)!=SQLITE_OK ||
            sqlite3_exec(r->db,
            "CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER);"
            "WITH RECURSIVE seq(k) AS (SELECT 0 UNION ALL SELECT k+1 FROM seq WHERE k<255)"
            " INSERT INTO t SELECT k,k+1 FROM seq;",NULL,NULL,NULL)!=SQLITE_OK ||
            (j && sqlite3_trace_v2(r->db,SQLITE_TRACE_STMT|SQLITE_TRACE_ROW,observe,r)!=SQLITE_OK) ||
            sqlite3_prepare_v2(r->db,SQL,-1,&r->stmt,NULL)!=SQLITE_OK) {
            finish_probe();
            return 0;
        }
    }
    return 1;
}

/* Warm-up uses exactly the same path and consumes distinct serials. */
API int read_values(int mode, U gen, U first, int n, U opened, U issued,
                    U width, const unsigned char *payload, U *out) {
    if (mode<0 || mode>4 || gen<=last_gen || first<=last_attempt ||
        !width || width>WIDTH || first>UINT64_MAX-(width-1) ||
        (n!=1 && n!=256) || !opened || opened>stamp() ||
        !payload || !out || (mode==2 ? (issued<opened || issued>stamp()) : issued!=0))
        return 0;
    Reader *r=readers+(mode!=0);
    if (!r->stmt || r->failed) return 0;
    for (U i=0; i<width; ++i)
        if (mode==2 ? (!payload[i] || payload[i]>ALL) : payload[i]!=0) return 0;
    last_gen=gen;
    last_attempt=first+width-1;
    r->mode=mode;
    r->generation=gen;
    r->first=first;
    r->width=width;
    r->opened=opened;
    r->issued=issued;
    for (U j=0; j<width; ++j) {
        U *x=out+FIELDS*j;
        memset(x,0,FIELDS*sizeof(U));
        r->record=x;
        r->entries=r->rows=0;
        r->pos=j;
        r->answer=payload[j];
        x[ATTEMPT]=first+j;
        if (sqlite3_bind_int(r->stmt,1,n)!=SQLITE_OK) return 0;
        x[BEGIN]=stamp();
        int rc=sqlite3_step(r->stmt);
        x[RETURNED]=stamp();
        if (rc!=SQLITE_ROW) return 0;
        int value=sqlite3_column_int(r->stmt,0);
        x[FETCHED]=stamp();
        volatile int total=0;
        x[LOW]=stamp();
        total+=value;
        x[HIGH]=stamp();
        int count=1;
        while ((rc=sqlite3_step(r->stmt))==SQLITE_ROW) {
            total+=sqlite3_column_int(r->stmt,0);
            ++count;
        }
        x[DONE]=stamp();
        if (rc!=SQLITE_DONE || sqlite3_reset(r->stmt)!=SQLITE_OK ||
            total!=n*(n+1)/2 || count!=n || r->failed ||
            r->entries!=(mode!=0) || r->rows!=(mode ? n : 0)) return 0;
        r->record=NULL;
    }
    return 1;
}
