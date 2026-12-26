/* Local read-only experiment. One owner, one asynchronous producer.
   Keep the shared cell and clock of the original probe. A request always
   carries the full service, object and verb. A sensor loss cannot change SQL. */
#include "phase_request_sqlite_probe.c"
#define ITEM 81
#define CATALOG "SELECT v FROM objects WHERE k>=?1 AND k<?2 ORDER BY k"
enum { DECODE, CHECK, COPY, EARLY };

static int resource(const unsigned char *p) {
    for (int j=0;j<64;j++)
        if (!((p[j]>='0' && p[j]<='9') || (p[j]>='a' && p[j]<='f'))) return -1;
    for (int j=0;j<7;j++) if (p[64+j] || p[72+j]) return -1;
    if (p[71]>=3 || p[80]>=2) return -1;
    return (p[71]*256+p[79])*2+p[80];
}

/* The producer does not touch the previous slot again until the
   corresponding reply has arrived. Read at most once per checkpoint. */
static U *available(Reader *r, U now) {
    U *c=r->cell;
    if (generation(c)!=r->generation || c[FIRST]!=r->first ||
        c[COUNT]!=r->width || c[OPEN]!=r->opened ||
        c[ISSUE]<r->opened || c[ISSUE]>c[READY] || c[READY]>now) return NULL;
    return c+VALUES;
}

static int receipt(unsigned event, void *owner, void *statement, void *text) {
    Reader *r=owner;
    U *x=r->record;
    if (!x || r->stmt!=statement) { r->failed=1; return 0; }
    if (event==SQLITE_TRACE_ROW) {
        if (r->rows++==0) x[ROW]=stamp();
        if (r->entries!=1) r->failed=1;
        return 0;
    }
    U entry=stamp();
    if (event!=SQLITE_TRACE_STMT || ++r->entries!=1 || !text ||
        strcmp(text,CATALOG) || r->rows || r->pos>=r->width ||
        x[ATTEMPT]!=r->first+r->pos) { r->failed=1; return 0; }
    x[START]=entry;
    U *v=available(r,entry);
    U m=v ? v[r->pos] : 0;
    x[PRESENT]=m && m<=ALL;
    x[MASK]=x[PRESENT] ? m : ALL;
    x[SAMPLE]=stamp();
    if (x[SAMPLE]-r->opened>=DEADLINE) { x[MASK]=ALL; x[PRESENT]=0; }
    x[LEAVE]=stamp();
    return 0;
}

/* Warm both handles with the same deterministic catalog. There is no
   variable SQL text, network endpoint, or mutation during the experiment. */
API int init_catalog(U *cell) {
    if (!cell || (uintptr_t)cell%8 || readers[0].db || !read_ns() ||
        sqlite3_libversion_number()!=3055000 || generation(cell)) return 0;
    for (int j=0;j<2;++j) {
        Reader *r=readers+j;
        r->cell=cell;
        if (sqlite3_open(":memory:",&r->db)!=SQLITE_OK ||
            sqlite3_exec(r->db,
            "CREATE TABLE objects(k INTEGER PRIMARY KEY, v INTEGER NOT NULL);"
            "WITH RECURSIVE seq(k) AS (SELECT 0 UNION ALL SELECT k+1 FROM seq WHERE k<393215)"
            " INSERT INTO objects SELECT k,k+1 FROM seq; PRAGMA query_only=ON;",NULL,NULL,NULL)!=SQLITE_OK ||
            (j && sqlite3_trace_v2(r->db,SQLITE_TRACE_STMT|SQLITE_TRACE_ROW,receipt,r)!=SQLITE_OK) ||
            sqlite3_prepare_v2(r->db,CATALOG,-1,&r->stmt,NULL)!=SQLITE_OK ||
            !sqlite3_stmt_readonly(r->stmt)) {
            finish_probe();
            return 0;
        }
    }
    return 1;
}

/* path 0: ordinary. 1: statement. 2: admission and fresh statement.
   The final three arrays hold provisional masks, first values and sums. */
API int catalog(int path,U gen,U first,int n,U opened,U width,
                const unsigned char *body,U length,U *out,U *extra) {
    if (path<0 || path>2 || !body || !extra || !out || gen<=last_gen ||
        first<=last_attempt || (n!=1 && n!=256) || !opened || opened>stamp() ||
        !width || width>WIDTH || length!=ITEM*width || first>UINT64_MAX-(width-1)) return 0;
    Reader *r=readers+(path!=0);
    if (!r->stmt || r->failed || strcmp(sqlite3_sql(r->stmt),CATALOG)) return 0;
    int keys[WIDTH];
    for (U j=0;j<width;++j) {
        int id=resource(body+ITEM*j);
        if (id<0) return 0;
        keys[j]=256*id;
    }
    extra[DECODE]=stamp();
    last_gen=r->generation=gen;
    r->first=first;
    last_attempt=first+width-1;
    r->width=width;
    r->opened=opened;
    extra[CHECK]=extra[COPY]=0;
    memset(extra+EARLY,0,width*sizeof(U));
    if (path==2) {
        extra[CHECK]=stamp();
        U *v=available(r,extra[CHECK]);
        if (v) {
            for (U j=0;j<width;j++) {
                if (!v[j] || v[j]>ALL) return 0;
                extra[EARLY+j]=v[j];
            }
        }
        extra[COPY]=stamp();
        if (extra[COPY]-opened>=DEADLINE) memset(extra+EARLY,0,width*sizeof(U));
    }
    for (U j=0;j<width;++j) {
        U *x=out+FIELDS*j;
        memset(x,0,FIELDS*sizeof(U));
        r->record=x;
        r->entries=r->rows=0;
        r->pos=j;
        x[ATTEMPT]=first+j;
        if (sqlite3_bind_int(r->stmt,1,keys[j])!=SQLITE_OK ||
            sqlite3_bind_int(r->stmt,2,keys[j]+n)!=SQLITE_OK) return 0;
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
            value!=keys[j]+1 || total!=n*keys[j]+n*(n+1)/2 || count!=n ||
            r->failed || r->entries!=(path!=0) || r->rows!=(path?n:0)) return 0;
        extra[EARLY+width+j]=(U)value;
        extra[EARLY+2*width+j]=(U)total;
        r->record=NULL;
    }
    return 1;
}
