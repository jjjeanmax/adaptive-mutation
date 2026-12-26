/* Windows x64, single serialized producer and one local SQLite consumer.
   Keep the in-statement observation and arithmetic control unchanged. */
#include "phase_request_sqlite_probe.c"

#define FIELD_SIZE 81
enum { DECODED, CHECKED, COPIED, EARLY_MASKS };

static int lower_hex(const unsigned char *p) {
    for (U j=0; j<64; ++j)
        if (!((p[j]>='0' && p[j]<='9') || (p[j]>='a' && p[j]<='f'))) return 0;
    return 1;
}

/* The fixed service only needs the attempt index. Two big-endian unsigned
   64-bit fields admit every bit pattern. Missing observations encode both
   fields as zero. Never accept a partially valid group. */
API int valid_body(const unsigned char *body, U length, U width) {
    if (!body || !width || width>WIDTH || length!=FIELD_SIZE*width) return 0;
    for (U j=0; j<width; ++j) {
        const unsigned char *p=body+j*FIELD_SIZE;
        if (!lower_hex(p) || p[80]>2) return 0;
        if (p[80]==2)
            for (U k=64; k<80; ++k)
                if (p[k]) return 0;
    }
    return 1;
}

/* This pre-read is advisory. It never writes the publication slot, waits,
   substitutes a later answer, or alters the callback's normal lookup. All
   positions are read under one immutable generation, as at dispatch. */
static void snapshot(U *cell,U gen,U first,U opened,U width,U *early) {
    U start=stamp();
    early[CHECKED]=start;
    int ok=generation(cell)==gen && cell[FIRST]==first &&
        cell[COUNT]==width && cell[OPEN]==opened &&
        opened<=cell[ISSUE] && cell[ISSUE]<=cell[READY] && cell[READY]<=start;
    if (ok) {
        for (U j=0; j<width; ++j) {
            U value=cell[VALUES+j];
            if (!value || value>ALL) { ok=0; break; }
            early[EARLY_MASKS+j]=value;
        }
    }
    early[COPIED]=stamp();
    if (!ok || early[COPIED]-opened>=DEADLINE)
        memset(early+EARLY_MASKS,0,width*sizeof(U));
}

/* 0 ordinary, 1 statement only, 2 early plus statement. Exactly one
   dispatch per call. The regular reader verifies all attempts separately. */
API int read_packet(int path,U gen,U first,int n,U opened,U width,
                    const unsigned char *body,U length,U *out,U *early) {
    static const unsigned char empty[WIDTH]={0};
    if (path<0 || path>2 || !early || !out || gen<=last_gen ||
        first<=last_attempt || (n!=1 && n!=256) || !opened || opened>stamp() ||
        !readers[0].stmt || !readers[1].stmt || readers[1].failed ||
        !valid_body(body,length,width) || first>UINT64_MAX-(width-1)) return 0;
    early[DECODED]=stamp();
    if (path==2) snapshot(readers[1].cell,gen,first,opened,width,early);
    else memset(early+CHECKED,0,(width+2)*sizeof(U));
    return read_values(path ? 3 : 0,gen,first,n,opened,0,width,empty,out);
}
