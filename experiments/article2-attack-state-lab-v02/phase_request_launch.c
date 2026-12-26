/* One owned local pipe, no external requests. Process the original packet
   without materialising a second body. A single producer must not reuse
   either shared buffer until the service returns the whole group. */
#include "phase_request_catalog.c"
#define HEAD (9*8)
#define VALID (5*8)
static const unsigned char *dispatch, *shadow;
static U dispatch_size;

static U word(const unsigned char *p) {
    U v=0;
    for (int j=0;j<8;++j) v=(v<<8)|p[j];
    return v;
}

static int header(const unsigned char *p,U length) {
    if (!p || length<HEAD) return 0;
    U width=word(p+48);
    return width && width<=WIDTH && length==HEAD+ITEM*width &&
           !word(p+VALID) && word(p+64);
}

/* Release the immutable envelope and answers together, using the existing
   generation as the only publication flag. Reject bad inputs BEFORE any
   write. Size of the caller-owned mirror is checked by the Python binding. */
API U issue_bound(U *cell,unsigned char *copy,const unsigned char *p,U length,
                  U issued,const unsigned char *masks,U count) {
    if (!cell || (uintptr_t)cell%8 || !copy || !header(p,length) ||
        word(p)!=3 || !masks || count!=word(p+48)) return 0;
    U gen=word(p+8),first=word(p+16),n=word(p+24),opened=word(p+32);
    if (!gen || gen<=generation(cell) || !first || first>UINT64_MAX-(count-1) ||
        (n!=1 && n!=256) || !opened || opened>issued || issued>stamp()) return 0;
    for (U j=0;j<count;++j)
        if (!masks[j] || masks[j]>ALL || resource(p+HEAD+ITEM*j)<0) return 0;
    memcpy(copy,p,(size_t)length);
    return publish_answers(cell,gen,first,opened,issued,count,masks);
}

static int guarded(unsigned event,void *owner,void *statement,void *text) {
    if (!dispatch || event!=SQLITE_TRACE_STMT)
        return receipt(event,owner,statement,text);
    U entry=stamp();
    Reader *r=owner;
    U *x=r->record;
    if (!x || r->stmt!=statement || ++r->entries!=1 || !text ||
        strcmp(text,CATALOG) || r->rows || r->pos>=r->width ||
        x[ATTEMPT]!=r->first+r->pos || dispatch_size!=HEAD+ITEM*r->width) {
        r->failed=1;
        return 0;
    }
    x[START]=entry;
    U *v=available(r,entry);
    U m=0;
    /* Do not inspect even one byte of the mirror before the generation
       matches. Check endpoint, request, method and slot of the current row. */
    size_t off=HEAD+ITEM*r->pos;
    if (v && !memcmp(dispatch,shadow,HEAD) &&
        !memcmp(dispatch+off,shadow+off,ITEM)) m=v[r->pos];
    x[PRESENT]=m && m<=ALL;
    x[MASK]=x[PRESENT] ? m : ALL;
    x[SAMPLE]=stamp();
    if (x[SAMPLE]-r->opened>=DEADLINE) { x[MASK]=ALL; x[PRESENT]=0; }
    x[LEAVE]=stamp();
    return 0;
}

API int bind_mirror(const unsigned char *copy) {
    Reader *r=readers+1;
    if (!copy || !r->db || !r->stmt || dispatch) return 0;
    /* A fresh private session starts with the empty cell checked by
       init_catalog. No binding changes while dispatching or after use. */
    if (generation(r->cell) || r->opened) return 0;
    last_gen=last_attempt=0;
    shadow=copy;
    return sqlite3_trace_v2(r->db,SQLITE_TRACE_STMT|SQLITE_TRACE_ROW,guarded,r)==SQLITE_OK;
}

/* Index 2 ordinary publication, 3 bound publication, 4 and 6 matched
   controls. All four use the very same query decoder and read loop. */
API int launch(const unsigned char *p,U length,U epoch,U arrived,U *out,U *extra) {
    if (!header(p,length) || !shadow || dispatch || word(p+64)!=epoch ||
        word(p+32)>arrived || arrived>stamp()) return 0;
    U idx=word(p),n=word(p+24);
    if ((idx!=2 && idx!=3 && idx!=4 && idx!=6) || (n!=1 && n!=256)) return 0;
    dispatch=idx==3 ? p : NULL;
    dispatch_size=length;
    int ok=catalog(idx==2 || idx==3,word(p+8),word(p+16),(int)n,
                   word(p+32),word(p+48),p+HEAD,length-HEAD,out,extra);
    dispatch=NULL;
    dispatch_size=0;
    return ok;
}
