/* Single-owner, CPython 3.12. Reuse the read-only catalog and lookup rule.
   Dispatch and callback share a borrowed immutable tuple during one call.
   There is no packet encoder and no ready result before opening the group. */
#define WIN32_LEAN_AND_MEAN
#define PyInit__phase_frontier PyInit_embedded_prior
#include "phase_request_frontier.c"
#undef PyInit__phase_frontier
#include "phase_request_catalog.c"

#define CAP 8
typedef struct {
    U gen, first, opened, width, n;
    PyObject *items, *bound[CAP];
    int keys[CAP];
    unsigned char answers[CAP];
} Group;
static Group *current;
static U cell[VALUES+WIDTH];
static int started=0, busy=0;

/* One cursor for each concurrent read on a read-only in-memory catalog.
   cursor 0 is owned by init_catalog/finish_probe. */
#include <emmintrin.h>
static sqlite3_stmt *cursors[2][CAP];

static int parallel_token(PyObject *obj) {
    if (!PyUnicode_CheckExact(obj) || !PyUnicode_IS_ASCII(obj) ||
        PyUnicode_GET_LENGTH(obj)!=32) return 0;
    const unsigned char *p=PyUnicode_1BYTE_DATA(obj);
    __m128i pass=_mm_set1_epi8(-1);
    for (int i=0;i<32;i+=16) {
        __m128i x=_mm_loadu_si128((const __m128i*)(p+i));
        __m128i d=_mm_and_si128(_mm_cmpgt_epi8(x,_mm_set1_epi8('0'-1)),
                                _mm_cmpgt_epi8(_mm_set1_epi8('9'+1),x));
        __m128i h=_mm_and_si128(_mm_cmpgt_epi8(x,_mm_set1_epi8('a'-1)),
                                _mm_cmpgt_epi8(_mm_set1_epi8('f'+1),x));
        pass=_mm_and_si128(pass,_mm_or_si128(d,h));
    }
    return _mm_movemask_epi8(pass)==65535;
}

static int prepare_cursors(void) {
    for (int k=0;k<2;k++) cursors[k][0]=readers[k].stmt;
    for (int k=0;k<2;k++)
        for (int j=1;j<CAP;j++)
            if (sqlite3_prepare_v2(readers[k].db,CATALOG,-1,&cursors[k][j],NULL)!=SQLITE_OK ||
                !sqlite3_stmt_readonly(cursors[k][j])) return 0;
    return 1;
}

static void close_cursors(void) {
    for (int k=0;k<2;k++) {
        if (cursors[k][0]) readers[k].stmt=cursors[k][0];
        for (int j=1;j<CAP;j++) sqlite3_finalize(cursors[k][j]);
    }
    memset(cursors,0,sizeof(cursors));
    finish_probe();
}

static int accept_local(unsigned event,void *owner,void *statement,void *text) {
    if (event!=SQLITE_TRACE_STMT) return receipt(event,owner,statement,text);
    U entry=stamp();
    Reader *r=owner;
    U *x=r->record;
    Group *g=current;
    if (!x || !g || r->stmt!=statement || ++r->entries!=1 || !text ||
        strcmp(text,CATALOG) || r->rows || r->pos>=r->width ||
        r->width!=g->width || r->generation!=g->gen || r->first!=g->first ||
        r->opened!=g->opened || x[ATTEMPT]!=g->first+r->pos) {
        r->failed=1;
        return 0;
    }
    x[START]=entry;
    U *v=available(r,entry);
    PyObject *item=T(g->items,r->pos),*q=T(item,0);
    /* Identity covers the request/lineage strings. Recompute the read key
       independently from the service's current immutable item as well. */
    int base=(int)(512*PyLong_AsUnsignedLongLong(T(item,1))+
                   2*PyLong_AsUnsignedLongLong(T(q,2))+method(T(q,3)));
    U m=(v && item==g->bound[r->pos] && 256*base==g->keys[r->pos])
        ? v[r->pos] : 0;
    x[PRESENT]=m && m<=ALL;
    x[MASK]=x[PRESENT] ? m : ALL;
    x[SAMPLE]=stamp();
    if (x[SAMPLE]-r->opened>=DEADLINE) { x[MASK]=ALL; x[PRESENT]=0; }
    x[LEAVE]=stamp();
    return 0;
}

static PyObject *start_direct(PyObject *self,PyObject *unused) {
    if (started || busy) return invalid();
    memset(cell,0,sizeof(cell));
    last_gen=last_attempt=0;
    if (!init_catalog(cell) || !prepare_cursors() ||
        sqlite3_trace_v2(readers[1].db,SQLITE_TRACE_STMT|SQLITE_TRACE_ROW,
                         accept_local,readers+1)!=SQLITE_OK) {
        close_cursors();
        return invalid();
    }
    started=1;
    Py_RETURN_NONE;
}

static PyObject *stop_direct(PyObject *self,PyObject *unused) {
    if (!started || busy) return invalid();
    close_cursors();
    started=0;
    Py_RETURN_NONE;
}

/* Both ordinary and observed calls validate every executor input. Only
   observations are checked against the closed model and its current scope. */
static int bind_group(Types *ty,Group *g,PyObject *const *a,int active) {
    PyObject *wire=a[0],*items=a[1];
    if (!PyTuple_CheckExact(items) || !PyTuple_GET_SIZE(items) ||
        PyTuple_GET_SIZE(items)>CAP || !number(a[2])) return 0;
    g->items=items;
    g->width=PyTuple_GET_SIZE(items);
    U tick=PyLong_AsUnsignedLongLong(a[2]);
    if (g->first>UINT64_MAX-(g->width-1)) return 0;
    if (active && (!PyTuple_CheckExact(wire) || PyTuple_GET_SIZE(wire)!=(Py_ssize_t)g->width ||
        !PyLong_CheckExact(a[3]) || PyObject_RichCompareBool(a[2],a[3],Py_GT)!=1 ||
        !PyDict_CheckExact(a[4]) || !PyDict_CheckExact(a[5]) || !PySet_CheckExact(a[6]) ||
        !PySet_CheckExact(a[7]) || !PyDict_CheckExact(a[8]) || a[9]!=Py_True ||
        g->width+PySet_Size(a[6])>65536)) return 0;
    for (U j=0;j<g->width;++j) {
        PyObject *item=T(items,j);
        if (!RECORD(item,INTAKE,2)) return 0;
        PyObject *q=T(item,0),*host=T(item,1);
        if (!RECORD(q,QUERY,4) || !PyLong_CheckExact(host) ||
            !PyLong_CheckExact(T(q,2)) || !parallel_token(T(q,0)) || !parallel_token(T(q,1))) return 0;
        U h=PyLong_AsUnsignedLongLong(host), obj=PyLong_AsUnsignedLongLong(T(q,2));
        int verb=method(T(q,3));
        if (h>=3 || obj>=256 || verb<0) return 0;
        g->keys[j]=256*(int)(512*h+2*obj+verb);
        if (!active) continue;
        PyObject *name=T(q,1),*req=T(q,0),*field=T(wire,j);
        int hidden=RECORD(field,MISSING,2);
        if (hidden) {
            /* Equality to a validated exact string validates both tokens. */
            if (!PyUnicode_CheckExact(T(field,0)) || !PyUnicode_CheckExact(T(field,1)) ||
                PyObject_RichCompareBool(T(field,0),req,Py_EQ)!=1 ||
                PyObject_RichCompareBool(T(field,1),name,Py_EQ)!=1) return 0;
        } else if (item!=field) return 0;
        if (PySet_Contains(a[6],req)!=0 || PySet_Contains(a[7],name)!=0) return 0;
        int count=1;
        for (U k=0;k<j;++k) {
            PyObject *prior=T(g->bound[k],0);
            if (PyObject_RichCompareBool(req,T(prior,0),Py_EQ)!=0) return 0;
            int eq=PyObject_RichCompareBool(name,T(prior,1),Py_EQ);
            if (eq<0 || (count+=eq)>2) return 0;
        }
        int known=PyDict_Contains(a[8],name);
        PyObject *table=PyDict_GetItemWithError(a[4],name);
        if (known!=(table!=NULL) || PyErr_Occurred()) return 0;
        /* choose uses a hidden object exclusively for the historical repeat bit. */
        int m=table ? choose(ty,table,tick,verb,host,T(q,2),hidden,
                             hidden ? PyDict_GetItemWithError(a[5],name) : NULL) : ALL;
        if (!m || PyErr_Occurred()) return 0;
        g->bound[j]=item;
        g->answers[j]=(unsigned char)m;
    }
    return 1;
}

static int read_group(Group *g,int active,U *out,U *values) {
    Reader *r=readers+active;
    if (!r->stmt || r->failed || strcmp(sqlite3_sql(r->stmt),CATALOG)) return 0;
    last_gen=r->generation=g->gen;
    r->first=g->first;
    last_attempt=g->first+g->width-1;
    r->width=g->width;
    r->opened=g->opened;
    volatile int totals[CAP]={0};
    for (U j=0;j<g->width;++j) {
        U *x=out+FIELDS*j;
        memset(x,0,FIELDS*sizeof(U));
        r->stmt=cursors[active][j];
        r->record=x;
        r->entries=r->rows=0;
        r->pos=j;
        x[ATTEMPT]=g->first+j;
        int base=g->keys[j],n=(int)g->n;
        if (sqlite3_bind_int(r->stmt,1,base)!=SQLITE_OK ||
            sqlite3_bind_int(r->stmt,2,base+n)!=SQLITE_OK) return 0;
        x[BEGIN]=stamp();
        int rc=sqlite3_step(r->stmt);
        x[RETURNED]=stamp();
        if (rc!=SQLITE_ROW) return 0;
        int value=sqlite3_column_int(r->stmt,0);
        x[FETCHED]=stamp();
        x[LOW]=stamp();
        totals[j]+=value;
        x[HIGH]=stamp();
        if (value!=base+1 || r->failed || r->entries!=active || r->rows!=active) return 0;
        values[j]=value;
        r->record=NULL;
    }
    /* Every first value has been consumed. Resume each cursor with its own
       checked trace state. sqlite3_step calls callbacks synchronously. */
    for (U j=0;j<g->width;++j) {
        U *x=out+FIELDS*j;
        r->stmt=cursors[active][j];
        r->record=x;
        r->entries=r->rows=active;
        r->pos=j;
        int base=g->keys[j],n=(int)g->n,rc;
        int count=1;
        while ((rc=sqlite3_step(r->stmt))==SQLITE_ROW) {
            totals[j]+=sqlite3_column_int(r->stmt,0);
            ++count;
        }
        x[DONE]=stamp();
        if (rc!=SQLITE_DONE || sqlite3_reset(r->stmt)!=SQLITE_OK ||
            totals[j]!=n*base+n*(n+1)/2 || count!=n ||
            r->failed || r->entries!=active || r->rows!=(active?n:0)) return 0;
        values[g->width+j]=totals[j];
        r->record=NULL;
    }
    r->stmt=cursors[active][0];
    return 1;
}

static PyObject *dispatch_direct(PyObject *self,PyObject *const *a,Py_ssize_t argc) {
    U arrival=stamp(),back=0,issued=0,ready=0,published=0;
    if (!started || argc!=16) return invalid();
    for (int j=10;j<15;++j) if (!number(a[j])) return invalid();
    U mode=PyLong_AsUnsignedLongLong(a[10]);
    Group g;
    g.gen=PyLong_AsUnsignedLongLong(a[11]);
    g.first=PyLong_AsUnsignedLongLong(a[12]);
    g.n=PyLong_AsUnsignedLongLong(a[13]);
    g.opened=PyLong_AsUnsignedLongLong(a[14]);
    if ((mode!=0 && mode!=2) || (g.n!=1 && g.n!=256) || !g.opened ||
        g.opened>arrival || g.gen<=last_gen || g.first<=last_attempt) return invalid();
    if (mode) back=stamp();
    if (!bind_group(PyModule_GetState(self),&g,a,mode!=0)) return invalid();
    if (mode) {
        issued=stamp();
        ready=publish_answers(cell,g.gen,g.first,g.opened,issued,g.width,g.answers);
        published=stamp();
        if (!ready) return invalid();
    }
    U decoded=stamp();
    U out[CAP*FIELDS],values[2*CAP];
    current=&g;
    int ok=read_group(&g,mode!=0,out,values);
    current=NULL;
    if (!ok) {
        readers[mode!=0].record=NULL;
        started=-1;
        return invalid();
    }
    /* Python output allocation happens only after the actual receiver callback. */
    U head[]={arrival,back,issued,ready,published,decoded};
    PyObject *raw=mode ? PyBytes_FromStringAndSize((const char *)g.answers,g.width) : Py_NewRef(Py_None);
    if (!raw) return NULL;
    return Py_BuildValue("(y#y#y#Ny#)",(char*)head,(Py_ssize_t)sizeof(head),
        (char*)out,(Py_ssize_t)(g.width*FIELDS*sizeof(U)),
        (char*)values,(Py_ssize_t)(g.width*2*sizeof(U)),raw,
        (char*)g.answers,(Py_ssize_t)(mode?g.width:0));
}

static PyObject *execute_direct(PyObject *self,PyObject *const *a,Py_ssize_t argc) {
    if (busy || started!=1) return invalid();
    busy=1;
    PyObject *result=dispatch_direct(self,a,argc);
    busy=0;
    return result;
}

static PyMethodDef actions[]={
    {"start",start_direct,METH_NOARGS,NULL},
    {"stop",stop_direct,METH_NOARGS,NULL},
    {"execute",(PyCFunction)(void(*)(void))execute_direct,METH_FASTCALL,NULL},
    {NULL,NULL,0,NULL}
};
static PyModuleDef_Slot direct_slots[]={
    {Py_mod_exec,init},
    {Py_mod_multiple_interpreters,Py_MOD_MULTIPLE_INTERPRETERS_NOT_SUPPORTED},
    {0,NULL}
};
static struct PyModuleDef direct_module={
    PyModuleDef_HEAD_INIT,"_phase_cursor_catalog",NULL,sizeof(Types),actions,direct_slots,traverse,clear,NULL
};
PyMODINIT_FUNC PyInit__phase_cursor_catalog(void) {return PyModuleDef_Init(&direct_module);}
