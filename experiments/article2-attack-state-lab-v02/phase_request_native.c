/* Synchronous receipt under a single serialized owner. Never releases the
   GIL or calls a user-supplied comparator for an invocation field.
   Prepared views are produced only by phase_request_ready. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

enum { OWNER, QUERY, ANSWER, VIEW, CLOCK, VERSION, VALID, PARTIAL, BINDING,
       TRANSITION, LAST, CLOSED, REQUESTS, PENDING, TICK, VIEWS, EMPTY, COUNT };

typedef struct { PyObject *v[COUNT]; } State;
#define FIELD(obj,idx) PyObject_GetAttr((obj),s->v[(idx)])
#define ELEM(obj,i) PyTuple_GET_ITEM((obj),(i))
#define BOUND 250000000LL

static int record(PyObject *x, PyObject *cls, int n) {
    return (PyObject *)Py_TYPE(x)==cls && PyTuple_Check(x) && PyTuple_GET_SIZE(x)==n;
}

static int primitive_query(State *s, PyObject *q) {
    return record(q,s->v[QUERY],4) && PyUnicode_CheckExact(ELEM(q,0))
        && PyUnicode_CheckExact(ELEM(q,1)) && PyLong_CheckExact(ELEM(q,2))
        && PyUnicode_CheckExact(ELEM(q,3));
}

static int key_ok(PyObject *x) {
    Py_ssize_t n=PyUnicode_GET_LENGTH(x);
    if(n>128) return 0;
    for(Py_ssize_t i=0;i<n;++i)
        if(!Py_UNICODE_ISSPACE(PyUnicode_READ_CHAR(x,i))) return 1;
    return 0;
}

static int same_query(State *s, PyObject *a, PyObject *b) {
    return primitive_query(s,b) && PyObject_RichCompareBool(a,b,Py_EQ)==1;
}

static int flag(State *s, PyObject *x) {
    PyObject *v=FIELD(x,VALID);
    int ok=v==Py_True;
    Py_XDECREF(v);
    return ok;
}

static int version_ok(State *s, PyObject *owner,PyObject *token) {
    PyObject *v=FIELD(owner,VERSION);
    int ok=v && token==v && token!=Py_None;
    Py_XDECREF(v);
    return ok;
}

static long long now(State *s) {
    PyObject *t=PyObject_CallNoArgs(s->v[CLOCK]);
    if(!t) return -1;
    long long value=PyLong_AsLongLong(t);
    Py_DECREF(t);
    return value;
}

/* The caller provides two distinct bindings. Admission and receipt take
   place in this invocation only. A consumed request cannot be reused. */
static PyObject *receive(PyObject *module,PyObject *const *a,Py_ssize_t n) {
    if(n!=11) return PyErr_Format(PyExc_TypeError,"expected 11 positional arguments");
    State *s=PyModule_GetState(module);
    PyObject *o=a[0],*token=a[1],*tick=a[2],*q=a[3],*start=a[5],*recv=a[7];
    PyObject *partial=NULL,*h=NULL,*trans=NULL,*last=NULL,*pending=NULL,*old=NULL;
    PyObject *closed=NULL,*requests=NULL,*views=NULL,*view=NULL;
    long mask=63;
    if((PyObject *)Py_TYPE(o)!=s->v[OWNER] || !version_ok(s,o,token) ||
       a[6]!=Py_True || !PyLong_CheckExact(tick) || !flag(s,o) ||
       !primitive_query(s,q) || !same_query(s,q,a[4])) goto done;
    PyObject *call=ELEM(q,0),*sid=ELEM(q,1),*obj=ELEM(q,2),*method=ELEM(q,3);
    int verb=PyUnicode_CompareWithASCIIString(method,"POST")==0;
    int overflow=0;
    long sign=PyLong_AsLongAndOverflow(obj,&overflow);
    if(!key_ok(call) || !key_ok(sid) || (sign<0 && overflow<=0)
       || (!verb && PyUnicode_CompareWithASCIIString(method,"GET")!=0)) goto done;
    partial=FIELD(o,PARTIAL);
    if(!partial) goto done;
    h=FIELD(partial,BINDING);
    trans=FIELD(o,TRANSITION);
    if(!h || !trans || !flag(s,h) || !flag(s,trans)) goto done;
    last=FIELD(h,LAST);
    if(!last || !PyLong_CheckExact(last) || PyObject_RichCompareBool(tick,last,Py_GT)!=1)
        goto done;
    pending=FIELD(o,PENDING);
    closed=FIELD(h,CLOSED);
    requests=FIELD(h,REQUESTS);
    if(!pending || !PyDict_CheckExact(pending) || !closed || !PySet_CheckExact(closed)
       || !requests || !PySet_CheckExact(requests) || PySet_Contains(closed,sid)!=0
       || PySet_Contains(requests,call)!=0 || PyDict_Contains(pending,call)!=0) goto done;
    if(PyDict_Size(pending)) {
        old=FIELD(o,TICK);
        if(!old || !PyLong_CheckExact(old) || PyObject_RichCompareBool(tick,old,Py_EQ)!=1)
            goto done;
    }
    views=FIELD(o,VIEWS);
    if(!views || !PyDict_CheckExact(views)) goto done;
    PyObject *item=PyDict_GetItemWithError(views,sid);
    if(PyErr_Occurred()) goto done;
    view=item ? Py_NewRef(item) : FIELD(o,EMPTY);
    if(!view || !record(view,s->v[VIEW],2) || !PyFrozenSet_CheckExact(ELEM(view,0))
       || !PyTuple_CheckExact(ELEM(view,1)) || PyTuple_GET_SIZE(ELEM(view,1))!=4)
        goto done;
    int repeat=PySet_Contains(ELEM(view,0),obj);
    if(repeat<0) goto done;
    PyObject *answer=ELEM(ELEM(view,1),2*verb+repeat);
    if(!record(answer,s->v[ANSWER],4) || !PyLong_CheckExact(ELEM(answer,0))
       || !PyUnicode_CheckExact(ELEM(answer,3))
       || PyUnicode_CompareWithASCIIString(ELEM(answer,3),"invalid")==0) goto done;
    if(PyDict_SetItem(pending,call,q)<0 || PyObject_SetAttr(o,s->v[TICK],tick)<0)
        goto done;
    long long issued=now(s);
    if(issued<0 || recv!=o || a[10]!=Py_True || !flag(s,recv) || !version_ok(s,recv,token)
       || !same_query(s,q,a[8]) || PyDict_GetItemWithError(pending,call)!=q
       || !PyLong_CheckExact(start) || !PyLong_CheckExact(a[9])
       || PyObject_RichCompareBool(start,a[9],Py_EQ)!=1) goto done;
    long long began=PyLong_AsLongLongAndOverflow(start,&overflow);
    if(overflow || began<0 || began>issued || issued-began>=BOUND) goto done;
    long result=PyLong_AsLongAndOverflow(ELEM(answer,0),&overflow);
    long long accepted=now(s);
    if(!overflow && result>0 && result<=63 && issued<=accepted && accepted-began<BOUND)
        mask=result;
done:
    Py_XDECREF(partial); Py_XDECREF(h); Py_XDECREF(trans); Py_XDECREF(last);
    Py_XDECREF(pending); Py_XDECREF(old); Py_XDECREF(closed); Py_XDECREF(requests);
    Py_XDECREF(views); Py_XDECREF(view);
    if(PyErr_Occurred()) return NULL;
    return PyLong_FromLong(mask);
}

static int execute(PyObject *m) {
    State *s=PyModule_GetState(m);
    const char *names[]={"PreparedObserver","Query","Answer","View","perf_counter_ns",
                         "_version","valid","partial","binding","transition","last",
                         "closed","requests","pending","tick","_views","_empty"};
    for(int i=0;i<COUNT;i++) {
        if(i<=CLOCK) {
            PyObject *src=PyImport_ImportModule(i==CLOCK ? "time" : "phase_request_ready");
            if(!src) return -1;
            s->v[i]=PyObject_GetAttrString(src,names[i]);
            Py_DECREF(src);
        } else s->v[i]=PyUnicode_InternFromString(names[i]);
        if(!s->v[i]) return -1;
    }
    return 0;
}

static int traverse(PyObject *m,visitproc visit,void *arg) {
    State *s=PyModule_GetState(m);
    for(int i=0;i<COUNT;i++) Py_VISIT(s->v[i]);
    return 0;
}

static int clear(PyObject *m) {
    State *s=PyModule_GetState(m);
    for(int i=0;i<COUNT;i++) Py_CLEAR(s->v[i]);
    return 0;
}

static PyMethodDef methods[]={
    {"receive",(PyCFunction)(void(*)(void))receive,METH_FASTCALL,
     "Receive a passive mask immediately within a serialized invocation."},
    {NULL,NULL,0,NULL}
};
static PyModuleDef_Slot slots[]={{Py_mod_exec,execute},{0,NULL}};
static struct PyModuleDef module={
    PyModuleDef_HEAD_INIT,"_phase_receive",NULL,sizeof(State),methods,slots,traverse,clear,NULL
};
PyMODINIT_FUNC PyInit__phase_receive(void) { return PyModuleDef_Init(&module); }
