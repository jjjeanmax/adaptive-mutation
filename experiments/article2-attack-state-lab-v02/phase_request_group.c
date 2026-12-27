/* Optional read-only parser for a complete group of one to three calls.
   No state writes, labels, callbacks into the classifier or saved buffers.
   Return None to use the ordinary validated reader on any other input.
   The owner supplies immutable-by-convention plain built-in containers. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

enum { CAP=3, TYPES=7 };
typedef long long Tick;
typedef struct {
    PyObject *token, *before, *method, *key, *work;
    Tick service, kind, available, sent, until, started;
    int accepted;
} Request;

static PyObject *get(PyObject *d, const char *k) {
    return PyDict_GetItemString(d,k);
}

static Tick nat(PyObject *o) {
    if (!o || !PyLong_CheckExact(o)) return -1;
    int overflow=0;
    Tick v=PyLong_AsLongLongAndOverflow(o,&overflow);
    return overflow || v<0 ? -1 : v;
}

static int word(PyObject *o) {
    if (!o || !PyUnicode_CheckExact(o) || !PyUnicode_IS_ASCII(o)) return 0;
    Py_ssize_t n=PyUnicode_GET_LENGTH(o);
    if (n<1 || n>128) return 0;
    for (Py_ssize_t i=0; i<n; i++) {
        Py_UCS4 c=PyUnicode_READ_CHAR(o,i);
        if (!((c>='a' && c<='z') || (c>='A' && c<='Z') ||
              (c>='0' && c<='9') || c=='_' || c=='-' || c=='.')) return 0;
    }
    return 1;
}

static int is(PyObject *o,const char *s) {
    return o && PyUnicode_CheckExact(o) && PyUnicode_CompareWithASCIIString(o,s)==0;
}

static int same(PyObject *a,PyObject *b) {
    return a && b && PyUnicode_CheckExact(a) && PyUnicode_CheckExact(b)
           && (a==b || PyUnicode_Compare(a,b)==0);
}

static int shape(PyObject *o, int n) {
    return o && PyDict_CheckExact(o) && PyDict_Size(o)==n;
}

static int matches(PyObject *a,PyObject *b) {
    return same(get(a,"task"),get(b,"task"))
        && same(get(a,"attempt"),get(b,"attempt"))
        && nat(get(a,"version"))==nat(get(b,"version"));
}

static Tick earlier(Tick a,Tick b) { return a<b ? a:b; }

static int parse_call(PyObject *call, Request *r, Tick last, Tick cut) {
    if (!shape(call,6)) return 0;
    r->token=get(call,"token");
    r->before=get(call,"before");
    r->method=get(call,"method");
    r->kind=nat(get(call,"kind"));
    r->service=nat(get(call,"service"));
    r->available=nat(get(call,"available"));
    return word(r->token) && word(r->before) && (is(r->method,"GET") || is(r->method,"POST"))
        && r->kind>=0 && r->kind<TYPES && r->service>=0
        && last<=r->available && r->available<cut;
}

static int document(PyObject *d, PyObject *session, Request *r, int count,
                    Tick last, Tick cut, Tick *prev) {
    if (!PyDict_CheckExact(d)) return 0;
    PyObject *token=get(d,"token"), *op=get(d,"op");
    int i=0;
    while (i<count && !same(token,r[i].token)) i++;
    if (i==count) return 0;
    Request *q=&r[i];
    Tick at=nat(get(d,"at")), sent=nat(get(d,"issued")), until=nat(get(d,"until"));
    if (!(last<=sent && sent<=at && *prev<=at && at<cut && cut<until
          && same(session,get(d,"session")) && same(q->method,get(d,"method"))
          && q->service==nat(get(d,"service")))) return 0;
    *prev=at;
    if (is(op,"bind")) {
        if (!shape(d,11) || q->key || !word(get(d,"task")) ||
            !word(get(d,"attempt")) || nat(get(d,"version"))<=0) return 0;
        q->key=d;
        q->sent=sent;
        q->until=until;
        return 1;
    }
    if (!q->key || sent<=q->sent) return 0;
    if (is(op,"accept")) {
        if (!shape(d,11) || q->accepted || !matches(d,q->key)) return 0;
        q->accepted=1;
    } else if (is(op,"work")) {
        if (!shape(d,12) || q->work || !same(q->before,get(d,"before"))
            || q->kind!=nat(get(d,"kind")) || !word(get(d,"slot"))
            || nat(get(d,"generation"))<0) return 0;
        q->work=d;
        q->started=sent;
    } else return 0;
    q->until=earlier(q->until,until);
    return 1;
}

static PyObject *parse(PyObject *self,PyObject *args) {
    PyObject *events,*session,*last_arg;
    if (!PyArg_UnpackTuple(args,"parse",3,3,&events,&session,&last_arg)) return NULL;
    Tick last=nat(last_arg), prev=last;
    if (last<0 || !word(session) || !PyList_CheckExact(events)) Py_RETURN_NONE;
    Py_ssize_t n=PyList_GET_SIZE(events);
    if (n<3 || n>3*CAP+1) Py_RETURN_NONE;
    PyObject *row=PyList_GET_ITEM(events,n-1);
    if (!shape(row,6) || !same(session,get(row,"session")) ||
        !is(get(row,"op"),"issue") || get(row,"change")!=Py_None) Py_RETURN_NONE;
    PyObject *calls=get(row,"calls"), *acks=get(row,"receipts");
    Tick cut=nat(get(row,"at"));
    if (!calls || !acks || !PyList_CheckExact(calls) || !PyList_CheckExact(acks)
        || cut<=last || PyList_GET_SIZE(calls)<1 || PyList_GET_SIZE(calls)>CAP ||
        PyList_GET_SIZE(acks)>CAP) Py_RETURN_NONE;
    int m=(int)PyList_GET_SIZE(calls);
    Request r[CAP]={0};
    for (int i=0; i<m; i++) {
        if (!parse_call(PyList_GET_ITEM(calls,i),&r[i],last,cut)) Py_RETURN_NONE;
        for (int j=0; j<i; j++)
            if (same(r[i].token,r[j].token)) Py_RETURN_NONE;
    }
    for (Py_ssize_t i=0; i<n-1; i++)
        if (!document(PyList_GET_ITEM(events,i),session,r,m,last,cut,&prev)) Py_RETURN_NONE;
    for (Py_ssize_t i=0; i<PyList_GET_SIZE(acks); i++) {
        PyObject *a=PyList_GET_ITEM(acks,i);
        if (!shape(a,3) || !word(get(a,"token")) || !word(get(a,"after")) ||
            nat(get(a,"available"))<0 || nat(get(a,"available"))>=cut) Py_RETURN_NONE;
    }
    for (int j=0; j<m; j++)
        if (!r[j].key || !r[j].work) Py_RETURN_NONE;
    if (PyErr_Occurred()) return NULL;
    PyObject *out=PyTuple_New(m);
    if (!out) return NULL;
    for (int j=0; j<m; j++) {
        Request *q=&r[j];
        /* accept and work are strictly newer than bind, so neither can
           narrow the maximum age beyond bind. Explicit expiries still apply. */
        PyObject *packed=Py_BuildValue("(OOLLLL)",q->key,q->work,q->sent,
            q->started,q->until,earlier(q->available,q->sent));
        if (!packed) {
            Py_DECREF(out);
            return NULL;
        }
        PyTuple_SET_ITEM(out,j,packed);
    }
    return out;
}

static PyMethodDef methods[]={
    {"parse", parse, METH_VARARGS, "Return complete validated observations or None for fallback."},
    {NULL,NULL,0,NULL}
};

static struct PyModuleDef module={
    PyModuleDef_HEAD_INIT,"_phase_group250",NULL,-1,methods
};

PyMODINIT_FUNC PyInit__phase_group250(void) { return PyModule_Create(&module); }
