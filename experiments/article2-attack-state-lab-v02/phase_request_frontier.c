/* CPython fast path for immutable, validated passive intake.
   One serialized owner, no application callbacks or SQLite access here.
   Inputs with no prepared table for an existing key require the full path. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>

enum { QUERY, INTAKE, MISSING, TABLE, RULE, NAMES };
typedef struct { PyObject *cls[NAMES]; } Types;
typedef unsigned long long U;
#define T(o,i) PyTuple_GET_ITEM(o,i)
#define SIZE(o,n) (PyTuple_Check(o) && PyTuple_GET_SIZE(o)==(n))
#define RECORD(o,c,n) ((PyObject *)Py_TYPE(o)==ty->cls[c] && SIZE(o,n))

static int token(PyObject *obj) {
    if (!PyUnicode_CheckExact(obj) || !PyUnicode_IS_ASCII(obj) ||
        PyUnicode_GET_LENGTH(obj)!=32) return 0;
    const unsigned char *p=PyUnicode_1BYTE_DATA(obj);
    for (int i=0; i<32; ++i)
        if (!((p[i]>='a' && p[i]<='f') || (p[i]>='0' && p[i]<='9'))) return 0;
    return 1;
}

static int number(PyObject *value) {
    if (!PyLong_CheckExact(value)) return 0;
    (void)PyLong_AsUnsignedLongLong(value);
    return !PyErr_Occurred();
}

static int method(PyObject *x) {
    if (PyUnicode_CheckExact(x)) {
        if (!PyUnicode_CompareWithASCIIString(x,"GET")) return 0;
        if (!PyUnicode_CompareWithASCIIString(x,"POST")) return 1;
    }
    return -1;
}

static int full(Types *ty,PyObject *x) {
    if (!RECORD(x,INTAKE,2)) return 0;
    PyObject *q=T(x,0);
    return RECORD(q,QUERY,4) && token(T(q,0)) && token(T(q,1)) &&
           number(T(q,2)) && method(T(q,3))>=0 && number(T(x,1));
}

static int accept(Types *ty,PyObject *x) {
    return RECORD(x,MISSING,2) ? token(T(x,0)) && token(T(x,1)) : full(ty,x);
}

static PyObject *invalid(void) {
    if (!PyErr_Occurred()) PyErr_SetString(PyExc_ValueError,"invalid intake or history");
    return NULL;
}

static PyObject *admit(PyObject *mod,PyObject *wire) {
    Types *ty=PyModule_GetState(mod);
    if (!PyTuple_CheckExact(wire) || PyTuple_GET_SIZE(wire)<1 ||
        PyTuple_GET_SIZE(wire)>4096) return invalid();
    for (Py_ssize_t j=0; j<PyTuple_GET_SIZE(wire); ++j)
        if (!accept(ty,T(wire,j))) return invalid();
    Py_RETURN_NONE;
}

static PyObject *fallback(PyObject *d,PyObject *key) {
    if (!PyDict_CheckExact(d)) return NULL;
    PyObject *r=PyDict_GetItemWithError(d,key);
    if (r || PyErr_Occurred()) return r;
    return PyDict_GetItemWithError(d,Py_None);
}

static int mask(Types *ty,PyObject *rule,U tick) {
    if (!RECORD(rule,RULE,3) || !PyTuple_CheckExact(T(rule,2))) return 0;
    PyObject *spans=T(rule,2);
    int aged=0;
    for (Py_ssize_t i=0; i<PyTuple_GET_SIZE(spans); ++i) {
        PyObject *pair=T(spans,i);
        if (!SIZE(pair,2) || !number(T(pair,0)) || !number(T(pair,1))) return 0;
        if (PyLong_AsUnsignedLongLong(T(pair,0))<=tick &&
            tick<=PyLong_AsUnsignedLongLong(T(pair,1))) {aged=1;break;}
    }
    if (!number(T(rule,aged))) return 0;
    U v=PyLong_AsUnsignedLongLong(T(rule,aged));
    return v>=1 && v<=63 ? (int)v : 0;
}

/* A partial projection either proves agreement or requires the next field.
   The final full projection preserves non-singleton masks verbatim. */
static int choose(Types *ty,PyObject *table,U tick,int verb,PyObject *host,
                  PyObject *obj,int hidden,PyObject *recent) {
    if (!RECORD(table,TABLE,4) || !number(T(table,0)) ||
        PyLong_AsUnsignedLongLong(T(table,0))>=tick || !SIZE(T(table,2),2)) return 0;
    int answer=mask(ty,T(T(table,2),verb),tick);
    if (answer!=63) return answer;
    PyObject *loc=fallback(T(table,3),host);
    if (!loc || !SIZE(loc,2) || !SIZE(T(loc,0),2)) return 0;
    PyObject *prefix=T(T(loc,0),verb);
    if (!SIZE(prefix,3)) return 0;
    answer=mask(ty,T(prefix,0),tick);
    if (answer!=63) return answer;
    if (hidden) {
        if (!recent || !PyFrozenSet_CheckExact(recent)) return 0;
        PyObject *pair=PyTuple_Pack(2,host,obj);
        if (!pair) return 0;
        int bit=PySet_Contains(recent,pair);
        Py_DECREF(pair);
        return bit<0 ? 0 : mask(ty,T(prefix,1+bit),tick);
    }
    PyObject *row=fallback(T(loc,1),obj);
    return row && SIZE(row,2) ? mask(ty,T(row,verb),tick) : 0;
}

static PyObject *issue(PyObject *mod,PyObject *const *a,Py_ssize_t argc) {
    if (argc!=10) return invalid();
    Types *ty=PyModule_GetState(mod);
    PyObject *wire=a[0],*observed=a[1],*tables=a[4],*recent=a[5],*seen=a[6];
    PyObject *closed=a[7],*objects=a[8];
    if (!PyTuple_CheckExact(wire) || !PyTuple_CheckExact(observed) ||
        !number(a[2]) || !PyLong_CheckExact(a[3]) ||
        PyObject_RichCompareBool(a[2],a[3],Py_GT)!=1 ||
        !PyDict_CheckExact(tables) || !PyDict_CheckExact(recent) ||
        !PySet_CheckExact(seen) || !PySet_CheckExact(closed) ||
        !PyDict_CheckExact(objects) || a[9]!=Py_True) return invalid();
    Py_ssize_t n=PyTuple_GET_SIZE(wire);
    if (n<1 || n>4096 || PyTuple_GET_SIZE(observed)!=n ||
        n+PySet_Size(seen)>65536) return invalid();
    /* Keep group-size validation bounded. Larger groups take the general path. */
    if (n>8) Py_RETURN_NONE;
    U tick=PyLong_AsUnsignedLongLong(a[2]);
    PyObject *requests[8], *names[8];
    unsigned char result[8];
    int slow=0;
    for (Py_ssize_t j=0; j<n; ++j) {
        PyObject *field=T(wire,j),*item=T(observed,j);
        if (!full(ty,item)) return invalid();
        PyObject *q=T(item,0),*req=T(q,0),*name=T(q,1);
        int hidden=RECORD(field,MISSING,2);
        if (hidden) {
            if (!token(T(field,0)) || !token(T(field,1)) ||
                PyObject_RichCompareBool(T(field,0),req,Py_EQ)!=1 ||
                PyObject_RichCompareBool(T(field,1),name,Py_EQ)!=1) return invalid();
        } else if (item!=field) return invalid();
        if (PySet_Contains(seen,req)!=0 || PySet_Contains(closed,name)!=0) return invalid();
        int count=1;
        for (Py_ssize_t k=0;k<j;++k) {
            if (PyObject_RichCompareBool(req,requests[k],Py_EQ)!=0) return invalid();
            int eq=PyObject_RichCompareBool(name,names[k],Py_EQ);
            if (eq<0 || (count+=eq)>2) return invalid();
        }
        requests[j]=req;
        names[j]=name;
        int known=PyDict_Contains(objects,name);
        PyObject *table=PyDict_GetItemWithError(tables,name);
        if (known<0 || PyErr_Occurred() || (table && !known)) return invalid();
        if (known && !table) slow=1;
        int m=table ? choose(ty,table,tick,method(T(q,3)),T(item,1),T(q,2),hidden,
                             PyDict_GetItemWithError(recent,name)) : 63;
        if (!m || PyErr_Occurred()) return invalid();
        result[j]=(unsigned char)m;
    }
    if (slow) Py_RETURN_NONE;
    return PyBytes_FromStringAndSize((const char *)result,n);
}

static int init(PyObject *mod) {
    Types *ty=PyModule_GetState(mod);
    const char *names[]={"Query","Intake","Missing","Frontier","Rule"};
    const char *modules[]={"phase_request_history","phase_request_series",
        "phase_request_recovery","phase_request_frontier","phase_request_frontier"};
    for (int i=0;i<NAMES;++i) {
        PyObject *src=PyImport_ImportModule(modules[i]);
        if (!src) return -1;
        ty->cls[i]=PyObject_GetAttrString(src,names[i]);
        Py_DECREF(src);
        if (!ty->cls[i]) return -1;
    }
    return 0;
}
static int traverse(PyObject *mod,visitproc visit,void *arg) {
    Types *ty=PyModule_GetState(mod);
    for (int i=0;i<NAMES;++i) Py_VISIT(ty->cls[i]);
    return 0;
}
static int clear(PyObject *mod) {
    Types *ty=PyModule_GetState(mod);
    for (int i=0;i<NAMES;++i) Py_CLEAR(ty->cls[i]);
    return 0;
}
static PyMethodDef methods[]={
    {"admit",admit,METH_O,NULL},
    {"issue",(PyCFunction)(void(*)(void))issue,METH_FASTCALL,NULL},
    {NULL,NULL,0,NULL}
};
static PyModuleDef_Slot slots[]={{Py_mod_exec,init},{0,NULL}};
static struct PyModuleDef module={
    PyModuleDef_HEAD_INIT,"_phase_frontier",NULL,sizeof(Types),methods,slots,traverse,clear,NULL
};
PyMODINIT_FUNC PyInit__phase_frontier(void) {return PyModuleDef_Init(&module);}
