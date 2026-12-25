/* Compile a second module using the pinned, shared receipt implementation. */
#define PyInit__phase_receive PyInit_unused_phase_base
#include "phase_request_native.c"
#undef PyInit__phase_receive

/* The first argument is the switch context. A single serialized thread
   remains the exclusive owner through registration and receipt. */
static PyObject *with_service(PyObject *m,PyObject *const *a,Py_ssize_t n) {
    if(n!=13) return PyErr_Format(PyExc_TypeError,"expected 13 positional arguments");
    State *s=PyModule_GetState(m);
    PyObject *ctx=a[0],*owner=NULL,*v=NULL,*jobs=NULL,*pending=NULL,*log=NULL,*result=NULL;
    long mask=63;
    int valid=0;
    owner=PyObject_GetAttrString(ctx,"owner");
    if(!owner || (PyObject *)Py_TYPE(owner)!=s->v[OWNER]) goto done;
    v=PyObject_GetAttrString(ctx,"version");
    if(!v || v!=a[1] || !flag(s,ctx) || !version_ok(s,owner,v) ||
       !PyLong_CheckExact(a[11]) || !PyLong_CheckExact(a[12]) ||
       PyObject_RichCompareBool(a[11],a[12],Py_EQ)!=1) goto done;
    int overflow=0;
    long service=PyLong_AsLongAndOverflow(a[11],&overflow);
    if(service<0 && overflow<=0) goto done;
    jobs=FIELD(ctx,PENDING);
    pending=FIELD(owner,PENDING);
    if(!jobs || !pending || !PyDict_CheckExact(jobs) || !PyDict_CheckExact(pending)
       || PyDict_Size(jobs)!=PyDict_Size(pending)) goto done;
    PyObject *params[]={owner,a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10]};
    result=receive(m,params,11);
    if(!result || PyDict_Size(pending)!=PyDict_Size(jobs)+1 ||
       !primitive_query(s,a[3]) || PyDict_SetItem(jobs,ELEM(a[3],0),a[11])<0)
        goto done;
    valid=1;
    long value=PyLong_AsLong(result);
    if(value==63) goto done;
    if((value==8 || value==32) &&
       PyUnicode_CompareWithASCIIString(ELEM(a[3],3),"GET")==0) {
        log=PyObject_GetAttrString(ctx,"history");
        if(!log || !PyDict_CheckExact(log)) goto done;
        PyObject *prior=PyDict_GetItemWithError(log,ELEM(a[3],1));
        if(prior) {
            if(!PyTuple_CheckExact(prior) || PyTuple_GET_SIZE(prior)!=2
               || !PyLong_CheckExact(ELEM(prior,0)) || !PyLong_CheckExact(ELEM(prior,1)))
                goto done;
            if(PyObject_RichCompareBool(ELEM(prior,0),a[11],Py_EQ)!=1 ||
               PyLong_AsLong(ELEM(prior,1))<4) value|=3;
        }
    }
    long long began=PyLong_AsLongLong(a[5]),accepted=now(s);
    if(began>=0 && began<=accepted && accepted-began<BOUND) mask=value;
done:
    if(!valid && !PyErr_Occurred() && PyObject_SetAttr(ctx,s->v[VALID],Py_False)<0)
        mask=63;
    Py_XDECREF(owner); Py_XDECREF(v); Py_XDECREF(jobs); Py_XDECREF(pending);
    Py_XDECREF(log); Py_XDECREF(result);
    if(PyErr_Occurred()) return NULL;
    return PyLong_FromLong(mask);
}

static PyMethodDef actions[]={
    {"read",(PyCFunction)(void(*)(void))with_service,METH_FASTCALL,
     "Read the switch-aware mask inside the active invocation."},
    {NULL,NULL,0,NULL}
};
static struct PyModuleDef inline_module={
    PyModuleDef_HEAD_INIT,"_phase_inline",NULL,sizeof(State),actions,slots,traverse,clear,NULL
};
PyMODINIT_FUNC PyInit__phase_inline(void) { return PyModuleDef_Init(&inline_module); }
