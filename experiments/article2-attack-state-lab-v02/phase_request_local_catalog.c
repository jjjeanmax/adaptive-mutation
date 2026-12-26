/* Single-owner, local, passive experiment on read-only synthetic integers.
   Reuse the frozen evaluator and query loop without changing either source. */
#define WIN32_LEAN_AND_MEAN
#define PyInit__phase_frontier PyInit_embedded_prior
#include "phase_request_frontier.c"
#undef PyInit__phase_frontier
#include "phase_request_launch.c"

#define CAP 8
static U cell[VALUES+WIDTH];
static unsigned char mirror[HEAD+CAP*ITEM];

static void encode_word(unsigned char *p,U x) {
    for (int i=7;i>=0;--i) { p[i]=(unsigned char)x; x>>=8; }
}
static int started=0, busy=0;

static PyObject *start_local(PyObject *self,PyObject *unused) {
    if (started || busy) return invalid();
    memset(cell,0,sizeof(cell));
    last_gen=last_attempt=0;
    if (!init_catalog(cell) || !bind_mirror(mirror)) {
        finish_probe();
        return invalid();
    }
    started=1;
    Py_RETURN_NONE;
}

static PyObject *stop_local(PyObject *self,PyObject *unused) {
    if (!started || busy) return invalid();
    finish_probe();
    started=0;
    Py_RETURN_NONE;
}

/* The executor always receives the full immutable query. The sensor view
   enters issue() separately, including the repeat-only projection on loss. */
static int encode_local(Types *ty,PyObject *items,unsigned char *body) {
    if (!PyTuple_CheckExact(items) || PyTuple_GET_SIZE(items)<1 ||
        PyTuple_GET_SIZE(items)>CAP) return 0;
    for (Py_ssize_t j=0;j<PyTuple_GET_SIZE(items);++j) {
        PyObject *item=T(items,j);
        if (!full(ty,item)) return 0;
        PyObject *q=T(item,0);
        U host=PyLong_AsUnsignedLongLong(T(item,1));
        U obj=PyLong_AsUnsignedLongLong(T(q,2));
        if (host>=3 || obj>=256) return 0;
        unsigned char *p=body+j*ITEM;
        memcpy(p,PyUnicode_1BYTE_DATA(T(q,0)),32);
        memcpy(p+32,PyUnicode_1BYTE_DATA(T(q,1)),32);
        memset(p+64,0,17);
        p[71]=(unsigned char)host;
        p[79]=(unsigned char)obj;
        p[80]=(unsigned char)method(T(q,3));
    }
    return 1;
}

/* Modes: ordinary, cell only, bound, bound with contradiction check. */
static PyObject *invoke(PyObject *self,PyObject *const *a,Py_ssize_t argc) {
    U arrival=stamp(),issued=0,ready=0,returned=0,back=0;
    if (!started || argc!=16) return invalid();
    for (int j=10;j<15;++j) if (!number(a[j])) return invalid();
    U mode=PyLong_AsUnsignedLongLong(a[10]),gen=PyLong_AsUnsignedLongLong(a[11]);
    U first=PyLong_AsUnsignedLongLong(a[12]),n=PyLong_AsUnsignedLongLong(a[13]);
    U opened=PyLong_AsUnsignedLongLong(a[14]);
    if (mode>3 || (n!=1 && n!=256) || !opened || opened>arrival ||
        !gen || gen<=last_gen || first<=last_attempt) return invalid();
    unsigned char packet[HEAD+CAP*ITEM],masks[CAP];
    Types *ty=PyModule_GetState(self);
    if (!number(a[2]) || !encode_local(ty,a[1],packet+HEAD)) return invalid();
    Py_ssize_t width=PyTuple_GET_SIZE(a[1]);
    if (first>UINT64_MAX-(width-1)) return invalid();
    U len=HEAD+ITEM*width;
    U header_words[9]={mode==0?4:(mode==1?2:3),gen,first,n,opened,0,(U)width,
                       PyLong_AsUnsignedLongLong(a[2]),1};
    for (int j=0;j<9;++j) encode_word(packet+8*j,header_words[j]);
    PyObject *raw=NULL;
    if (mode) {
        back=stamp();
        raw=issue(self,a,10);
        if (!raw) return NULL;
        if (raw==Py_None) { Py_DECREF(raw); return invalid(); }
    }
    if (mode) {
        memcpy(masks,PyBytes_AS_STRING(raw),width);
        if (mode==3) {
            if (!PyDict_CheckExact(a[15])) goto failed;
            for (Py_ssize_t j=0;j<width;++j) if (masks[j]==1) {
                PyObject *name=T(T(T(a[1],j),0),1);
                PyObject *past=PyDict_GetItemWithError(a[15],name);
                if (PyErr_Occurred()) goto failed;
                if (past) {
                    if (!PyTuple_CheckExact(past) || !SIZE(past,2) ||
                        !PyBool_Check(T(past,1))) goto failed;
                    if (T(past,1)==Py_False) masks[j]=ALL;
                }
            }
        }
        issued=stamp();
        ready=(mode==1 ? publish_answers(cell,gen,first,opened,issued,width,masks) :
                         issue_bound(cell,mirror,packet,len,issued,masks,width));
        returned=stamp();
        if (!ready) goto failed;
    }
    U out[CAP*FIELDS],extra[3+3*CAP];
    if (!launch(packet,len,1,arrival,out,extra))
        goto failed;
    /* Copy the completed values out. No timer is moved to fill a tied clock. */
    U head[]={arrival,back,issued,ready,returned,extra[DECODE]};
    PyObject *result=Py_BuildValue("(y#y#y#Oy#)",(char*)head,(Py_ssize_t)sizeof(head),
        (char*)out,(Py_ssize_t)(width*FIELDS*sizeof(U)),
        (char*)(extra+3+width),(Py_ssize_t)(width*2*sizeof(U)),raw?raw:Py_None,
        (char*)masks,(Py_ssize_t)(mode?width:0));
    Py_XDECREF(raw);
    return result;
failed:
    Py_XDECREF(raw);
    return invalid();
}

static PyObject *execute(PyObject *self,PyObject *const *a,Py_ssize_t argc) {
    if (busy) return invalid();
    busy=1;
    PyObject *v=invoke(self,a,argc);
    busy=0;
    return v;
}

static PyMethodDef actions[]={
    {"start",start_local,METH_NOARGS,NULL},
    {"stop",stop_local,METH_NOARGS,NULL},
    {"execute",(PyCFunction)(void(*)(void))execute,METH_FASTCALL,NULL},
    {NULL,NULL,0,NULL}
};
static PyModuleDef_Slot local_slots[]={
    {Py_mod_exec,init},
    {Py_mod_multiple_interpreters,Py_MOD_MULTIPLE_INTERPRETERS_NOT_SUPPORTED},
    {0,NULL}
};
static struct PyModuleDef local_module={
    PyModuleDef_HEAD_INIT,"_phase_local_catalog",NULL,sizeof(Types),actions,local_slots,traverse,clear,NULL
};
PyMODINIT_FUNC PyInit__phase_local_catalog(void) {return PyModuleDef_Init(&local_module);}
