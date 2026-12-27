/* Passive phase dispatch only. No raw object layout, retained references,
   external buffers, or pointer arithmetic on Python-managed data. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

enum { DEPTH = 48, KINDS = 7, WIDTH = 33 + 5*KINDS };

typedef struct {
    long long service;
    int verb, code, kind;
} Row;

/* Return -1 for a malformed field, -2 for a positive oversized Python int. */
static long long field(PyObject *obj) {
    if (!obj || !PyLong_CheckExact(obj)) return -1;
    int overflow = 0;
    long long value = PyLong_AsLongLongAndOverflow(obj, &overflow);
    if (overflow > 0) return -2;
    return value < 0 ? -1 : value;
}

static int feature(int i, const Row past[DEPTH], int n, int verb,
                   long long service, int kind) {
    if (i == 0) return verb;
    if (i <= 2) {
        int count = 0, limit = i == 1 ? 4 : 6;
        while (count < n && count < limit &&
               (i == 1 ? past[count].verb == verb : past[count].service == service))
            count++;
        return count;
    }
    if (i < 15) {
        int j = (i - 3) / 3;
        if (j >= n) return -1;
        switch ((i - 3) % 3) {
        case 0: return past[j].verb;
        case 1: return past[j].code;
        default: return past[j].service == service;
        }
    }
    if (i < 23) {
        int target = (i - 15) % 4;
        for (int j = 0; j < n; j++) {
            int v = past[j].verb;
            int accept = i < 19 ? v == 1 : (j == 0 || past[j-1].verb != v);
            if (accept && target-- == 0) return i < 19 ? past[j].code : v;
        }
        return -1;
    }
    if (i < 33) {
        int which = (i - 23) % 5, count = 0;
        int limit = i < 28 ? 4 : 12;
        for (int j = 0; j < n && j < limit; j++) {
            if (which == 0) {
                int k = 0;
                while (k < j && past[k].service != past[j].service) k++;
                count += k == j;
            } else if (which == 1) {
                count += past[j].verb;
            } else {
                count += past[j].code == which - 2;
            }
        }
        return count;
    }
    int offset = (i - 33) / KINDS, value = (i - 33) % KINDS;
    if (!offset) return kind == value;
    return offset <= n && past[offset - 1].kind == value;
}

static PyObject *walk(PyObject *self, PyObject *args) {
    PyObject *nodes, *root, *history, *verb_obj, *service_obj, *kind_obj;
    if (!PyArg_UnpackTuple(args, "walk", 6, 6, &nodes, &root, &history,
                          &verb_obj, &service_obj, &kind_obj)) return NULL;
    if (!PyTuple_CheckExact(nodes) || !PyTuple_CheckExact(history) ||
        PyTuple_Size(history) > DEPTH) Py_RETURN_NONE;
    long long verb = field(verb_obj), service = field(service_obj), kind = field(kind_obj);
    if (verb < 0 || verb > 1 || kind < 0 || kind >= KINDS) Py_RETURN_NONE;
    if (service == -2) Py_RETURN_NOTIMPLEMENTED;
    if (service < 0) Py_RETURN_NONE;
    int n = (int)PyTuple_Size(history), known = kind != 0;
    Row past[DEPTH];
    for (int j = 0; j < n; j++) {
        PyObject *row = PyTuple_GetItem(history, n-1-j);
        if (!row || !PyTuple_CheckExact(row) || PyTuple_Size(row) != 3) Py_RETURN_NONE;
        long long v = field(PyTuple_GetItem(row, 0));
        long long code = field(PyTuple_GetItem(row, 1));
        long long packed = field(PyTuple_GetItem(row, 2));
        if (v < 0 || v > 1 || code < 0 || code > 2) Py_RETURN_NONE;
        if (packed == -2) Py_RETURN_NOTIMPLEMENTED;
        if (packed < 0) Py_RETURN_NONE;
        past[j] = (Row){packed / KINDS, (int)v, (int)code, (int)(packed % KINDS)};
        if (j < 4 && past[j].kind != 0) known = 1;
    }
    if (!known) Py_RETURN_NONE;

    int values[WIDTH];
    for (int j = 0; j < WIDTH; j++) values[j] = -2;
    long long at = field(root);
    while (at >= 0 && at < PyTuple_Size(nodes)) {
        PyObject *node = PyTuple_GetItem(nodes, (Py_ssize_t)at);
        if (!node || !PyTuple_CheckExact(node) || PyTuple_Size(node) != 2) Py_RETURN_NONE;
        PyObject *index = PyTuple_GetItem(node, 0);
        PyObject *edges = PyTuple_GetItem(node, 1);
        if (!index || !PyLong_CheckExact(index) || !edges || !PyTuple_CheckExact(edges))
            Py_RETURN_NONE;
        int overflow = 0;
        long coord = PyLong_AsLongAndOverflow(index, &overflow);
        if (overflow) Py_RETURN_NONE;
        if (coord == -1) {
            if (PyTuple_Size(edges) != 2) Py_RETURN_NONE;
            for (int i = 0; i < 2; i++) {
                long long mask = field(PyTuple_GetItem(edges, i));
                if (mask < 1 || mask > 63) Py_RETURN_NONE;
            }
            return Py_NewRef(edges);
        }
        if (coord < 0 || coord >= WIDTH || PyTuple_Size(edges) != 14) Py_RETURN_NONE;
        int value = values[coord];
        if (value == -2)
            values[coord] = value = feature((int)coord, past, n, (int)verb, service, (int)kind);
        if (value < -1 || value > 12) Py_RETURN_NONE;
        long long next = field(PyTuple_GetItem(edges, value < 0 ? 13 : value));
        if (next >= at) Py_RETURN_NONE;  /* folded child indices strictly decrease */
        at = next;
    }
    Py_RETURN_NONE;
}

static PyMethodDef methods[] = {
    {"walk", walk, METH_VARARGS, "Return two phase masks using a validated dispatch graph."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_phase_compact", NULL, 0, methods
};

PyMODINIT_FUNC PyInit__phase_compact(void) {
    return PyModule_Create(&module);
}
