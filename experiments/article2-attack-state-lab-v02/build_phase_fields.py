"""Compile the same complete-group validator with per-interpreter field names.

Build into the private virtual environment. No generated sources in the tree.
The checks used in 250 and 250B come from exactly the same implementation.
"""
from pathlib import Path
import re
import subprocess
import sys
import sysconfig

HERE = Path(__file__).resolve().parent
VENV = HERE.parents[1] / '.venv'


def specialize(source):
    start = source.index('static PyObject *get(')
    end = source.index('static Tick nat(')
    tail = source.index('static struct PyModuleDef module=')
    body = source[end:tail]
    keys = sorted(set(re.findall(r'get\(\w+,"(\w+)"\)',body)))
    if not keys:
        raise ValueError('missing schema')
    body = re.sub(r'get\((\w+),"(\w+)"\)',r'PyDict_GetItem(\1,keys->k_\2)',body)
    if 'get(' in body:
        raise ValueError('unrecognized key use')
    for f in ('matches','parse_call','document'):
        body = body.replace(f+'(',f+'(keys,')
        body = body.replace('static int '+f+'(keys,','static int '+f+'(Names *keys,')
    body = body.replace('    PyObject *events,*session,*last_arg;',
        '    Names *keys=PyModule_GetState(self);\n'
        '    if (!keys || !keys->available) Py_RETURN_NONE;\n'
        '    PyObject *events,*session,*last_arg;')
    names = ''.join('    PyObject *k_'+k+';\n' for k in keys)
    visit = ''.join('    Py_VISIT(keys->k_'+k+');\n' for k in keys)
    clear = ''.join('    Py_CLEAR(keys->k_'+k+');\n' for k in keys)
    create = ''.join(f'    keys->k_{k}=PyUnicode_FromString("{k}");\n'
                     f'    if (!keys->k_{k}) return -1;\n' for k in keys)
    return source[:start]+'typedef struct {\n'+names+'    int available;\n} Names;\n'+body+"""
static int visit_fields(PyObject *m,visitproc visit,void *arg) {
    Names *keys=PyModule_GetState(m);
    if (!keys) return 0;
"""+visit+"""
    return 0;
}
static int clear_fields(PyObject *m) {
    Names *keys=PyModule_GetState(m);
    if (!keys) return 0;
    keys->available=0;
"""+clear+"""
    return 0;
}
static void release(void *m) { clear_fields((PyObject *)m); }
static int load_fields(PyObject *m) {
    Names *keys=PyModule_GetState(m);
    if (!keys) return -1;
    if (keys->available) return 0;
"""+create+"""
    keys->available=1;
    return 0;
}
static PyModuleDef_Slot slots[]={{Py_mod_exec,load_fields},{0,NULL}};
static struct PyModuleDef module={
    PyModuleDef_HEAD_INIT,"_phase_fields250",NULL,sizeof(Names),methods,
    slots,visit_fields,clear_fields,release
};
PyMODINIT_FUNC PyInit__phase_fields250(void) { return PyModuleDef_Init(&module); }
"""


def build():
    if sys.implementation.name != 'cpython' or sys.version_info < (3,10):
        raise SystemExit('Requires CPython 3.10+')
    out = VENV / 'local250b'
    out.mkdir(exist_ok=True)
    lib = out / ('_phase_fields250'+sysconfig.get_config_var('EXT_SUFFIX'))
    src = out/'fields250.c'
    src.write_text(specialize((HERE/'phase_request_group.c').read_text(encoding="utf-8")),
                   encoding="utf-8",newline="\n")
    if sys.platform=='win32':
        cmd = [str(VENV / 'tools143' / 'ziglang' / 'zig.exe'),'cc']
        extra = [str(Path(sys.base_prefix)/'libs'/f'python{sys.version_info.major}{sys.version_info.minor}.lib')]
    else:
        cmd,extra = ['cc'],['-fPIC']
        if sys.platform=='darwin':
            extra += ['-undefined','dynamic_lookup']
    subprocess.run([*cmd,'-O3','-DNDEBUG','-std=c11','-I',sysconfig.get_path('include'),
                    '-shared',str(src),'-o',str(lib),*extra],check=True,cwd=out)
    print(lib)


if __name__=='__main__':
    build()
