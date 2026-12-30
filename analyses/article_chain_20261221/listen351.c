/* One dedicated receiver per lane. No wait in the path that serves data. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#define API __declspec(dllexport)
typedef struct {
    volatile LONG64 *slot;
    volatile LONG64 message, tick, stop, active;
    HANDLE thread;
} Reader;

static LONG64 read64(volatile LONG64 *p) {
    return InterlockedCompareExchange64(p,0,0);
}

static DWORD WINAPI observe(void *arg) {
    Reader *r = (Reader *)arg;
    LONG64 prior = 0;
    InterlockedExchange64(&r->active,1);
    while (!read64(&r->stop)) {
        LONG64 value=read64(r->slot);
        if (value && value!=prior) {
            LARGE_INTEGER tick;
            QueryPerformanceCounter(&tick);
            InterlockedExchange64(&r->message,0);
            InterlockedExchange64(&r->tick,tick.QuadPart*100);
            InterlockedExchange64(&r->message,value);
            prior=value;
        }
        YieldProcessor();
    }
    return 0;
}

API Reader *listen_start(volatile LONG64 *slot) {
    LARGE_INTEGER freq;
    if (!slot || ((uintptr_t)slot%8) || !QueryPerformanceFrequency(&freq) ||
        freq.QuadPart!=10000000) return NULL;
    Reader *r=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(Reader));
    if (!r) return NULL;
    r->slot=slot;
    r->thread=CreateThread(NULL,0,observe,r,0,NULL);
    if (!r->thread) { HeapFree(GetProcessHeap(),0,r); return NULL; }
    while (!read64(&r->active)) Sleep(1);
    return r;
}

API LONG64 listen_read(Reader *r, LONG64 seq, LONG64 *at) {
    LONG64 msg=read64(&r->message);
    *at=0;
    if (!msg || msg>>12!=seq) return 0;
    LONG64 tick=read64(&r->tick);
    if (read64(&r->message)!=msg) return 0;
    *at=tick;
    return msg&4095;
}

API int listen_finish(Reader *r) {
    InterlockedExchange64(&r->stop,1);
    if (WaitForSingleObject(r->thread,5000)!=WAIT_OBJECT_0) return 0;
    CloseHandle(r->thread);
    return HeapFree(GetProcessHeap(),0,r)!=0;
}
