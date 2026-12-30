/* One committed numerical operation at a time per lane. All shared data words
   are atomic. The issuer sends a distinct id and never reuses it per connection. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>
#define API __declspec(dllexport)
enum {PACKET_BYTES=265, N=34};
typedef struct {
    volatile LONG64 *slot;
    LONG64 first;
    unsigned char fixed[256];
    volatile LONG64 message, tick, stop, active, body[N];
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
            LONG64 data[N];
            unsigned char *p=(unsigned char *)data;
            for (int i=0;i<N;i++) data[i]=read64(r->slot+1+i);
            if (read64(r->slot)!=value) continue;
            prior=value;
            uint32_t base, j;
            memcpy(&base,p,4);
            memcpy(&j,p+4,4);
            if (base!=(((uint32_t)r->first-1)/2097152*2097152+1048576) || j>=1048576 ||
                (value>>12)!=r->first+j || !p[8] || !strchr("GDCOHJRX",p[8]) ||
                memcmp(p+9,r->fixed,256)!=0) continue;
            InterlockedExchange64(&r->message,0);
            for (int i=0;i<N;i++) InterlockedExchange64(&r->body[i],data[i]);
            QueryPerformanceCounter(&tick);
            InterlockedExchange64(&r->tick,tick.QuadPart*100);
            InterlockedExchange64(&r->message,value);
        }
        YieldProcessor();
    }
    return 0;
}

API Reader *listen_start(volatile LONG64 *slot, LONG64 first, const char *numbers) {
    LARGE_INTEGER freq;
    if (!slot || ((uintptr_t)slot%8) || !QueryPerformanceFrequency(&freq) ||
        freq.QuadPart!=10000000) return NULL;
    Reader *r=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(Reader));
    if (!r) return NULL;
    r->slot=slot;
    r->first=first;
    memcpy(r->fixed,numbers,256);
    r->thread=CreateThread(NULL,0,observe,r,0,NULL);
    if (!r->thread) { HeapFree(GetProcessHeap(),0,r); return NULL; }
    while (!read64(&r->active)) Sleep(1);
    return r;
}

API void submit(volatile LONG64 *slot,LONG64 word,const char *msg) {
    LONG64 data[N]={0};
    memcpy(data,msg,PACKET_BYTES);
    InterlockedExchange64(slot,0);
    for (int i=0;i<N;i++) InterlockedExchange64(slot+1+i,data[i]);
    InterlockedExchange64(slot,word);
}

API LONG64 listen_read(Reader *r, LONG64 seq, LONG64 *at, const char *msg) {
    LONG64 word=read64(&r->message),data[N];
    *at=0;
    if (!word || word>>12!=seq) return 0;
    LONG64 tick=read64(&r->tick);
    for (int i=0;i<N;i++) data[i]=read64(&r->body[i]);
    if (read64(&r->message)!=word || memcmp(data,msg,PACKET_BYTES)) return 0;
    *at=tick;
    return word&4095;
}

API int listen_finish(Reader *r) {
    InterlockedExchange64(&r->stop,1);
    if (WaitForSingleObject(r->thread,5000)!=WAIT_OBJECT_0) return 0;
    CloseHandle(r->thread);
    return HeapFree(GetProcessHeap(),0,r)!=0;
}
