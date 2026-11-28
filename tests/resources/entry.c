/*
 * Entry point and imports of the resource fixtures. The fixtures are only
 * parsed, never run, so the code is just enough to produce the directories
 * under test:
 *   - a regular import (kernel32 ExitProcess) and a delay-load import
 *     (user32 MessageBoxA, through the delay helper below),
 *   - a TLS variable with one TLS callback,
 *   - a forwarded export (Fwd -> kernel32.HeapAlloc), added by the link line.
 * The import libraries are made from the .def files in tests/resources by run.sh.
 */
__declspec(dllimport) void ExitProcess(unsigned int code);
__declspec(dllimport) int MessageBoxA(void* h, const char* t, const char* c,
                                      unsigned int u);

/* The TLS template: a variable in the .tls section, so its address is constant */
#pragma section(".tls", read, write)
__declspec(allocate(".tls")) int tlsValue = 5;
int _tls_index = 0;
int _tls_array = 0;

/*
 * The TLS directory (_tls_used). The MSVC CRT provides it in tlssup.obj; here
 * it is written out, with pointers so the layout follows the target width.
 */
typedef void (*tlsCallbackType)(void*, unsigned long, void*);
typedef struct {
    void* start;
    void* end;
    int* index;
    tlsCallbackType* callbacks;
    unsigned int zeroFill;
    unsigned int characteristics;
} TLS_DIRECTORY;

static void tlsCallback(void* h, unsigned long reason, void* r)
{
    (void)h;
    (void)reason;
    (void)r;
}

tlsCallbackType tlsCallbackTable[] = { tlsCallback, 0 };

const TLS_DIRECTORY _tls_used = {
    &tlsValue, &tlsValue + 1, &_tls_index, tlsCallbackTable, 0, 0
};

int mainCRTStartup(void)
{
    if (tlsValue == 0)
        ExitProcess(1);
    return MessageBoxA(0, "a", "b", 0);
}

/* The delay-load helper that lld calls; the real one comes from delayimp */
#if defined(__i386__)
void __stdcall __delayLoadHelper2(void* a, void* b)
{
    (void)a;
    (void)b;
}
#else
void __delayLoadHelper2(void)
{
}
#endif
