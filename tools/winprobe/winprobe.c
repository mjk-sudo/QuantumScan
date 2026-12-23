/* Prints what Windows shows a program at start and in an exception handler, for src/emu/unpack.c.
 * Runs only its own code. Build it for x86 and x64. */
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

#define P sizeof(void *)
static void *at(const void *p, size_t o) { return *(void **)((char *)p + o); }

#if defined(_M_IX86)
static DWORD g_code, g_eip, g_ctx_eip, g_np, g_i0, g_i1, g_flags, g_regs[8], g_esp, g_efl, g_cf, g_frame, g_rec, g_ctxp, g_disp;
static DWORD g_end; /* where to go on: after the tested instruction */
static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *disp) {
    g_code = r->ExceptionCode, g_eip = (DWORD)r->ExceptionAddress, g_ctx_eip = c->Eip, g_np = r->NumberParameters, g_flags = r->ExceptionFlags;
    g_i0 = g_np > 0 ? (DWORD)r->ExceptionInformation[0] : 0, g_i1 = g_np > 1 ? (DWORD)r->ExceptionInformation[1] : 0;
    g_esp = c->Esp, g_efl = c->EFlags, g_cf = c->ContextFlags;
    g_frame = (DWORD)frame, g_rec = (DWORD)r, g_ctxp = (DWORD)c, g_disp = (DWORD)disp;
    c->Eip = g_end;
    c->EFlags &= ~0x100u;
    return ExceptionContinueExecution;
}
static __declspec(naked) EXCEPTION_DISPOSITION __cdecl entry(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) {
    __asm {
        mov g_regs[0], eax
        mov g_regs[4], ecx
        mov g_regs[8], edx
        mov g_regs[12], ebx
        mov g_regs[16], esp
        mov g_regs[20], ebp
        mov g_regs[24], esi
        mov g_regs[28], edi
        jmp handler
    }
}
#define TRY(name, ...) do { DWORD a0, sp0; g_code = 0; \
    __asm { __asm push offset entry __asm push dword ptr fs:[0] __asm mov dword ptr fs:[0], esp __asm mov sp0, esp } \
    __asm { __asm mov a0, offset L_##name __asm mov g_end, offset E_##name } __asm { __asm xor eax, eax __asm mov ecx, 1 __asm L_##name: __VA_ARGS__ __asm E_##name: } \
    __asm { __asm mov eax, dword ptr [esp] __asm mov dword ptr fs:[0], eax __asm add esp, 8 } \
    printf("%-9s code %08lX flags %lX at %+ld ctx.eip %+ld params %lu: %lX %lX | esp %+ld efl %lX ctxflags %lX | handler: eax %lX ecx-is-entry %d edx %s ebx %lX esi %lX edi %lX ebp %s; args frame-ok %d; rec-esp %ld ctx-rec %ld sp-ctx %ld\n", \
        #name, g_code, g_flags, (long)(g_eip - a0), (long)(g_ctx_eip - a0), g_np, g_i0, g_i1, (long)(g_esp - sp0), g_efl, g_cf, g_regs[0], \
        g_regs[1] == (DWORD)entry, g_regs[2] ? "nonzero" : "0", g_regs[3], g_regs[6], g_regs[7], g_regs[5] ? "nonzero" : "0", g_frame == sp0, \
        (long)(g_rec - g_regs[4]), (long)(g_ctxp - g_rec), (long)(sp0 - g_ctxp)); } while (0)
/* the registers at the entry point; link with /ENTRY:first */
static DWORD g_first[9];
int mainCRTStartup(void);
__declspec(naked) void first(void) {
    __asm {
        pushfd
        pop g_first[32]
        mov g_first[0], eax
        mov g_first[4], ecx
        mov g_first[8], edx
        mov g_first[12], ebx
        mov g_first[16], esp
        mov g_first[20], ebp
        mov g_first[24], esi
        mov g_first[28], edi
        jmp mainCRTStartup
    }
}
#pragma warning(disable : 4733)
static void seh(void) {
    TRY(read, __asm mov eax, [eax]);
    TRY(write, __asm mov [eax], ecx);
    TRY(int3, __asm int 3);
    TRY(cd03, __asm _emit 0xCD __asm _emit 0x03);
    TRY(int1, __asm _emit 0xF1);
    TRY(div0, __asm div eax);
    TRY(ud2, __asm ud2);
    TRY(hlt, __asm hlt);
    TRY(int20, __asm _emit 0xCD __asm _emit 0x20);
    TRY(int2d, __asm _emit 0xCD __asm _emit 0x2D __asm nop __asm nop);
    TRY(tf, __asm pushfd __asm or dword ptr [esp], 0x100 __asm popfd __asm nop __asm nop);
}
#endif

static void WINAPI tls(PVOID h, DWORD why, PVOID r) { (void)h, (void)r; if (why == 1) { static const char s[] = "tls callback ran before main\n"; DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, sizeof s - 1, &n, NULL); } }
#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK g_tls = tls;
#if defined(_M_IX86)
#pragma comment(linker, "/INCLUDE:__tls_used /INCLUDE:_g_tls")
#else
#pragma comment(linker, "/INCLUDE:_tls_used /INCLUDE:g_tls")
#endif

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
#if defined(_M_IX86)
    char *teb = (char *)__readfsdword(0x18), *peb = (char *)__readfsdword(0x30);
#else
    char *teb = (char *)__readgsqword(0x30), *peb = (char *)__readgsqword(0x60);
#endif
    HMODULE self = GetModuleHandleW(NULL), k32 = GetModuleHandleW(L"kernel32.dll");
    printf("%u-bit: teb-self %d documented peb %d\n", (unsigned)(8 * P), teb == (char *)NtCurrentTeb(), peb == (char *)((TEB *)teb)->ProcessEnvironmentBlock);
    char here;
    printf("stack base above %d limit below %d\n", (char *)at(teb, P) > &here, (char *)at(teb, 2 * P) < &here);
    printf("peb: image base at 2*P %d, ldr at %u (SDK) ok %d, being debugged %d\n", at(peb, 2 * P) == self, (unsigned)offsetof(PEB, Ldr), at(peb, offsetof(PEB, Ldr)) == ((PEB *)peb)->Ldr, ((PEB *)peb)->BeingDebugged);
    char *ldr = (char *)((PEB *)peb)->Ldr;
    size_t mem = offsetof(PEB_LDR_DATA, InMemoryOrderModuleList);
    for (int list = 0; list < 3; list++) { /* load, memory (documented), initialization order */
        size_t head = mem + (size_t)list * 2 * P - 2 * P, link = (size_t)list * 2 * P;
        printf("list %d head at %u:", list, (unsigned)head);
        char *e = (char *)at(ldr, head);
        for (int i = 0; i < 4 && e != ldr + head; i++, e = (char *)at(e, 0)) {
            char *m = e - link; /* DllBase 6P, EntryPoint 7P, SizeOfImage 8P, FullDllName 9P, BaseDllName 9P+2*UNICODE.. */
            UNICODE_STRING *full = (UNICODE_STRING *)(m + 9 * P), *base = full + 1;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((char *)at(m, 6 * P) + ((IMAGE_DOS_HEADER *)at(m, 6 * P))->e_lfanew);
            printf(" [%ls %s size-ok %d]", base->Buffer, at(m, 6 * P) == (void *)self ? "self" : at(m, 6 * P) == (void *)k32 ? "k32" : "-", *(ULONG *)(m + 8 * P) == nt->OptionalHeader.SizeOfImage);
        }
        printf("\n");
    }
    printf("GetCurrentProcess %p GetCurrentThread %p GetVersion %lX\n", GetCurrentProcess(), GetCurrentThread(), GetVersion());
#if defined(_M_IX86)
    printf("CONTEXT size %u EFlags %u Eip %u Esp %u Edi %u SegGs %u; RECORD size %u\n", (unsigned)sizeof(CONTEXT), (unsigned)offsetof(CONTEXT, EFlags), (unsigned)offsetof(CONTEXT, Eip), (unsigned)offsetof(CONTEXT, Esp), (unsigned)offsetof(CONTEXT, Edi), (unsigned)offsetof(CONTEXT, SegGs), (unsigned)sizeof(EXCEPTION_RECORD));
    {
        DWORD peb32 = __readfsdword(0x30), *a = g_first;
        MEMORY_BASIC_INFORMATION mi;
        printf("entry:");
        static const char *const rn[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
        for (int i = 0; i < 8; i++) {
            const char *what = a[i] == (DWORD)first ? "entry point" : a[i] == peb32 ? "peb" : a[i] > a[4] - 0x100 && a[i] < (DWORD)at(teb, 4) ? "stack" : a[i] == 0 ? "0" : "other";
            if (what[0] == 'o' && VirtualQuery((void *)a[i], &mi, sizeof mi) && mi.AllocationBase == (void *)k32) what = "kernel32";
            printf(" %s %s", rn[i], what);
        }
        printf(" (ebp - esp %ld) flags %lX\n", (long)(a[5] - a[4]), a[8]);
        WORD sg[6];
        __asm { __asm mov sg[0], cs __asm mov sg[2], ss __asm mov sg[4], ds __asm mov sg[6], es __asm mov sg[8], fs __asm mov sg[10], gs }
        printf("cs %X ss %X ds %X es %X fs %X gs %X\n", sg[0], sg[1], sg[2], sg[3], sg[4], sg[5]);
    }
    seh();
#endif
    return 0;
}
