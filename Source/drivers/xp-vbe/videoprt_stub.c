/*
 * videoprt_stub.c - Dummy export stub used with videoprt.def by MSVC link.exe
 * to synthesize an x86 IMPORT_NAME_UNDECORATE import library for VIDEOPRT.SYS.
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 * SPDX-License-Identifier: MIT
 */

typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long LONG;
typedef union _PHYS {
    struct { ULONG LowPart; LONG HighPart; } u;
    long long QuadPart;
} PHYS;

ULONG __stdcall VideoPortInitialize(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 0; }
LONG __stdcall VideoPortGetAccessRanges(void *a, ULONG b, void *c, ULONG d, void *e, void *f, void *g, ULONG *h) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return 0; }
void * __stdcall VideoPortGetDeviceBase(void *a, PHYS b, ULONG c, UCHAR d) { (void)a; (void)b; (void)c; (void)d; return 0; }
void __stdcall VideoPortFreeDeviceBase(void *a, void *b) { (void)a; (void)b; }
LONG __stdcall VideoPortMapMemory(void *a, PHYS b, ULONG *c, ULONG *d, void **e) { (void)a; (void)b; (void)c; (void)d; (void)e; return 0; }
LONG __stdcall VideoPortUnmapMemory(void *a, void *b, void *c) { (void)a; (void)b; (void)c; return 0; }
USHORT __stdcall VideoPortReadRegisterUshort(USHORT *a) { (void)a; return 0; }
void __stdcall VideoPortWriteRegisterUshort(USHORT *a, USHORT b) { (void)a; (void)b; }
USHORT __stdcall VideoPortReadPortUshort(USHORT *a) { (void)a; return 0; }
void __stdcall VideoPortWritePortUshort(USHORT *a, USHORT b) { (void)a; (void)b; }
LONG __stdcall VideoPortSetRegistryParameters(void *a, USHORT *b, void *c, ULONG d) { (void)a; (void)b; (void)c; (void)d; return 0; }
void __stdcall VideoPortZeroMemory(void *a, ULONG b) { (void)a; (void)b; }
void __cdecl VideoPortDebugPrint(ULONG a, char *b, ...) { (void)a; (void)b; }
