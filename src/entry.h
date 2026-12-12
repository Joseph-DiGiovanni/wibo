#pragma once

#include "types.h"

typedef VOID(_CC_CDECL *EntryProc)();
typedef BOOL(_CC_STDCALL *DllEntryProc)(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved);
typedef VOID(_CC_STDCALL *PIMAGE_TLS_CALLBACK)(PVOID DllHandle, DWORD Reason, PVOID Reserved);
typedef DWORD(_CC_CDECL *PEXCEPTION_ROUTINE)(DWORD ExceptionRecord, DWORD EstablisherFrame, DWORD ContextRecord,
											 DWORD DispatcherContext);
typedef LONG(_CC_STDCALL *PTOP_LEVEL_EXCEPTION_FILTER)(DWORD ExceptionInfo);

namespace entry {

void CDECL stubBase(SIZE_T index);

} // namespace entry
