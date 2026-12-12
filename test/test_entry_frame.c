#include <windows.h>

/* Linked with this function as the entry point and no C runtime. Windows calls the entry point as a thread
   start routine whose argument is the PEB, from a frame of its own, and MSVC's startup code reads the
   caller's frame: the argument must be the PEB and the stack readable above it. */

DWORD __cdecl entryFrameEntry(void *peb) {
	volatile DWORD *above = (volatile DWORD *)&peb;
	DWORD callerFrame = above[1];
	(void)callerFrame;
	if (peb != (void *)__readfsdword(0x30)) {
		ExitProcess(1);
	}
	ExitProcess(0);
	return 0;
}
