#include "test_assert.h"

#include <windows.h>

/* A hardware fault in guest code goes to the thread's SEH handlers, then to the filter set with
   SetUnhandledExceptionFilter; either can resume with a changed context. */

static int g_handlerCalls;
static DWORD g_faultAddress;

static EXCEPTION_DISPOSITION __cdecl skipFault(EXCEPTION_RECORD *record, void *frame, CONTEXT *context,
											   void *dispatcher) {
	(void)frame;
	(void)dispatcher;
	if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
		return ExceptionContinueSearch;
	}
	g_handlerCalls++;
	g_faultAddress = (DWORD)record->ExceptionInformation[1];
	context->Eip += 5; /* movl 0x10, %eax */
	context->Eax = 42;
	return ExceptionContinueExecution;
}

static int faultWithHandler(void) {
	struct {
		void *next;
		void *handler;
	} registration;
	int value;

	registration.handler = (void *)skipFault;
	__asm__ volatile("movl %%fs:0, %%eax\n\t"
					 "movl %%eax, (%1)\n\t"
					 "movl %1, %%fs:0\n\t"
					 "movl 0x10, %%eax\n\t"
					 "movl (%1), %%ecx\n\t"
					 "movl %%ecx, %%fs:0\n\t"
					 : "=&a"(value)
					 : "r"(&registration)
					 : "ecx", "memory");
	return value;
}

static LONG WINAPI skipFaultFilter(EXCEPTION_POINTERS *pointers) {
	if (pointers->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
		return EXCEPTION_CONTINUE_SEARCH;
	}
	pointers->ContextRecord->Eip += 5;
	pointers->ContextRecord->Eax = 43;
	return EXCEPTION_CONTINUE_EXECUTION;
}

static int faultUnhandled(void) {
	int value;
	__asm__ volatile("movl 0x10, %%eax" : "=a"(value) : : "memory");
	return value;
}

static DWORD WINAPI threadProc(LPVOID arg) {
	(void)arg;
	return faultWithHandler() == 42 ? 0 : 1;
}

int main(void) {
	LPTOP_LEVEL_EXCEPTION_FILTER previous;
	HANDLE thread;
	DWORD exitCode = 1;

	TEST_CHECK_EQ(42, faultWithHandler());
	TEST_CHECK_EQ(1, g_handlerCalls);
	TEST_CHECK_EQ(0x10, g_faultAddress);

	previous = SetUnhandledExceptionFilter(skipFaultFilter);
	TEST_CHECK_EQ(43, faultUnhandled());
	SetUnhandledExceptionFilter(previous);

	thread = CreateThread(NULL, 0, threadProc, NULL, 0, NULL);
	TEST_CHECK(thread != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
	TEST_CHECK(GetExitCodeThread(thread, &exitCode));
	TEST_CHECK_EQ(0, exitCode);
	CloseHandle(thread);
	TEST_CHECK_EQ(2, g_handlerCalls);
	return 0;
}
