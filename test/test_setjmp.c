#include "test_assert.h"

#include <setjmp.h>
#include <windows.h>

/* mingw-w64's GCC expands setjmp to _setjmp3(buf, 0), which reads the try level of the
   innermost SEH frame unless the thread's exception chain is empty. */

static jmp_buf g_env;
static volatile int g_calls;

static void jumpBack(int value) { longjmp(g_env, value); }

static int roundTrip(void) {
	int value;

	g_calls = 0;
	value = setjmp(g_env);
	if (value == 0) {
		g_calls++;
		jumpBack(7);
		TEST_FAIL("longjmp returned");
	}
	TEST_CHECK_EQ(1, g_calls);
	return value;
}

static int roundTripZero(void) {
	int value = setjmp(g_env);
	if (value == 0) {
		jumpBack(0);
		TEST_FAIL("longjmp returned");
	}
	return value;
}

static DWORD WINAPI threadProc(LPVOID arg) {
	(void)arg;
	TEST_CHECK_EQ(7, roundTrip());
	return 0;
}

int main(void) {
	HANDLE thread;
	DWORD exitCode = 1;

	TEST_CHECK_EQ(7, roundTrip());
	TEST_CHECK_EQ(1, roundTripZero());

	thread = CreateThread(NULL, 0, threadProc, NULL, 0, NULL);
	TEST_CHECK(thread != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
	TEST_CHECK(GetExitCodeThread(thread, &exitCode));
	TEST_CHECK_EQ(0, exitCode);
	CloseHandle(thread);
	return 0;
}
