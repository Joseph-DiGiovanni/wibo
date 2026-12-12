#include "test_assert.h"

#include <string.h>
#include <windows.h>

/* Linked with an 8 MiB stack reserve: the main thread and new threads must get it, as on Windows. */

#define DEPTH_BYTES (6 * 1024 * 1024)

static __attribute__((noinline)) int useStack(void) {
	volatile char buffer[DEPTH_BYTES];
	int i;
	int sum = 0;

	for (i = 0; i < DEPTH_BYTES; i += 4096) {
		buffer[i] = (char)i;
	}
	for (i = 0; i < DEPTH_BYTES; i += 4096) {
		sum += buffer[i];
	}
	return sum;
}

static DWORD WINAPI threadProc(LPVOID arg) {
	(void)arg;
	useStack();
	return 0;
}

int main(void) {
	HANDLE thread;
	DWORD exitCode = 1;

	useStack();

	thread = CreateThread(NULL, 0, threadProc, NULL, 0, NULL);
	TEST_CHECK(thread != NULL);
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(thread, INFINITE));
	TEST_CHECK(GetExitCodeThread(thread, &exitCode));
	TEST_CHECK_EQ(0, exitCode);
	CloseHandle(thread);
	return 0;
}
