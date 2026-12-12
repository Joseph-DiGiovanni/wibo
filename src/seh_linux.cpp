// Structured exception dispatch for hardware faults in guest code (x86_64 Linux).
//
// A fault in 32-bit guest code arrives as a Linux signal. As Windows' KiUserExceptionDispatcher does, the
// exception record and context are placed on the guest stack and the handlers of the guest's SEH chain
// (TEB->Tib.ExceptionList) are called in turn, then the filter set with SetUnhandledExceptionFilter. A
// handler or filter that continues execution resumes the guest with the (possibly changed) context; one
// that does not return (an __except block, or a C runtime signal handler that exits) ends the dispatch.
// An exception nothing takes ends the process with the exception code as its exit status, as on Windows.

#include "common.h"
#include "entry.h"
#include "entry_trampolines.h"
#include "kernel32/errhandlingapi.h"

#include <csignal>
#include <cstring>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__x86_64__) && defined(__linux__)

namespace {

constexpr DWORD kExceptionContinueExecution = 0;
constexpr DWORD kStatusAccessViolation = 0xC0000005;
constexpr DWORD kStatusIllegalInstruction = 0xC000001D;
constexpr DWORD kStatusIntegerDivideByZero = 0xC0000094;
constexpr DWORD kStatusIntegerOverflow = 0xC0000095;
constexpr DWORD kStatusFloatInvalidOperation = 0xC0000090;
constexpr DWORD kContextI386Full = 0x00010007; // CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS
constexpr GUEST_PTR kEndOfChain = 0xFFFFFFFF;
constexpr size_t kAltStackSize = 256 * 1024;

struct GuestExceptionRecord {
	DWORD ExceptionCode;
	DWORD ExceptionFlags;
	GUEST_PTR ExceptionRecord;
	GUEST_PTR ExceptionAddress;
	DWORD NumberParameters;
	DWORD ExceptionInformation[15];
};
static_assert(sizeof(GuestExceptionRecord) == 0x50);

struct GuestFloatingSaveArea {
	DWORD ControlWord;
	DWORD StatusWord;
	DWORD TagWord;
	DWORD ErrorOffset;
	DWORD ErrorSelector;
	DWORD DataOffset;
	DWORD DataSelector;
	BYTE RegisterArea[80];
	DWORD Cr0NpxState;
};

struct GuestContext {
	DWORD ContextFlags;
	DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
	GuestFloatingSaveArea FloatSave;
	DWORD SegGs, SegFs, SegEs, SegDs;
	DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
	DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
	BYTE ExtendedRegisters[512];
};
static_assert(sizeof(GuestContext) == 0x2cc);

struct GuestRegistration {
	GUEST_PTR Next;
	GUEST_PTR Handler;
};

struct GuestExceptionPointers {
	GUEST_PTR ExceptionRecord;
	GUEST_PTR ContextRecord;
};

DWORD exceptionCode(int sig, int code) {
	switch (sig) {
	case SIGILL:
		return kStatusIllegalInstruction;
	case SIGFPE:
		if (code == FPE_INTDIV)
			return kStatusIntegerDivideByZero;
		if (code == FPE_INTOVF)
			return kStatusIntegerOverflow;
		return kStatusFloatInvalidOperation;
	default:
		return kStatusAccessViolation;
	}
}

void contextFromSignal(GuestContext *ctx, const greg_t *g, const TEB *teb) {
	ctx->ContextFlags = kContextI386Full;
	ctx->Edi = static_cast<DWORD>(g[REG_RDI]);
	ctx->Esi = static_cast<DWORD>(g[REG_RSI]);
	ctx->Ebx = static_cast<DWORD>(g[REG_RBX]);
	ctx->Edx = static_cast<DWORD>(g[REG_RDX]);
	ctx->Ecx = static_cast<DWORD>(g[REG_RCX]);
	ctx->Eax = static_cast<DWORD>(g[REG_RAX]);
	ctx->Ebp = static_cast<DWORD>(g[REG_RBP]);
	ctx->Eip = static_cast<DWORD>(g[REG_RIP]);
	ctx->Esp = static_cast<DWORD>(g[REG_RSP]);
	ctx->EFlags = static_cast<DWORD>(g[REG_EFL]);
	ctx->SegCs = teb->CodeSelector;
	ctx->SegDs = ctx->SegEs = ctx->SegSs = teb->DataSelector;
	ctx->SegFs = teb->CurrentFsSelector;
}

void contextToSignal(const GuestContext *ctx, greg_t *g) {
	g[REG_RDI] = ctx->Edi;
	g[REG_RSI] = ctx->Esi;
	g[REG_RBX] = ctx->Ebx;
	g[REG_RDX] = ctx->Edx;
	g[REG_RCX] = ctx->Ecx;
	g[REG_RAX] = ctx->Eax;
	g[REG_RBP] = ctx->Ebp;
	g[REG_RIP] = ctx->Eip;
	g[REG_RSP] = ctx->Esp;
	g[REG_EFL] = ctx->EFlags;
}

void restoreDefault(int sig) {
	struct sigaction sa = {};
	sa.sa_handler = SIG_DFL;
	sigemptyset(&sa.sa_mask);
	sigaction(sig, &sa, nullptr);
}

} // namespace

extern "C" void wiboGuestFaultEntry(int sig, siginfo_t *info, void *uc);

// Called by wiboGuestFaultEntry with the host FS base restored. Returns nonzero to resume the guest.
extern "C" int wiboHandleGuestFault(int sig, siginfo_t *info, void *ucv, TEB *teb) {
	auto *uc = static_cast<ucontext_t *>(ucv);
	greg_t *g = uc->uc_mcontext.gregs;

	DWORD esp = static_cast<DWORD>(g[REG_RSP]);
	esp = (esp - sizeof(GuestContext)) & ~3u;
	auto *ctx = fromGuestPtr<GuestContext>(esp);
	esp = (esp - sizeof(GuestExceptionRecord)) & ~3u;
	auto *rec = fromGuestPtr<GuestExceptionRecord>(esp);
	esp = (esp - sizeof(GuestExceptionPointers)) & ~3u;
	auto *pointers = fromGuestPtr<GuestExceptionPointers>(esp);
	esp &= ~15u;

	std::memset(ctx, 0, sizeof(*ctx));
	contextFromSignal(ctx, g, teb);
	std::memset(rec, 0, sizeof(*rec));
	rec->ExceptionCode = exceptionCode(sig, info->si_code);
	rec->ExceptionAddress = ctx->Eip;
	if (rec->ExceptionCode == kStatusAccessViolation) {
		rec->NumberParameters = 2;
		rec->ExceptionInformation[0] = (g[REG_ERR] & 2) ? 1 : 0;
		rec->ExceptionInformation[1] = static_cast<DWORD>(reinterpret_cast<uintptr_t>(info->si_addr));
	}
	pointers->ExceptionRecord = toGuestPtr(rec);
	pointers->ContextRecord = toGuestPtr(ctx);
	DEBUG_LOG("Guest exception 0x%x at 0x%x (signal %d, address %p)\n", rec->ExceptionCode, ctx->Eip, sig,
			  info->si_addr);

	void *savedStack = teb->CurrentStackPointer;
	teb->CurrentStackPointer = fromGuestPtr(esp);
	GUEST_PTR frame = teb->Tib.ExceptionList;
	while (frame != GUEST_NULL && frame != kEndOfChain) {
		auto *registration = fromGuestPtr<GuestRegistration>(frame);
		auto handler = reinterpret_cast<PEXCEPTION_ROUTINE>(static_cast<uintptr_t>(registration->Handler));
		DWORD disposition = call_PEXCEPTION_ROUTINE(handler, toGuestPtr(rec), frame, toGuestPtr(ctx), 0);
		DEBUG_LOG("SEH handler 0x%x returned %u\n", registration->Handler, disposition);
		if (disposition == kExceptionContinueExecution) {
			teb->CurrentStackPointer = savedStack;
			contextToSignal(ctx, g);
			return 1;
		}
		frame = registration->Next;
	}

	if (auto filter = reinterpret_cast<PTOP_LEVEL_EXCEPTION_FILTER>(kernel32::topLevelExceptionFilter())) {
		LONG result = call_PTOP_LEVEL_EXCEPTION_FILTER(filter, toGuestPtr(pointers));
		DEBUG_LOG("Unhandled exception filter %p returned %d\n", filter, result);
		if (result == EXCEPTION_CONTINUE_EXECUTION) {
			teb->CurrentStackPointer = savedStack;
			contextToSignal(ctx, g);
			return 1;
		}
	}

	DEBUG_LOG("Unhandled exception 0x%x: exiting\n", rec->ExceptionCode);
	_exit(static_cast<int>(rec->ExceptionCode));
}

// Called by wiboGuestFaultEntry for a fault in host code: die of the signal as without a handler.
extern "C" void wiboHandleHostFault(int sig) { restoreDefault(sig); }

namespace wibo {

void installGuestFaultHandlers() {
	stack_t ss = {};
	ss.ss_sp = mmap(nullptr, kAltStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ss.ss_sp == MAP_FAILED)
		return;
	ss.ss_size = kAltStackSize;
	if (sigaltstack(&ss, nullptr) != 0)
		return;

	static bool installed = false;
	if (installed)
		return;
	installed = true;
	struct sigaction sa = {};
	sa.sa_sigaction = wiboGuestFaultEntry;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
	sigemptyset(&sa.sa_mask);
	for (int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE})
		sigaction(sig, &sa, nullptr);
}

} // namespace wibo

#else

namespace wibo {

void installGuestFaultHandlers() {}

} // namespace wibo

#endif
