# winDroid Contributor & AI Agent Contract (`AGENTS.md`)

Welcome to **winDroid**! This repository is intentionally designed to make adding NT syscalls, subsystem primitives, and test cases clean, modular, and verifiable.

## 1. Strict Clean-Room Rules (Non-Negotiable)

- **ZERO proprietary binaries or leaked source code.** Never commit Windows `.exe`, `.dll`, `.sys`, `.wim`, registry hive files, or copied/decompiled Microsoft source code.
- Reference only public documentation, clean-room ABI specifications, and permissively documented public NT structures (e.g., System Informer `phnt` public headers, official ARM Architecture Reference Manual).

## 2. AI-Assisted Contribution Policy

We welcome AI-assisted development **strictly under human accountability**:
- You must **understand, verify, and be able to defend** every line of code in your PR.
- **No unverified AI slop**: Every PR that adds or modifies a syscall **must** include an end-to-end test in `tests/` that exercises the real ARM64 `svc #<SSN>` path and passes `./tests/run_tests.sh`.
- Keep PR descriptions short, concrete, and backed by test output (no multi-paragraph LLM fluff).

## 3. Architectural Invariants

1. **`x18` is Sacred**: All `ntkernel` C++ code MUST compile with `-ffixed-x18` (and `-fno-sanitize=shadow-call-stack` on Clang). Guest `x18` always holds the Windows `TEB*`. Never clobber `ucontext_t->uc_mcontext.regs[18]` in trap handlers.
2. **Never Hardcode Build-Only SSNs**: Always register handlers by canonical `Nt*` name via `REGISTER_NT_SYSCALL(NtFoo, <default_ssn>, sys_NtFoo)` so dynamic `ntdll.dll` export resolution overrides the SSN automatically across Windows builds.
3. **ARM64 Syscall ABI**:
   - Args `0..7` live in `x0..x7`; args `8+` live on guest stack at `[tf.sp + (i - 8) * 8]`. Always use `arg_at(tf, idx)`.
   - Return `NTSTATUS` from your handler; the dispatcher writes it back to `x0`.
4. **No Stubbing Away Bugs Silently**: If an info class or flag is unimplemented, return the proper `NTSTATUS` (`STATUS_INVALID_INFO_CLASS`, `STATUS_NOT_IMPLEMENTED`) and log a clear one-line diagnostic rather than fabricating silent garbage.

## 4. How to Add a New NT Syscall

1. Pick the matching subsystem file under `src/syscalls/` (`nt_process.cpp`, `nt_vm.cpp`, `nt_file.cpp`, `nt_sync.cpp`, `nt_system.cpp`, or add a new file + linker anchor in `src/kernel/syscall_dispatch.cpp` and `CMakeLists.txt`).
2. Implement `static NTSTATUS sys_NtYourSyscall(TrapFrame& tf)`.
3. Register it with `REGISTER_NT_SYSCALL(NtYourSyscall, 0xXXXX, sys_NtYourSyscall);`.
4. Add a verification check in `tests/` and confirm both builds and tests pass:
   ```bash
   ./scripts/build_arm64.sh linux-gnu
   ./scripts/build_arm64.sh android
   ./tests/guest_native_hello/build.sh
   ./tests/run_tests.sh
   ```
