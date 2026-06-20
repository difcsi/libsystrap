/*
 * trap.c
 *
 * This is the mechanism that reads the code to be run, and replaces
 * system call instructions with traps to gain control of the execution
 * flow.
 */

/* Basic idea:
 * - write-protect all executable pages
 *     -- using /proc/self/maps to enumerate them?
 *	YES, but must read using raw syscalls.
 *
 * - makes them writable, breakpoint any syscall instrs
 * - ... and then makes them unwritable again
 *
 * PROBLEM: vdso and vsyscall pages probably can't be write-protected
 * -- can we just override them? HMM.
 *
 */

#define _GNU_SOURCE
#include "raw-syscalls-impl.h"
/* Don't use C library calls from this code! We run before the
 * C library is initialised. Also, the definitions in asm/ conflict
 * with some libc headers, particularly typedefs related to signal
 * handling. We use inline assembly to make the few system calls
 * that we need. */
#include <sys/mman.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#ifdef __linux__
#include <alloca.h>
#endif
#ifdef __FreeBSD__
#include <stdlib.h>
#include <fcntl.h>
#endif
#include <err.h>
#include <link.h>
#include <assert.h>
#include <relf.h>
#include <vas.h>
#include <librunt.h>
#include <dso-meta.h>
#include "systrap_private.h"
#include "do-syscall.h"

/* For clients building a standalone executable and wanting a simple test case,
 * we allow them to set a test trap. */
void *__libsystrap_ignore_ud2_addr;

/* ------------------------------------------------------------------
 * Trap-site registry and SIGILL handler chaining.
 *
 * We replace syscall instructions with ud2 to trap them. But other code in
 * the process may legitimately use ud2 for its own purposes -- notably
 * Alaska's GC-style safepoints, which patch ud2 into poll points and install
 * their own SIGILL handler. To coexist, we record every site WE replaced; on
 * SIGILL, only faults at a recorded site are treated as our syscall traps. Any
 * other ud2 (or non-ud2 SIGILL) is forwarded to the client handler registered
 * via __systrap_set_sigill_handler().
 *
 * The registry is an open-addressing hash set in a fixed-size mmap'd region,
 * so lookups (on the hot syscall-trap path) are O(1) and the reads are
 * async-signal-safe: no locking, no allocation. Entries are never removed.
 * ------------------------------------------------------------------ */
#define TRAP_SITES_CAPACITY (1u << 17) /* 131072 slots; real syscall sites are far fewer */
static uintptr_t *trap_sites; /* mmap'd; TRAP_SITES_CAPACITY entries, 0 == empty */
static unsigned long trap_sites_count;

void (*__systrap_chained_sigill_handler)(int, void *, void *)
	__attribute__((visibility("hidden")));

static inline unsigned long trap_site_slot(uintptr_t a)
{
	/* Fibonacci hashing of the address (shifted past the always-zero low bit). */
	return (unsigned long) (((a >> 1) * 0x9E3779B97F4A7C15ull)
		>> (64 - 17)) & (TRAP_SITES_CAPACITY - 1);
}

void __systrap_record_trap_site(uintptr_t addr)
{
	if (!addr) return;
	if (!trap_sites)
	{
		void *m = raw_mmap(NULL, TRAP_SITES_CAPACITY * sizeof (uintptr_t),
			PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
		if (MMAP_RETURN_IS_ERROR(m)) abort();
		trap_sites = (uintptr_t *) m;
	}
	unsigned long i = trap_site_slot(addr);
	while (trap_sites[i] != 0)
	{
		if (trap_sites[i] == addr) return; /* already present */
		i = (i + 1) & (TRAP_SITES_CAPACITY - 1);
	}
	trap_sites[i] = addr;
	++trap_sites_count;
	/* If we ever approach capacity the O(1) assumption breaks; that would be a
	 * bug (far more syscall sites than expected). */
	assert(trap_sites_count < (TRAP_SITES_CAPACITY / 4) * 3);
}

_Bool __systrap_is_trap_site(uintptr_t addr)
{
	if (!trap_sites || !addr) return 0;
	unsigned long i = trap_site_slot(addr);
	while (trap_sites[i] != 0)
	{
		if (trap_sites[i] == addr) return 1;
		i = (i + 1) & (TRAP_SITES_CAPACITY - 1);
	}
	return 0;
}

void __systrap_set_sigill_handler(void (*handler)(int, void *, void *))
{
	__systrap_chained_sigill_handler = handler;
}
void (*__systrap_get_sigill_handler(void))(int, void *, void *)
{
	return __systrap_chained_sigill_handler;
}

static int sleep_for_seconds;
static int stop_self;
static int self_pid;

extern int etext;

unsigned long read_hex_num(const char **p_c, const char *end) __attribute__((visibility("hidden")));
unsigned long read_hex_num(const char **p_c, const char *end)
{
	unsigned long cur = 0;
	while ((*p_c != end && (**p_c >= '0' && **p_c <= '9'))
			|| (**p_c >= 'a' && **p_c <= 'f'))
	{
		cur <<= 4;
		cur += ((**p_c >= '0' && **p_c <= '9') ? **p_c - '0'
				 : 10 + **p_c - 'a');
		++(*p_c);
	}
	return cur;
}

void replace_instruction_with(unsigned char *pos, unsigned len,
		unsigned char const *replacement, unsigned replacement_len)
{
	assert(len >= replacement_len);
	unsigned char *begin = pos;
	unsigned char *end = pos + len;
	while (pos != end)
	{
		assert(end - pos > 0);
		if (pos - begin >= replacement_len) *pos++ = 0x90 /* nop */;
		else
		{
			unsigned char repl = replacement[pos - begin];
			*pos++ = repl;
		}
	}
}

void replace_syscall_with_ud2(unsigned char *pos, unsigned len)
{
	assert(len >= 2);
	unsigned char replacement[] = { (unsigned char) 0x0f, (unsigned char) 0x0b }; // ud2
	debug_printf(1, "Replacing syscall at %p with trap\n", pos);
#ifdef __i386__
	if (is_sysenter_instr(pos, pos + len) &&
			(uintptr_t) pos >= (uintptr_t) fake_sysinfo &&
			(uintptr_t) pos <  (uintptr_t) fake_sysinfo + KERNEL_VSYSCALL_MAX_SIZE)
	{
		sysinfo_sysenter_offset = (uintptr_t) pos - (uintptr_t) fake_sysinfo;
		/* We're instrumenting the sysenter position in the *fake* ld.so.
		 * Remember its offset. */
		unsigned char *forward_pos = pos;
		while (!is_int80_instr(forward_pos, forward_pos + 2)
			&& forward_pos <= (unsigned char *) fake_sysinfo + KERNEL_VSYSCALL_MAX_SIZE - 2)
		{ ++forward_pos; }
		if (forward_pos <= (unsigned char *) fake_sysinfo + KERNEL_VSYSCALL_MAX_SIZE - 2)
		{
			assert(is_int80_instr(forward_pos, forward_pos + 2));
			sysinfo_int80_offset = (uintptr_t) forward_pos - (uintptr_t) fake_sysinfo;
		}
	}
#endif
	/* Record this site BEFORE writing the ud2, so that by the time any thread
	 * can fault here, the SIGILL handler will recognise it as ours. */
	__systrap_record_trap_site((uintptr_t) pos);
	replace_instruction_with(pos, len, replacement, sizeof replacement);
}

void walk_instructions(unsigned char *pos, unsigned char *end,
	void (*cb)(unsigned char *pos, unsigned len, void *arg), void *arg)
{
	unsigned char *cur = pos;
	while (cur < end)
	{
		/* FIXME: if our mapping includes some non-instructions, 
		 * and these accidentally decode into multi-byte instructions,
		 * we might get misaligned here. We *will* catch this when
		 * we do the paranoid second scan, but it would be better not
		 * to rely on this. */
		unsigned len = instr_len(cur, end);
		cb(cur, len, arg);
		cur += (len ? len : 1);
	}
}

int set_default_trap(unsigned char *pos, unsigned len, void *arg_ignored)
{
	replace_syscall_with_ud2(pos, len);
	return 0;
}
struct set_trap_closure
{
	set_trap_fn_t *set_trap;
	void *set_trap_arg;
};

static void maybe_set_trap_cb(unsigned char *pos, unsigned len, void *set_trap_closure_as_void)
{
	struct set_trap_closure *s = set_trap_closure_as_void;
	if (is_syscall_instr(pos, pos + len))
	{
		s->set_trap(pos, len, s->set_trap_arg);
	}
}

void trap_one_instruction_range(unsigned char *begin_instr_pos, unsigned char *end_instr_pos,
	_Bool is_writable, _Bool is_readable, _Bool preserve_exec, set_trap_fn_t *set_trap, void *set_trap_arg)
{
	const void *begin_page = ROUND_DOWN_PTR_TO_PAGE((const void *) begin_instr_pos);
	const void *end_page = ROUND_UP_PTR_TO_PAGE((const void *) end_instr_pos);
	if (!is_writable)
	{
		int ret = raw_mprotect(begin_page, end_page - begin_page,
			PROT_READ | PROT_WRITE | (preserve_exec ? PROT_EXEC : 0));

		/* If we failed, it might be on the vdso page or similar. However,
		 * as of at least Linux 5.15, possibly earlier, it does seem to be
		 * possible to make the vdso pages writable. */
		assert(ret == 0 || (intptr_t) begin_page < 0); // XXX: this "< 0" check is sysdep
		if (ret != 0 && (intptr_t) begin_page < 0)
		{
			debug_printf(1, "Couldn't rewrite nor protect mapping (vdso?) at %p\n", begin_page);
			return;
		}
	}
	/* What to do about byte sequences that look like syscalls
	 * but are "in the middle" of instructions?
	 * How do we know where to *start* parsing an instruction stream?
	 *
	 * For now, we
	 * - start parsing at the beginning only
	 * - do fixups
	 * - then do another pass where we detect remaining syscall-instruction-alikes
	 * - ... and warn if we see any
	 *
	 * What about ud2-alikes that don't correspond to replaced instructions?
	 * No problem: we just need to remember which sites we replaced.
	 * If we hit a ud2 that's not at such a site, we just do ud2.
	 * FIXME: implement this.
	 */
	// char debug_buf[line_end_pos - line_begin_pos + 1];
	// strncpy(debug_buf, line_begin_pos, line_end_pos - line_begin_pos);
	// debug_buf[sizeof debug_buf - 1] = '\0';
	// // assert that line_end_pos
	debug_printf(1, "Scanning for syscall instructions within %p-%p (%s)\n",
		begin_instr_pos, end_instr_pos, /*debug_buf */ "FIXME: reinstate debug printout");
	/* If our range contains a signal restorer, it will do a sigreturn.
	 * We don't want to trap this.
	 * So we need to figure out where the libc's restorer is, and skip over it.
	 * We leave this mostly as the client's business. Instead we allow the client
	 * to define a __systrap_skip_ranges[]. */
	struct set_trap_closure clos = { .set_trap = set_trap, .set_trap_arg = set_trap_arg };
	walk_instructions(begin_instr_pos, end_instr_pos, maybe_set_trap_cb, &clos);
	/* Now the paranoid second scan: check for in-betweens. */
	unsigned char *instr_pos = (unsigned char *) begin_page; // start from the real beginning
	while (instr_pos != end_page)
	{
		if (is_syscall_instr(instr_pos, end_instr_pos))
		{
			debug_printf(1, "Warning: after instrumentation, bytes at %p "
				"could make a syscall on violation of control flow integrity\n",
				instr_pos);
		}
		++instr_pos;
	}

	// restore original perms
	if (!is_writable)
	{
		int ret = raw_mprotect(begin_page, end_page - begin_page,
			(is_readable ? PROT_READ : 0)
		|                  PROT_EXEC
		);
		assert(ret == 0);
	}
}

_Bool addr_is_in_ld_so(const void *pos)
{
	extern void *__tls_get_addr(); // in ld.so
	static struct link_map *ld_so_link_map;
	if (!ld_so_link_map)
	{
		ld_so_link_map = get_highest_loaded_object_below(__tls_get_addr);
	}
	debug_printf(1, "_r_debug is at %p\n", &_r_debug);
	debug_printf(1, "We think ld.so's link map is at %p, base %p, filename %s\n",
		ld_so_link_map,
		ld_so_link_map ? (void*) ld_so_link_map->l_addr : (void*) -1,
		ld_so_link_map ? ld_so_link_map->l_name : "(no link map)");

	struct link_map *range_link_map = get_highest_loaded_object_below(pos);
	return (ld_so_link_map && range_link_map &&
		ld_so_link_map == range_link_map);
}

void trap_one_executable_region_given_shdrs(unsigned char *begin,
	unsigned char *end, const char *filename,
	_Bool is_writable, _Bool is_readable, _Bool preserve_exec,
	ElfW(Shdr) *shdrs, unsigned nshdr, ElfW(Addr) laddr,
	set_trap_fn_t *set_trap, void *set_trap_arg)
{
	assert(end >= begin);
	// it's executable; scan for syscall instructions
	unsigned char *begin_instr_pos;
	unsigned char *end_instr_pos;
	/* An executable mapping might include some non-instructions
	 * that will cause our instruction walker to get misaligned.
	 * Instead, we would like to walk the *sections* individually,
	 * then re-traverse the whole thing. So we mmap the section
	 * header table. PROBLEM: we can't re-open a file that is
	 * guaranteed to be the same. */
	const void *first_section_start = NULL;
	const void *last_section_end = (void*)-1;
	if (shdrs)
	{
		uintptr_t ret = find_section_boundary((uintptr_t) begin - laddr, SHF_EXECINSTR, 0,
			shdrs, nshdr, NULL);
		if (ret && ret != (uintptr_t)-1) first_section_start = (const void *) laddr + ret;
		else debug_printf(5, "in executable mapping %p-%p, could not get last section boundary\n",
			begin, end);
		ret = find_section_boundary((uintptr_t) end - laddr, SHF_EXECINSTR, 1,
			shdrs, nshdr, NULL);
		if (ret && ret != (uintptr_t) -1) last_section_end = (const void *) laddr + ret;
		else debug_printf(5, "in executable mapping %p-%p, could not get first section boundary\n",
			begin, end);
	}

	/* These might return respectively (void*)-1 and (void*)0, to signify
	 * "no instructions in that range, according to section headers".
	 * The section headers are pretty reliable, so we choose not to
	 * conservatively include this region. Instead we'll silently iterate
	 * over zero instructions. This "no instructions found" usually happens
	 * for ld.so whose text segment has been remapped RW and written to by
	 * the ld.so bootstrap phase. This means it gets split into two /proc
	 * lines, only one of which contains any instructions, so we hit the
	 * "no instructions" case for the second one. Note that we will do a
	 * "paranoid scan" anyway. */

	if (first_section_start && (unsigned char *) first_section_start <= end)
	{
		begin_instr_pos = (unsigned char *) first_section_start;
	}
	else
	{
		debug_printf(1, "in executable mapping %p-%p, could not use shdrs"
				" to locate first instruction after %p (file %s, first section %p)\n",
			begin, end, begin, filename, first_section_start);
		begin_instr_pos = (unsigned char *) end;
	}

	if (last_section_end && last_section_end != (void*) -1
			&& (unsigned char *) last_section_end >= begin)
	{
		debug_printf(1, "in executable mapping %p-%p, we think the last section ends at %p\n",
			begin, end, last_section_end);
		end_instr_pos = (unsigned char *) last_section_end;
	}
	else
	{
		debug_printf(1, "in executable mapping %p-%p, could not use shdrs"
				" to locate previous instruction before %p (file %s, last section %p)\n",
			begin, end, end, filename, last_section_end);
		end_instr_pos = (unsigned char *) begin;
	}
	
	if ((unsigned char *) end_instr_pos > (unsigned char *) begin_instr_pos)
	{
		if (is_writable && 0 == strcmp(filename, "[stack]")) // FIXME: sysdep
		{
			/* We've found an executable stack region. These are generally 
			 * bad for security. HACK: let's try just de-executabling it. */
			debug_printf(0, "removing execute permission from stack region %p-%p", begin, end);
			int ret = raw_mprotect(begin, (char*) end - (char*) begin, 
				PROT_READ | PROT_WRITE);
			if (ret != 0) debug_printf(0, "failed to remove execute permission from stack region %p-%p", begin, end);
		}
		else
		{
			trap_one_instruction_range(begin_instr_pos, end_instr_pos, is_writable, is_readable,
				preserve_exec, set_trap, set_trap_arg);
		}
	}
}
void trap_one_executable_region(unsigned char *begin, unsigned char *end, const char *filename,
	_Bool is_writable, _Bool is_readable, _Bool preserve_exec,
	set_trap_fn_t *set_trap, void *set_trap_arg)
{
	// Q: why was this apparently not necessary previously?
	// A. it was handled by a failure to mprotect()-to-writable, but that
	// failure can no longer be relied on (kernel changes)
	if (0 == strncmp(filename, "[vdso", 5))
	{
		return;
	}
	struct file_metadata *fm = __runt_files_metadata_by_addr(begin);
	trap_one_executable_region_given_shdrs(begin, end, filename, is_writable,
		is_readable, preserve_exec,
		fm ? fm->shdrs : NULL, fm ? fm->ehdr->e_shnum : 0, fm ? fm->l->l_addr : 0,
		set_trap, set_trap_arg);
}

void handle_sigill(int n) __attribute__((visibility("hidden")));
struct FILE;
int systrap_debug_level __attribute__((visibility("hidden"))) = 0;

/* We initialize our error-reporting stuff, but don't actually 
 * set up any traps. That's left to the client. */
static void __attribute__((constructor)) startup(void)
{
	char *debug_level_str = getenv("TRAP_SYSCALLS_DEBUG");
	char *sleep_for_seconds_str = getenv("TRAP_SYSCALLS_SLEEP_FOR_SECONDS");
	char *stop_self_str = getenv("TRAP_SYSCALLS_STOP_SELF");
	stop_self = (stop_self_str != NULL);
	struct __asm_timespec one_second = { /* seconds */ 1, /* nanoseconds */ 0 };
	if (debug_level_str) systrap_debug_level = atoi(debug_level_str);
	if (sleep_for_seconds_str) sleep_for_seconds = atoi(sleep_for_seconds_str);
	debug_printf(1, "Debug level is %s=%d.\n", debug_level_str, systrap_debug_level);
	if (stop_self) {
		self_pid = raw_getpid();
		debug_printf(1, "TRAP_SYSCALLS_STOP_SELF is set, sending SIGSTOP to self (pid %d)\n", self_pid);
		raw_kill(self_pid, SIGSTOP);
	}
	debug_printf(1, "TRAP_SYSCALLS_SLEEP_FOR_SECONDS is %s, pausing for %d seconds", sleep_for_seconds_str, sleep_for_seconds);
	for (int i = 0; i < sleep_for_seconds; i++) {
		raw_nanosleep(&one_second, NULL);
		debug_printf(1, ".");
	}
	debug_printf(1, "\n");
}

void __libsystrap_force_init(void)
{
	startup();
}

void clone3_emulated_replacement(struct generic_syscall *s, post_handler *post)
{
	struct clone_args *cl_args = (struct clone_args *) s->args[0];
	size_t size = s->args[1];
	/* Build a vanilla clone generic_syscall and let it handle the rest.
	 * All the hairy stuff is in do-syscall.h. */
	struct generic_syscall gs = MKGS5(SYS_clone,
		/* flags */ cl_args->flags | (cl_args->exit_signal & 0xff),
		/* stack */ (long long) (cl_args->stack ? ((char*)(uintptr_t)cl_args->stack + cl_args->stack_size) : NULL),
		/* parent_tid */ (pid_t *)(uintptr_t) cl_args->parent_tid,
#if defined(__x86_64__)
		/* child_tid */ (pid_t *)cl_args->child_tid,
		/* tls */ cl_args->tls
#elif defined(__i386__) /* last two arguments are reversed on this arch */
		/* tls */ cl_args->tls,
		/* child_tid */ (pid_t *)(uintptr_t) cl_args->child_tid
#else
#error "Unrecognised architecture -- check raw clone() signature on this platform."
#endif
		);
	gs.saved_context = s->saved_context;
	do_generic_syscall_and_fixup(&gs); // does post-handling and sets return value in fixed-up context
}

void install_sigill_handler(void)
{
	/* Install our SIGILL (was SIGTRAP, but that interferes with gdb) handler.
	 * Linux seems to require us to provide a restorer; the code is in restore_rt. */
#ifndef SA_RESTORER
#error "NO SA_RESTORER defined; are you including the asm signal.h as you should be?"
#endif
#ifndef SA_NODEFER
/* On i386, asm/signal.h does not define SA_NODEFER so we do it ourselves. */
#ifdef __i386__
#define SA_NODEFER 0x40000000u
#warning "Working around lack of SA_NODEFER in i386 asm/signal.h"
#else
#error "NO SA_NODEFER defined; are you including the asm signal.h as you should be?"
#endif
#endif

/* Which restorer routine do we need? */
#if defined(__i386__)
#define sigill_restorer __restore
#elif defined(__x86_64__)
#define sigill_restorer __restore_rt
#else
#error "Unsupported architecture."
#endif
	// remember we are kernel-level asm sigaction, so no sigset_t
	struct __asm_sigaction action = {
		  .sa_handler = &handle_sigill
		, .sa_flags = SA_RESTORER | SA_NODEFER
		//, .sa_mask = ((__asm_sigset_t) -1) & ~(1ul<<(SIGILL-1))
		#ifndef __FreeBSD__
		, .sa_restorer = sigill_restorer
		#endif
	};
	struct __asm_sigaction oldaction;
	int ret =
/* FIXME: clean this up */
#ifdef __x86_64__
	raw_rt_sigaction
#else
	raw_sigaction
#endif
	(SIGILL, &action, &oldaction);
	if (ret != 0) abort();
	return;
}

/* Protect our SIGILL handler against a trapped rt_sigaction(SIGILL, ...).
 *
 * systrap relies on SIGILL always being caught by handle_sigill: every syscall
 * is a ud2, and an un-handled ud2 is fatal. So if anything installs a different
 * SIGILL disposition we would stop being able to emulate syscalls. The motivating
 * case is fork+exec: glibc's posix_spawn (used by system()) resets every CAUGHT
 * signal to SIG_DFL in the child before execve. The child's rt_sigaction(SIGILL,
 * {SIG_DFL}) is itself a trapped ud2 we still handle, but performing it removes
 * our handler, so the next trapped syscall kills the child with SIGILL -- before
 * it can exec. (bare fork()+exec() works, because fork() does not reset handlers.)
 *
 * Here we neutralise such a request: we keep OUR handler installed in the kernel
 * and, if the caller asked for a real handler, stash it as the chained handler so
 * genuine (non-trap-site) SIGILLs still reach it (see handle_sigill). This relies
 * on the generic emulation path reading arguments from gsp->args[] (see
 * do_syscallN in do-syscall.h), so rewriting gsp->args[1] takes effect.
 *
 * Placed after install_sigill_handler so the sigill_restorer macro (and SA_NODEFER
 * fallback) defined there are in scope. install_sigill_handler's own rt_sigaction
 * goes via raw_rt_sigaction inside this DSO, whose syscalls are never trapped, so
 * it is not affected by this. */
#ifndef SYS_rt_sigaction
#ifdef __NR_rt_sigaction
#define SYS_rt_sigaction __NR_rt_sigaction
#else
#define SYS_rt_sigaction 13 /* x86-64 */
#endif
#endif
void __systrap_protect_sigill_sigaction(struct generic_syscall *gsp)
{
	if (gsp->syscall_number != SYS_rt_sigaction) return;
	if ((int) gsp->args[0] != SIGILL) return;
	const unsigned long *act = (const unsigned long *) gsp->args[1];
	if (!act) return; /* query-only (act == NULL): nothing to protect */

	/* kernel struct sigaction: handler@word0, flags@1, restorer@2, mask@3
	 * (the layout liballocs's __systrap_pre_handling also assumes). */
	void *requested = (void *) act[0];
	if (requested != (void *) 0 /*SIG_DFL*/ && requested != (void *) 1 /*SIG_IGN*/)
	{
		/* A real client SIGILL handler: keep ours in front and chain to theirs.
		 * Leave the chained handler unchanged for SIG_DFL/SIG_IGN, so a
		 * posix_spawn child's reset does not clobber a parent's chained handler
		 * through shared (CLONE_VM) memory. */
		__systrap_chained_sigill_handler = (void (*)(int, void *, void *)) requested;
	}

	/* Rewrite the action so the kernel re-installs OUR handler, exactly as
	 * install_sigill_handler does. */
	static __thread unsigned long buf[8]; /* >= 32-byte kernel sigaction */
	buf[0] = (unsigned long) &handle_sigill;
	buf[1] = (unsigned long) (SA_RESTORER | SA_NODEFER);
	buf[2] = (unsigned long) sigill_restorer;
	buf[3] = act[3] & ~(1UL << (SIGILL - 1)); /* never let SIGILL be blocked */
	gsp->args[1] = (long) buf;
}

/* Keep our SIGILL handler installed across a clone/clone3 that asks the kernel to
 * reset signal handlers in the child.
 *
 * Modern glibc posix_spawn() (used by system()) clones the child with
 * CLONE_CLEAR_SIGHAND: the kernel atomically resets every signal handler to
 * SIG_DFL in the child at clone time -- before the child runs any code. That
 * wipes our SIGILL handler, so the child's first trapped syscall (a ud2) is a
 * fatal SIGILL with no handler. (This is why posix_spawn dies under systrap while
 * a plain fork()+exec() works: fork does not clear sighand.) We cannot intercept
 * it via rt_sigaction because the kernel does it as part of the clone itself.
 *
 * Strip CLONE_CLEAR_SIGHAND so the child inherits our handler instead. The child
 * is about to execve (which resets handlers via the new image anyway) or, for
 * posix_spawn, resets them itself in user code -- which
 * __systrap_protect_sigill_sigaction then guards. Rewrites gsp->args in place
 * (clone: flags is arg0; clone3: flags lives in the clone_args struct, which we
 * copy and redirect). */
#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND 0x100000000ULL
#endif
#ifndef SYS_clone
#ifdef __NR_clone
#define SYS_clone __NR_clone
#else
#define SYS_clone 56 /* x86-64 */
#endif
#endif
#ifndef SYS_clone3
#ifdef __NR_clone3
#define SYS_clone3 __NR_clone3
#else
#define SYS_clone3 435 /* x86-64 */
#endif
#endif
void __systrap_protect_clone_sighand(struct generic_syscall *gsp)
{
	if (gsp->syscall_number == SYS_clone)
	{
		gsp->args[0] &= ~(long) CLONE_CLEAR_SIGHAND; /* clone: flags is arg0 */
	}
	else if (gsp->syscall_number == SYS_clone3)
	{
		struct clone_args *ca = (struct clone_args *) gsp->args[0];
		if (ca && (ca->flags & CLONE_CLEAR_SIGHAND))
		{
			static __thread struct clone_args copy;
			copy = *ca;
			copy.flags &= ~(unsigned long long) CLONE_CLEAR_SIGHAND;
			gsp->args[0] = (long) &copy;
		}
	}
}

