#define _GNU_SOURCE
#include "instr.h" /* our API -- in C */
#include <sys/types.h>
#include "raw-syscalls-defs.h"
#include "librunt.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <err.h>

#ifndef NO_TLS
#define THREAD __thread
#else
#define THREAD
#endif

__attribute__((visibility("hidden")))
_Bool is_ud2(const unsigned char *ins)
{
	return ins[0] == 0x0f && ins[1] == 0x0b;
}
/* We have four different ways of calculating the instruction length:
 * x86-decode (preferred), libudis86, opdis (slowest) and xed (not evaluated).
 * We want to allow configuration to select any one or more of these.
 * If none is defined, we select one or two based on NDEBUG. */

#if !defined(USE_X86_DECODE) && !defined(USE_UDIS86) && !defined(USE_OPDIS) && !defined(USE_XED)
#ifdef NDEBUG
#define USE_X86_DECODE
#else
#define USE_X86_DECODE
#define USE_OPDIS
#endif
#endif

#ifdef USE_XED
#include <xed/xed-interface.h>
#endif
#ifdef USE_UDIS86
#include <udis86.h>
#endif
#ifdef USE_X86_DECODE
#include "x86_defs.h"
#endif
#ifdef USE_OPDIS
#include <opdis/opdis.h>
#include <opdis/x86_decoder.h>
#endif

#ifdef USE_UDIS86
static ud_t ud_obj;
static void init_udis86() __attribute__((constructor));
static void init_udis86()
{
	ud_init(&ud_obj);
#if defined(__x86_64__)
	ud_set_mode(&ud_obj, 64); // FIXME: sysdep
#elif defined(__i386__)
	ud_set_mode(&ud_obj, 32); // FIXME: sysdep, UNTESTED. -srk
#else
#error "Unrecognised x86 architecture."
#endif
}
static int instr_len_udis86(unsigned char *ins, unsigned char *end)
{
	ud_set_input_buffer(&ud_obj, (const uint8_t *) ins, 15 /* HACK */);
	int ud_ret = ud_decode(&ud_obj);
	if (ud_ret)
	{
		unsigned ud_len = ud_insn_len(&ud_obj);
		return ud_len;
	}
	else return -1;
}
#endif
#ifdef USE_XED
_Bool xed_done_init __attribute__((visibility("hidden"))) = 0;
static void init_xed(void) __attribute__((constructor));
static void init_xed(void)
{
	if (!xed_done_init)
	{
		xed_tables_init();
		xed_done_init = 1;
	}
}
xed_decoded_inst_t *do_xed_decode(unsigned char *ins, unsigned char *end, xed_decoded_inst_t *p_xedd)
{
    init_xed();
    xed_decoded_inst_set_mode(p_xedd,
#if defined(__x86_64__)
			XED_MACHINE_MODE_LONG_64,
			XED_ADDRESS_WIDTH_64b
#elif defined(__i386__)
			XED_MACHINE_MODE_LEGACY_32,
			XED_ADDRESS_WIDTH_32b
#else
#error "Unrecognised x86 architecture."
#endif
    );
    xed_error_enum_t xed_error = xed_decode(p_xedd, ins, end-ins);
    if (xed_error == XED_ERROR_NONE) return p_xedd;
    return NULL;
}
static int instr_len_xed(unsigned char *ins, unsigned char *end)
{
	/* FIXME: use xed_ild_decode -- should be faster */
	/* Explicitly zero the struct to avoid the xed zero call -- this is a HACK
	 * because I've seen the xedd zero call to an out-of-DSO memset, and that will
	 * not work during systrapping. We should be self-contained of course. */
	xed_decoded_inst_t xedd = (struct xed_decoded_inst_s) { ._decoded_length = 0 };
	xed_decoded_inst_t *decoded = do_xed_decode(ins, end, &xedd);
	if (decoded) return xed_decoded_inst_get_length(decoded);
    return -1;
}
static _Bool is_pc_relative(const xed_decoded_inst_t *decoded)
{
	if (xed_decoded_inst_get_branch_displacement_width(decoded) > 0) return 1;
	for (unsigned i = 0; i < xed_decoded_inst_number_of_memory_operands(decoded); ++i)
	{
		xed_reg_enum_t base = xed_decoded_inst_get_base_reg(decoded, i);
		if (base == XED_REG_RIP || base == XED_REG_EIP) return 1;
	}
	return 0;
}
#endif
#ifdef USE_X86_DECODE
static THREAD unsigned const char *limit;
static THREAD struct cpu_user_regs regs = {
};
static THREAD struct x86_emulate_ctxt ctxt = {
#if defined(__x86_64__)
	.addr_size = 64,
	.sp_size = 64
#elif defined(__i386__)
	.addr_size = 32,
	.sp_size = 32
#else
#error "Unrecognised x86 architecture."
#endif
};
static void *my_memcpy(void *dest, const void *src, size_t n)
{
	unsigned char *dpos = dest;
	const unsigned char *spos = src;
	while (n > 0)
	{
		*dpos++ = *spos++;
		--n;
	}
	return dest;
}

static int insn_fetch(
        enum x86_segment seg,
        unsigned long offset,
        void *p_data,
        unsigned int bytes,
        struct x86_emulate_ctxt *ctxt)
{
	if ((unsigned const char *) offset + bytes > limit) return X86EMUL_EXCEPTION;
	my_memcpy(p_data, (void*) offset, bytes);
	return X86EMUL_OKAY;
}
static struct x86_emulate_ops ops = {
	.insn_fetch = insn_fetch
};
static int next_instr(unsigned char *pos)
{
	/* FIXME: use this instead of return value. */
	return 0;
}
struct x86_decode_ops decode_ops = {
	.next_instr = next_instr
};

static int instr_len_x86_decode(unsigned const char *ins, unsigned const char *end)
{
	limit = end;
	if (!ctxt.regs) ctxt.regs = &regs;
	ctxt.regs->rip = (uintptr_t) ins;
	int x86_decode_len = x86_decode(&ctxt, &ops, &decode_ops);
	// int x86_decode_err = (x86_decode_len > 0) ? 0 : -x86_decode_len;
	if (x86_decode_len < 1) return -1;
	return x86_decode_len;
}

typedef void saw_operand_client_cb(int /*type*/, unsigned int /*bytes*/, uint32_t */*val*/,
		unsigned long */*p_reg*/, int */*p_mem_seg*/, unsigned long */*p_mem_off*/,
		int */*p_fromreg1*/, int */*p_fromreg2*/, void */*arg*/);
static THREAD struct
{
	saw_operand_client_cb *client_cb;
	void *arg;
} active_cb_state;

int convert_one_reg(unsigned regnum)
{
#if defined(__x86_64__)
#define CASE(frag, FRAG) case (offsetof(struct cpu_user_regs, frag)): return DWARF_X86_64_ ## FRAG;
#elif defined(__i386__)
#define CASE(frag, FRAG) case (offsetof(struct cpu_user_regs, frag)): return DWARF_X86_ ## FRAG;
#else
#error "Unrecognised x86 architecture."
#endif

	switch (regnum)
	{
#if defined(__x86_64__)
		CASE(r15, R15)
		CASE(r14, R14)
		CASE(r13, R13)
		CASE(r12, R12)
		CASE(rbp, RBP)
		CASE(rbx, RBX)
		CASE(r11, R11)
		CASE(r10, R10)
		CASE(r9,  R9)
		CASE(r8,  R8)
		CASE(rax, RAX)
		CASE(rcx, RCX)
		CASE(rdx, RDX)
		CASE(rsi, RSI)
		CASE(rdi, RDI)
		CASE(rip, RIP)
#elif defined(__i386__)
		CASE(ebp, EBP)
		CASE(ebx, EBX)
		CASE(eax, EAX)
		CASE(ecx, ECX)
		CASE(edx, EDX)
		CASE(esi, ESI)
		CASE(edi, EDI)
		CASE(eip, EIP)
#else
#error "Unrecognised x86 architecture."
#endif
		case (unsigned)-1:
		default:
			return -1;
	}
#undef CASE
}
int relay_operand(operand_type_t type, unsigned int bytes,
		uint32_t *val,
		uint32_t *origval,
		unsigned long *p_reg,
		enum x86_segment *p_mem_seg,
		unsigned long *p_mem_off,
		unsigned long *p_fromreg1,
		unsigned long *p_fromreg2)
{
	/* We need to translate register numbers from x86_decode's internal numbering
	 * into DWARF register numbers. */
	int converted_reg;
	int converted_fromreg1;
	int converted_fromreg2;
	active_cb_state.client_cb(type, bytes, origval, 
		p_reg ? (converted_reg = convert_one_reg(*p_reg), &converted_reg) : NULL,
		(int*) p_mem_seg, p_mem_off, 
		p_fromreg1 ? (converted_fromreg1 = convert_one_reg(*p_fromreg1), &converted_fromreg1) : NULL,
		p_fromreg2 ? (converted_fromreg2 = convert_one_reg(*p_fromreg2), &converted_fromreg2) : NULL, 
		active_cb_state.arg);
	return 0;
}
struct x86_decode_ops operand_decode_ops = {
	.saw_operand = relay_operand
};

int enumerate_operands(unsigned const char *ins, unsigned const char *end,
	void *mcontext_as_void,
	void (*saw_operand)(int /*type*/, unsigned int /*bytes*/, uint32_t */*val*/,
		unsigned long */*p_reg*/, int */*p_mem_seg*/, unsigned long */*p_mem_off*/,
		int *p_fromreg1, int *p_fromreg2,
		void */*arg*/),
	void *arg
	)
{
	mcontext_t *mcontext = (mcontext_t *) mcontext_as_void;
	/* Call the decoder, passing our spiffy callback. 
	 * When it hears about an operand, it will call the user's
	 * callback. */
	active_cb_state.client_cb = saw_operand;
	active_cb_state.arg = arg;
	limit = end;
// NOTE: this is glibc's mcontext structure, not the kernel's
#define COPY_REG(rname, RNAME) .rname = mcontext->gregs[REG_ ## RNAME]
	struct cpu_user_regs regs = {
#if defined(__x86_64__)
		COPY_REG(r15, R15),
		COPY_REG(r14, R14),
		COPY_REG(r13, R13),
		COPY_REG(r12, R12),
		COPY_REG(rbp, RBP),
		COPY_REG(rbx, RBX),
		COPY_REG(r11, R11),
		COPY_REG(r10, R10),
		COPY_REG(r9, R9),
		COPY_REG(r8, R8),
		COPY_REG(rax, RAX),
		COPY_REG(rcx, RCX),
		COPY_REG(rdx, RDX),
		COPY_REG(rsi, RSI),
		COPY_REG(rdi, RDI),
		.rip = (uint64_t) ins,
		COPY_REG(rsp, RSP),
#elif defined(__i386__)
		COPY_REG(ebp, EBP),
		COPY_REG(ebx, EBX),
		COPY_REG(eax, EAX),
		COPY_REG(ecx, ECX),
		COPY_REG(edx, EDX),
		COPY_REG(esi, ESI),
		COPY_REG(edi, EDI),
		.eip = (uint32_t) ins,
		COPY_REG(esp, ESP),
#else
#error "Unrecognised x86 architecture."
#endif
/* Common registers */
		COPY_REG(cs, CSGSFS) & 0xff,
		COPY_REG(eflags, EFL),
		//COPY_REG(ss, SS),
		//COPY_REG(es, ES),
		//COPY_REG(ds, DS),
		.gs = (mcontext->gregs[REG_CSGSFS] & 0xff00) >> 16,
		.fs = (mcontext->gregs[REG_CSGSFS] & 0xff0000) >> 8,
	};
	struct x86_emulate_ctxt ctxt = {
#if defined(__x86_64__)
		.addr_size = 64,
		.sp_size = 64,
#elif defined(__i386__)
		.addr_size = 32,
		.sp_size = 32,
#else
#error "Unrecognised x86 architecture."
#endif
		.regs = &regs
	};
	
	int x86_decode_len = x86_decode(&ctxt, &ops, &operand_decode_ops);
	// int x86_decode_err = (x86_decode_len > 0) ? 0 : -x86_decode_len;
	if (x86_decode_len < 1) return -1;
	return 0;
}

#endif
#if defined(USE_XED) && !defined(USE_X86_DECODE)
#include <ucontext.h>
/* These have the values that x86_emulate.h gives them. */
enum { OP_REG, OP_MEM, OP_IMM };
enum { SEG_CS, SEG_SS, SEG_DS, SEG_ES, SEG_FS, SEG_GS };

static int dwarf_reg(xed_reg_enum_t reg, int *out_gregs_idx)
{
#define CASE(FRAG, num) case XED_REG_ ## FRAG: *out_gregs_idx = REG_ ## FRAG; return num;
#if defined(__x86_64__)
	switch (xed_get_largest_enclosing_register(reg))
	{
		CASE(RAX, DWARF_X86_64_RAX)
		CASE(RDX, DWARF_X86_64_RDX)
		CASE(RCX, DWARF_X86_64_RCX)
		CASE(RBX, DWARF_X86_64_RBX)
		CASE(RSI, DWARF_X86_64_RSI)
		CASE(RDI, DWARF_X86_64_RDI)
		CASE(RBP, DWARF_X86_64_RBP)
		CASE(RSP, DWARF_X86_64_RSP)
		CASE(R8,  DWARF_X86_64_R8)
		CASE(R9,  DWARF_X86_64_R9)
		CASE(R10, DWARF_X86_64_R10)
		CASE(R11, DWARF_X86_64_R11)
		CASE(R12, DWARF_X86_64_R12)
		CASE(R13, DWARF_X86_64_R13)
		CASE(R14, DWARF_X86_64_R14)
		CASE(R15, DWARF_X86_64_R15)
		CASE(RIP, DWARF_X86_64_RIP)
#elif defined(__i386__)
	switch (xed_get_largest_enclosing_register32(reg))
	{
		CASE(EAX, 0)
		CASE(ECX, 1)
		CASE(EDX, 2)
		CASE(EBX, 3)
		CASE(ESP, 4)
		CASE(EBP, 5)
		CASE(ESI, 6)
		CASE(EDI, 7)
		CASE(EIP, 8)
#else
#error "Unrecognised x86 architecture."
#endif
		default: return -1;
	}
#undef CASE
}

int enumerate_operands(unsigned const char *ins, unsigned const char *end,
	void *mcontext_as_void,
	void (*saw_operand)(int /*type*/, unsigned int /*bytes*/, uint32_t */*val*/,
		unsigned long */*p_reg*/, int */*p_mem_seg*/, unsigned long */*p_mem_off*/,
		int *p_fromreg1, int *p_fromreg2,
		void */*arg*/),
	void *arg
	)
{
	mcontext_t *mcontext = (mcontext_t *) mcontext_as_void;
	xed_decoded_inst_t xedd = (struct xed_decoded_inst_s) { ._decoded_length = 0 };
	xed_decoded_inst_t *decoded = do_xed_decode((unsigned char *) ins, (unsigned char *) end, &xedd);
	if (!decoded) return -1;
	const xed_inst_t *inst = xed_decoded_inst_inst(decoded);
	for (unsigned i = 0; i < xed_inst_noperands(inst); ++i)
	{
		const xed_operand_t *op = xed_inst_operand(inst, i);
		xed_operand_enum_t name = xed_operand_name(op);
		int idx;
		if (name == XED_OPERAND_MEM0 || name == XED_OPERAND_MEM1)
		{
			unsigned m = (name == XED_OPERAND_MEM1);
			xed_reg_enum_t regs[] = {
				xed_decoded_inst_get_base_reg(decoded, m),
				xed_decoded_inst_get_index_reg(decoded, m)
			};
			unsigned long off = xed_decoded_inst_get_memory_displacement(decoded, m);
			int fromregs[2];
			for (unsigned j = 0; j < 2; ++j)
			{
				fromregs[j] = dwarf_reg(regs[j], &idx);
				if (fromregs[j] == -1) continue;
				unsigned long val = (regs[j] == XED_REG_RIP || regs[j] == XED_REG_EIP) ?
					(unsigned long) ins + xed_decoded_inst_get_length(decoded)
					: mcontext->gregs[idx];
				unsigned nbits = xed_get_register_width_bits64(regs[j]);
				if (nbits < 8 * sizeof val) val &= (1ul << nbits) - 1;
				off += val * (j == 1 ? xed_decoded_inst_get_scale(decoded, m) : 1);
			}
			unsigned addr_nbits = xed_decoded_inst_get_memop_address_width(decoded, m);
			if (addr_nbits < 8 * sizeof off) off &= (1ul << addr_nbits) - 1;
			int seg;
			switch (xed_decoded_inst_get_seg_reg(decoded, m))
			{
				case XED_REG_CS: seg = SEG_CS; break;
				case XED_REG_SS: seg = SEG_SS; break;
				case XED_REG_ES: seg = SEG_ES; break;
				case XED_REG_FS: seg = SEG_FS; break;
				case XED_REG_GS: seg = SEG_GS; break;
				default:         seg = SEG_DS; break;
			}
			saw_operand(OP_MEM, xed_decoded_inst_get_memory_operand_length(decoded, m),
				NULL, NULL, &seg, &off, &fromregs[0], &fromregs[1], arg);
		}
		else if (xed_operand_is_register(name)
			&& xed_operand_operand_visibility(op) != XED_OPVIS_SUPPRESSED)
		{
			xed_reg_enum_t reg = xed_decoded_inst_get_reg(decoded, name);
			unsigned long *p_reg = (dwarf_reg(reg, &idx) == -1) ? NULL
				: (unsigned long *) &mcontext->gregs[idx];
			_Bool is_high_byte = reg >= XED_REG_GPR8h_FIRST && reg <= XED_REG_GPR8h_LAST;
			saw_operand(OP_REG, xed_decoded_inst_operand_length_bits(decoded, i) / 8,
				p_reg ? (uint32_t *) ((char *) p_reg + is_high_byte) : NULL,
				p_reg, NULL, NULL, NULL, NULL, arg);
		}
		else if (name == XED_OPERAND_IMM0 || name == XED_OPERAND_IMM1)
		{
			uint64_t val = (name == XED_OPERAND_IMM1) ? xed_decoded_inst_get_second_immediate(decoded)
				: xed_decoded_inst_get_immediate_is_signed(decoded) ?
					(uint64_t) (int64_t) xed_decoded_inst_get_signed_immediate(decoded)
				: xed_decoded_inst_get_unsigned_immediate(decoded);
			saw_operand(OP_IMM, (name == XED_OPERAND_IMM1) ? 1 : xed_decoded_inst_get_immediate_width(decoded),
				(uint32_t *) &val, NULL, NULL, NULL, NULL, NULL, arg);
		}
	}
	return 0;
}
#endif
#ifdef USE_OPDIS
#define MAX_INSN_LENGTH 16
#define OPDIS_BUF_LEN 32
#define OPDIS_MAX_OPERANDS 5 /* ? */
#define OPDIS_ASCII_SZ 64 /* ? */
#define OPDIS_MNEMONIC_SZ 12 /* ? */
#define OPDIS_OP_ASCII_SZ 8 /* ? */
static opdis_t o;
static THREAD opdis_insn_t *cur_insn;
static THREAD opdis_off_t  cur_insn_len;
static int decode_cb(const opdis_insn_buf_t in, opdis_insn_t * out,
	   const opdis_byte_t * buf, opdis_off_t offset,
	   opdis_vma_t vma, opdis_off_t length, void * arg)
{
	int ret = /* opdis_x86_att_decoder */ opdis_default_decoder(in, out, buf, offset, vma, length, NULL);
	if (ret) *((opdis_off_t *) arg) = length;
	return ret; /* i.e. always stop disassembling after a single instruction */
}
static void display_cb(const opdis_insn_t *i, void *arg) { return; }
static opdis_insn_t *get_opdis_insn(unsigned char *ins, unsigned char *end)
{
	uintptr_t len = (uintptr_t) end - (uintptr_t) ins;
	opdis_buffer_t buf = {
		.len = (len > MAX_INSN_LENGTH) ? MAX_INSN_LENGTH : len,
		.data = ins,
		.vma = (bfd_vma) ins
	};
	assert(buf.len <= MAX_INSN_LENGTH);
	if (!o)
	{
		o = opdis_init();
		/* Unbelievably, opdis_insn_t won't tell us the encoded length of the instruction. 
		 * So we have to snarf it via a custom decoder. */
#if defined(__x86_64__)
		opdis_set_arch(o, bfd_arch_i386, bfd_mach_x86_64, NULL);
#elif defined(__i386__)
		opdis_set_arch(o, bfd_arch_i386, bfd_mach_i386_i386 /* or bfd_mach_x64_32? */, NULL);
#else
#error "Unrecognised x86 architecture."
#endif
		opdis_set_display(o, display_cb, NULL);
		opdis_set_decoder(o, decode_cb, &cur_insn_len);
		// assert(o->buf);
		// assert(o->buf->string);
	}
	if (!cur_insn)
	{
		cur_insn = opdis_insn_alloc_fixed(OPDIS_ASCII_SZ, OPDIS_MNEMONIC_SZ,
			OPDIS_MAX_OPERANDS, OPDIS_OP_ASCII_SZ);
	}
	opdis_insn_clear(cur_insn);
	/* Don't let opdis see ud2 -- seems not to like it? */
	if (is_ud2(ins))
	{
		cur_insn_len = 2;
		return NULL;
	}
	/* Now do the one-instruction decode. */
	unsigned int ret = opdis_disasm_insn(o, &buf, (opdis_vma_t) ins, cur_insn);
	if (!ret) return NULL;
	if (cur_insn->status == opdis_decode_invalid) return NULL;
	if (cur_insn_len == 0)
	{
		/* ud2 shows up with a "length" of 0 in the callback. 
		 * but its size == 2. FIXME: why wasn't "size" good enough
		 * earlier, but is now? */
		cur_insn_len = cur_insn->size;
	}
	return cur_insn;
}
static int instr_len_opdis(unsigned char *ins, unsigned char *end)
{
	get_opdis_insn((unsigned char *) ins, (unsigned char *) end);
	return cur_insn_len;
}
#endif /* opdis */

static void print_hex_bytes(int fd, unsigned char *start, unsigned char *end)
{
	for (unsigned char *pos = start; pos != end; ++pos)
	{
        unsigned char high = *pos >> 4;
        unsigned char low = *pos & 0xf;

        char hex_byte[3];
        hex_byte[0] = (high > 9) ? ('a' + high - 10) : ('0' + high);
        hex_byte[1] = (low > 9) ? ('a' + low - 10) : ('0' + low);
        hex_byte[2] = (pos == end - 1) ? '\n' : ' ';
		raw_write(fd, hex_byte, 3);
	}
}

unsigned long
__attribute__((visibility("protected")))
instr_len(unsigned const char *ins, unsigned const char *end)
{
	/* Don't let the decoders see ud2, because they may barf, i.e. they may
	 * have different answers to the following philosophical question:
	 * is "defined to be an undefined instruction" a defined instruction? */
	if (end - ins > 1 && is_ud2(ins)) return 2;
	
	int len = 1;
	_Bool got_len = 0;
	/* Calling warnx won't work if we're trapping our libc's instructions.
     * To avoid problems, we use raw write syscalls instead. */
#define TRY_DECODER(fragment) \
	int fragment ## _len = instr_len_ ## fragment((unsigned char *)ins, (unsigned char*) end); \
	do { if (fragment ## _len > 0) \
	{ \
		if (got_len && len != fragment ## _len) \
		{ \
            write_string(#fragment " disagreed with earlier decode about" \
                "instruction length at "); \
            write_ulong((unsigned long) ins); \
            write_string("\n"); \
			print_hex_bytes(2, (unsigned char *)ins, (unsigned char*) ins + \
				(((int) fragment ## _len > len) ? (int) fragment ## _len : len)); \
		} \
		got_len = 1; \
		len = fragment ## _len; \
	} \
	else \
	{ \
		write_string(#fragment " could not decode instruction at "); \
        write_ulong((unsigned long) ins); \
        write_string("\n"); \
	} } while (0)
	
#ifdef USE_X86_DECODE
	TRY_DECODER(x86_decode);
#endif
#ifdef USE_XED
	TRY_DECODER(xed);
#endif
#ifdef USE_UDIS86
	TRY_DECODER(udis86);
#endif
#ifdef USE_OPDIS
	TRY_DECODER(opdis);
#endif
	if (!got_len) { /* we could warn here */ }
	return len;
}

/* This is a HACK to let us (in liballocs/allocsld) memcpy_and_relocate an
 * instruction with a PC32 field */
struct decoded_insn_info
__attribute__((visibility("protected")))
instr_len_extended(unsigned const char *ins, unsigned const char *end)
{
	struct decoded_insn_info ret = (struct decoded_insn_info) {
		.len = instr_len(ins, end)
	};
	/* FIXME: highly sysdep */
#ifdef USE_XED
	/* How can we figure out the relocatable fields using xed? */
	/* HACK: manual zeroing. See comment elsewhere for the other similar 'xedd'. */
	xed_decoded_inst_t xedd = (struct xed_decoded_inst_s) { ._decoded_length = 0 };
	xed_decoded_inst_t *decoded = do_xed_decode(ins, end, &xedd);
	if (!decoded) { ret.len = 0; return ret; }
	unsigned nfields_used = 0;
#if 0 /* We need to test this */
	if (decoded->_operands.disp_width > 0)
	{
		/* OK, we think we have a relative displacement */
		ret.relocatable_fields[nfields_used++] = (struct relocatable_field_info) {
			.reloc_type = (decoded->_operands.disp_width == 4) ? R_X86_64_PC32 :
			              (decoded->_operands.disp_width == 2) ? R_X86_64_PC16 :
			              (decoded->_operands.disp_width == 1) ? R_X86_64_PC8 :
			              (decoded->_operands.disp_width == 8) ? R_X86_64_PC64 : 0,
			.fieldoff_nbits = /* hmm, now we need the *offset* in the encoded insn */ 24 /* FIXME */,
			.fieldlen_nbits = 8 * decoded->_operands.disp_width
		};
	}
#else

#endif /* new xed-based operand code */
#endif /* USE_XED */
	if (ret.len == 7 && ins[0] == 0x48 && ins[1] == 0x8b && (ins[2] & 0xc7) == 0x05 /* RIP-relative */)
	{
		//  48 8b 0d 09 8b 02 00    mov    0x28b09(%rip),%rcx
		ret.relocatable_fields[0] = (struct relocatable_field_info) {
			.reloc_type = R_X86_64_PC32,
			.fieldoff_nbits = 24,
			.fieldlen_nbits = 32
		};
	}
#ifdef USE_XED
	else if (is_pc_relative(decoded)) ret.len = 0; // we can't describe how to move it
#endif
	return ret;
}

int is_sysenter_instr(unsigned const char *ins, unsigned const char *end)
{
	if ((end >= ins + 2) && *ins == 0x0f && *(ins+1) == 0x34) return 2;
	return 0;
}
int is_int80_instr(unsigned const char *ins, unsigned const char *end)
{
	if ((end >= ins + 2) && *ins == 0xcd && *(ins+1) == 0x80) return 2;
	return 0;
}
int is_syscall_instr(unsigned const char *ins, unsigned const char *end)
{
	/* Using opdis for this is non-portable and slow, so we don't do it. 
	 * It's non-portable because opdis doesn't actually know give us the 
	 * mnemonic for an instruction. Instead, if you want the isolated mnemonic, 
	 * you're supposed to write your own decoder. See: 
	 * http://mkfs.github.io/content/opdis/doc/api/howtos.html#howto_app_decoder
	 * ... although there are two special decoders for x86 that do give us 
	 * mnemonics. We want to support other architectures.
	 * 
	 * opdis is also slow (lots of string manipulations). So we just use
	 * the raw byte sequences here.
	 */
	// opdis_insn_t *insn = get_opdis_insn((unsigned char *) ins);
	// if (!insn) return 0;
	// if (!(insn->status & opdis_decode_mnem)) return 0;
	// return 0 == strcmp(insn->mnemonic, "syscall")
	// 		|| 0 == strcmp(insn->mnemonic, "sysenter")
	// 		|| (0 == strcmp(insn->mnemonic, "int"
	// 			/*&& (insn->operands[0] == 0x80 || insn->operands[0] == 0x81)*/));
	if (((end >= ins + 2) && *ins == 0x0f && *(ins+1) == 0x05) /* syscall */
	 || is_sysenter_instr(ins, end) /* sysenter */
	 || is_int80_instr(ins, end))
	{
		return 2;
	}
	return 0;
}
