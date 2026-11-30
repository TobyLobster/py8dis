# CPUs

The CPU is chosen when the program is loaded: `load(addr, filename, cpu_name)`, where `cpu_name` is one of:

| `cpu_name` | CPU                                                       | Assemblers |
| ---------- | --------------------------------------------------------- | ---------- |
| `"6502"`   | the 6502, its documented instructions                     | acme, beebasm, Baron, xa, 64tass, ca65, Merlin 32 |
| `"6510"`   | the 6502 with its undocumented opcodes (as on the Commodore 64's 6510, and any NMOS 6502) | acme, beebasm, Baron, xa, 64tass, ca65, Merlin 32 |
| `"65C02"`  | the 65C02 (as in the BBC Master)                          | acme, beebasm, Baron, xa, 64tass, ca65, Merlin 32 |
| `"8080"`   | the Intel 8080                                            | z88dk-z80asm |
| `"Z80"`    | the Z80, with its undocumented opcodes                    | z88dk-z80asm, sjasmplus |

(The names can be in either case.)

## The 6502's undocumented opcodes

With `"6510"`, the 6502's undocumented opcodes are traced as what they do (with their cycle counts, and what's known of the registers afterwards), so that code that uses them is disassembled properly: SLO, RLA, SRE, RRA, SAX, LAX, DCP, ISC, ANC, ALR, ARR, SBX, SBC (&EB), NOP with operands, JAM, and the unstable ANE, LXA, LAS, TAS, SHA, SHX and SHY.

How they're written depends on the assembler:

- **acme** uses its own mnemonics (after `!cpu 6510`; ALR is written as ASR, which older versions of acme need);
- **64tass** uses py8dis's (after `.cpu "6502i"`);
- **ca65** uses its own (after `.setcpu "6502X"`; LXA is `lax #imm` and SBX is `axs`).

Where an instruction has several opcodes and the assembler uses another one for it (e.g. ANC &2B, or most of the NOPs), it can't be written as an instruction. The same 70 opcodes are written as instructions for all three. The rest, and all of them for beebasm, Baron, xa and Merlin 32, are written as data bytes with the instruction in a comment, e.g. `equb &a7, l0070 ; lax l0070 (undocumented)`.

With `"6502"` they aren't traced: tracing stops at one, since taking unknown opcodes to be code would turn data into nonsense instructions.

## BRK on the 6502

What a BRK does is up to the machine's BRK handler, so py8dis goes by the machine the control file sets up:

- **It doesn't return** on most machines, so tracing stops at a BRK, and in a subroutine that path ends there, which doesn't stop py8dis working out what the subroutine leaves after a call to it (see [below](#what-py8dis-knows-about-the-registers)). The BBC Micro, B+, Master and Electron ([`acorn.bbc()`](machines/acorn.md) etc.) raise an error, with the error number and message after the BRK, as does the Atom (`acorn.atom()`), where the error number comes from the BRK's address instead, so the byte after it can be code. The Apple II ([`apple.apple2()`](machines/apple2.md)) goes into the Monitor. The Commodore 64 and VIC-20 ([`commodore.c64()`](machines/commodore.md) etc.) go back to BASIC, and the C128, Plus/4 and C16, and the PET with BASIC 2 or 4, into the machine-code monitor.
- **It returns** two bytes after the BRK on the 1541 disk drive ([`commodore.drive1541()`](machines/commodore.md#1541-disk-drive), and the drive code given with `commodore.drive1541_code()`), whose interrupt routine doesn't look for BRK: it deals with the VIAs and returns, with the registers and flags as they were (but not memory, zero page included). So the code goes on two bytes after the BRK, and the byte after it is data.
- **It isn't known** with no machine set up, or for the PET with BASIC 1. Then tracing stops at a BRK, and nothing is known after a call to a subroutine with one in it.

A program that points the BRK vector at a handler of its own (e.g. one that returns, as cc65's do) needs `config.set_brk_returns(b)` (see [configuration.md](configuration.md)): `False` if a BRK doesn't return, `True` if it returns two bytes after it with the registers and flags as they were, or `None` if that isn't known.

## Data after a JSR on the 6502

(For the Z80, see [Data after a call on the Z80](#data-after-a-call-on-the-z80).)

Some subroutines use the bytes after the JSR that calls them: e.g. one that prints the string after the call, which it finds from its return address on the stack, and returns after the string. Unless the subroutine has a hook (see [`hook_subroutine()`](commands.md#hook_subroutine)), py8dis finds this out for itself, so that the string isn't taken to be code:

```
    jsr print_inline
    !text "Hello", 0

    lda #1
```

A subroutine might do this if it pulls more than it has pushed (e.g. `pla` at its start), or uses TSX (to change its return address on the stack), or calls a subroutine that might. For each call to one, py8dis follows what it does, starting with nothing known but its return address and the bytes of the program, following what the code puts in the registers and memory, and both ways at a branch on something that isn't known (up to a limit). A call to code outside the program (e.g. OSWRCH) leaves what its [`subroutine()`](commands.md#subroutine) declares it preserves, and memory as it was (since the code after it relies on that). If every way through it that can be followed returns to the same place later on (with an RTS, or an indirect jump, with the stack as it was before the call), the bytes before it are data, and tracing goes on there; if they all end without returning (e.g. with a BRK that raises an error, see [above](#brk-on-the-6502)) having read bytes after the call, those bytes are data, and tracing goes on nowhere. The data is marked as a string if most of it (three quarters) is printable in the text encoding, or at least two bytes and half of it are, and three quarters of the bytes that aren't control codes (below 32, e.g. a carriage return or a zero at the end), or else as bytes, and the subroutine gets a note after its label, e.g. `Uses the data after each JSR to it (found by following its code), and returns after it`. Otherwise (e.g. if a way through it returns to the instruction after the call, as one that takes its return address off the stack and puts it back does), the call returns to the instruction after it, as usual.

`config.set_find_inline_data(False)` turns this off.

## The 8080

**Mnemonics.** The output uses Intel's mnemonics, for z88dk-z80asm's `-m8080`, with two exceptions that z88dk-z80asm needs:

- $F2 and $F4 (jump and call if plus) are written `jp p,` and `call p,`, as on the Z80, since z88dk-z80asm takes Intel's `jp` and `cp` to be the Z80's (an unconditional jump, and a compare);
- RST is written with its address, e.g. `rst $08` for RST 1, since z88dk-z80asm takes the operand to be the address.

**RST** is traced as a call, as on the Z80 (see below). Code called by CALL or RST gets a `sub_` label.

## The Z80

**Undocumented opcodes.** `"Z80"` includes the Z80's undocumented opcodes, since Z80 code often uses them, and they're traced as what they do (with their cycle counts). The ones the assembler accepts are written as instructions: those that use IXH, IXL, IYH and IYL (e.g. `ld ixh,a`), SLL, the indexed rotates, shifts, SET and RES that copy the result to a register (e.g. `rlc (ix+2),b`), `in f,(c)` and `out (c),0`. The others are written as data bytes with the instruction in a comment, e.g. `db $ed, $4c ; neg (undocumented)`:

- the duplicates (another encoding of an instruction, such as ED 4C, a second NEG);
- the ED opcodes that do nothing;
- a DD or FD prefix before an instruction that doesn't use HL. The prefix does nothing, so it's written as a byte on its own, `db $dd ; prefix with no effect (undocumented)`, followed by the instruction.

**RST** is traced as a call to its address (which, if it's loaded, gets a label such as `rst_08`), returning to the next instruction, unless a subroutine hook (see [`hook_subroutine()`](commands.md#hook_subroutine)) says otherwise, e.g. for data that follows it. (The ZX Spectrum's RST $08 and RST $28 are like this: see [machines/spectrum.md](machines/spectrum.md).)

**Data after a call.** As on the 6502 (see [above](#data-after-a-jsr-on-the-6502)), py8dis finds subroutines that use the bytes after the CALL or RST that calls them, unless they have a hook: see [Data after a call on the Z80](#data-after-a-call-on-the-z80).

**Loops.** As for the 6502's loops (see [snippets-and-hooks.md](snippets-and-hooks.md)), the Z80's that copy, set, search or wait get a comment before them (indented if the code before runs on into them), from what's known coming into them:

- LDIR, LDDR, CPIR and CPDR, from HL, DE, BC and A, if any of HL, DE and BC is known: e.g. `; Copy 8 bytes of memory from source to dest`, `; Search 10 bytes from table for $5a`, and, with each byte copied to the next (DE one more than HL, after `ld (hl),n`), `; Clear 16 bytes of memory from buffer onwards` or `; Set 16 bytes of memory from buffer onwards to 255`;
- DJNZ loops that only store a value (or a byte they read) through HL, DE, IX or IY, stepping each by one: e.g. `; Set 11 bytes of memory from DE onwards to 32` before `ld (de),a : inc de : djnz loop`, a copy, or a swap (`; Swap 5 bytes of memory at HL with those at DE`); that compare A with (HL) and leave if it's equal (or not), `; Search 8 bytes from table for A`; that wait for interrupts with HALT, `; Wait for 50 interrupts`; or that wait with nothing in them (`djnz $`), `; Wait for 125 cycles`.

A run of bytes is given by its first byte (for one that goes down, its lowest, if the count is known, with `, last byte first` for a copy), as a label, or as the register that holds its address if that isn't known (e.g. `from DE onwards`, or `from DE downwards`); a count that isn't known is given as its register (e.g. `BC bytes`), or for B one of a range of values (not including 0), as the range (e.g. `1 to 16 bytes`). The `ld hl,nn` or `ld de,nn` that loads an address that's known, in the code that runs on into the loop, is written with the label, e.g. `ld hl,source+7` before an LDDR. A DJNZ loop is only commented if its start can't be reached any other way.

**Index registers.** A displacement is written as a signed number, e.g. `ld a,(ix-3)`, or as the expression given with `expr()` at its byte.

**Return addresses pushed onto the stack.** `ld rr,nn` then `push rr` (e.g. so that a routine jumped to returns there) is traced as code, and named in the `ld`, e.g. `ld hl,resume : push hl : jp clear_screen`. py8dis takes it to be a return address if:

- following the code on from the PUSH, along every path (but not into calls, which are taken to return), a RET or RET cc is reached with it at the top of the stack, or the stack pointer is stored (`ld (nn),sp`, so that the code can return there later, as the ZX Spectrum's ROM does with ERR_SP);
- and no path takes it off the stack first (with a POP, `ex (sp),hl` or a change to SP).

A value pushed to be popped later isn't taken to be one. A return address that's taken off the stack again on some path (e.g. one for errors, which the code throws away when there's no error) isn't found, so it needs `entry()` and `expr()`.

## Data after a call on the Z80

As for a JSR on the 6502 (see [above](#data-after-a-jsr-on-the-6502)), py8dis finds the Z80 subroutines that use the bytes after the CALL (or RST) that calls them, unless they have a hook, and marks the data, so that it isn't taken to be code:

```
    call print_inline
    defm "Hello", 0

    rst $08                 ; an error, whose number follows it
    defb 3
```

A subroutine might do this if it pops more than it has pushed (e.g. `pop hl` at its start), uses `ex (sp),hl` (or IX or IY) on its return address, reads SP (e.g. `add ix,sp`, to change its return address on the stack), or calls a subroutine that reaches as far up the stack as its return address (e.g. one that pops its own return address and then the one below it). For each call to one, py8dis follows what it does, as for the 6502, both ways at a jump, call or return on a condition that isn't known; once there are 32 ways, it follows one (a return, or out of a loop) rather than stopping. It follows the block instructions (LDIR, CPIR and the like) as far as what's known allows, and a long copy (more than 256 bytes) without following what it writes. It stops at RETI, RETN and HALT, and at a call to a subroutine with a hook. A way through the subroutine that sets SP to somewhere that isn't on its stack (e.g. `ld sp,(saved_sp)`, to recover from an error) can't return to the caller the usual way: unless it jumps to after the call through a register, it's taken never to return, having read the data after the call that it read. If no way through the subroutine has used its return address after 1000 instructions, it's taken not to.

A return to after a call that the subroutine itself made, or to code it has run, isn't taken to be a return to after the data, even if it's in the 256 bytes after the call (e.g. code that follows the call, such as the subroutine that prints each character).

`config.set_find_inline_data(False)` turns this off, as for the 6502.

## What py8dis knows about the registers

As it goes through the code, py8dis keeps track of what it knows for certain about the registers and flags after each instruction, from the code before it, back to a label (where the code can come from somewhere else; on the 6502, from the ways into the label, as below). This is the CPU state. It's used for comments, e.g. on an OS call when A is known, and `config.set_show_cpu_state(True)` shows it after each instruction.

For the 6502, what's known at a label is what all the ways into it agree on, where they're all known: the instruction before it (if the code runs on into it), the branches to it, and the JSRs, JMPs and BRAs to it. On a branch's way in, the branch's flag is as it is when the branch is taken, with what follows from that: e.g. A is less than 7 at `ok` after `cmp #7 : bcc ok`, and A is 0 at `zero` after `lda $70 : beq zero`. Loops are worked out until what's known at their labels settles, so e.g. a counter that goes from 0 to 3 round a loop is known to be 0 to 3 at the labels in it and after it (a range that's still growing after 32 times round is taken to the end it's growing towards). On a JSR's, JMP's or BRA's way in, it's what's known before it, so what's known at the start of a subroutine is what all the calls to it agree on: e.g. Y is 0 there if every call does `ldy #0` first, and A is 1 or 2 if one call does `lda #1` and another `lda #2`. Nothing is known at a label where code could come from somewhere else:

- an entry point (from `entry()`, a vector, `code_ptr()`, a jump table, etc.);
- a label that an expression names (e.g. a word in a table written as its name), or that anything other than a branch, JSR, JMP or BRA refers to (e.g. an instruction that reads it), or that nothing refers to (e.g. one given with `label()`), or a label reached from another move;
- an instruction after data (e.g. after a string that a subroutine's hook skips).

So a subroutine that code py8dis doesn't see can call (e.g. a ROM routine that other programs call at a fixed address, or one whose address the code works out) needs an `entry()` for its address, so that nothing is taken to be known at its start. `config.set_subroutine_entry_states(False)` makes py8dis know nothing at the target of any JSR, JMP or BRA, as it did before. `config.set_join_states_at_labels(False)` makes py8dis forget everything at every label instead, as it did before that.

After a JSR to a subroutine in the code, what's known is what the subroutine leaves behind, whoever calls it:

- the registers and flags it never changes (on any path to an RTS, counting the subroutines it calls and those it jumps to, and not past a branch that's always taken, from what's known going straight through the code) are as they were before the call, as are those it saves on the stack and gets back before returning, e.g. with `pha : ... : pla`, `txa : pha : ... : pla : tax` or `php : ... : plp`. (Unless what it saved may have been changed on the stack: by a write to page 1, by a call to a subroutine in the code that may write there, or, after TSX, by a write through a pointer. A subroutine outside the binary, e.g. an OS routine, is taken not to change what its caller saved. Where a write uses an index or a pointer, what's known about it says where it may write: e.g. `sta $c0,y` in a loop where Y is 0 to 11 writes &C0 to &CB, not page 1, so `pha : ... : pla` around the loop keeps A. This is worked out once what's known at each instruction has been, and then that's worked out again.)
- the rest are what's known at all of its RTSs (worked out from what's known at its start, see above), e.g. that it always returns with the carry clear;
- a subroutine that jumps (or branches, or runs on) into another leaves what that one leaves too.

A subroutine that ends by jumping to code outside the binary (e.g. `jmp oswrch`) or through a vector (`jmp (vector)` or `jmp (table,x)`) is taken to return from there to its caller, so what it leaves is what's known at the jump, less what the routine there may change: for code outside the binary, everything unless its [`subroutine()`](commands.md#subroutine) says otherwise (as below), and for a vector, everything. A call to a subroutine with a hook (see [`hook_subroutine()`](commands.md#hook_subroutine)) goes on where the hook says (e.g. after the string that follows it), or nowhere if the hook says the code doesn't go on, with the hooked subroutine taken to be like code outside the binary.

Nothing is known after a call to a subroutine whose use of the stack py8dis doesn't follow: one that returns with something still pushed (e.g. the RTS trick), pulls more than it pushed (e.g. throwing its return address away), uses TXS or RTI, jumps through a vector with something still pushed, has a BRK when what a BRK does isn't known (see [BRK on the 6502](#brk-on-the-6502)), runs into data, or calls such a subroutine; nor after a call to code outside the binary (e.g. an OS routine). Except, for any subroutine, what its [`subroutine()`](commands.md#subroutine) declares it leaves: an `on_exit` description of exactly `(preserved)` says a register or flag is as it was before the call, and `(clear)` or `(set)` says what a flag is after it (e.g. `on_exit={'x': "(preserved)", 'c': "(clear)"}`). [`acorn.bbc()`](machines/acorn.md) declares these for OSWRCH, OSASCI, OSNEWL and OSRDCH (and that OSBYTE preserves A), and `acorn.atom()` for the Atom's OSWRCH, OSASCI, OSCRLF, OSRDCH, OSECHO, OSBGET and OSBPUT, so e.g. a loop that prints with OSWRCH keeps its counter; [`commodore.c64()`](machines/commodore.md) and `commodore.vic20()` declare them for the Kernal calls whose registers both Commodore's documentation and the Kernal's code leave unchanged (e.g. CHROUT preserves X and Y). (For a subroutine py8dis can follow, they're as well as what it works out itself.) After a subroutine's label, indented (before any other comments there), an "On Entry" note says what it reads (its inputs), with what's known about each from all the calls (see above): a register's value, a few values or a range (`Y: 0`, `A: 1 or 2`, `X: 0 to 9`) or a flag (`C: clear`), and then, on one line, those about which nothing more is known (`A is an input`, or e.g. `A, X and C are inputs`); and the same for the bytes of zero page it reads, named as the code names them (`count: 3`, then e.g. `ptr and ptr+1 are inputs` on a line of their own). Since a byte of zero page can have different names in different parts of the code (e.g. with [`local_label()`](commands.md#local_label)), it's named as the subroutine names it: where it reads it, or else where it uses it elsewhere, or, if only a subroutine it calls reads it, as that one does (and for "On Exit", as the subroutine names the bytes it writes). An instruction with the byte's address as its operand names it first; then the high byte of a pointer the subroutine reads or writes through (e.g. `lda (ptr),y`) is named by its own name there, if it has one (a local label, a name given with `label()`, or an optional label), or else as the pointer's name plus one (e.g. `ptr+1`, or `source+1` where a local label names the pointer `source` there); an indexed operand (e.g. `lda table,x`) names a byte only if nothing else does, since it may not use that byte at all. An "On Exit" note says what it leaves behind that the code after a call to it relies on: a register's value or a flag (`C: clear`), or a byte of zero page it writes (`count: 0`), and then, on one line, the registers and flags it doesn't change (`X is preserved`, or e.g. `X, Y and C are preserved`), when something after a call reads them before changing them. (With `config.set_subroutine_notes_all(True)`, it lists everything it leaves, whether or not anything reads it, and how many bytes of the stack it uses after its return address, with the subroutines it calls, e.g. `Stack: 6 bytes`.) An instruction isn't taken to be redundant (see below) because of what all the calls to its subroutine happen to agree on (see [Redundant instructions](#redundant-instructions)).

What a subroutine reads is what it reads before changing it, following values as they're moved: a register copied to another (`tax`) is read when the copy is, one pushed is read when it's pulled back and read, and a byte of zero page loaded into a register (`lda count`) is read when the register is, so e.g. `lda count : pha : ... : pla : sta count`, which saves it and puts it back, doesn't read it. A compare, ADC, AND etc. reads the byte, as does INC, ROL etc., and `lda (ptr),y` reads both bytes of the pointer. A value that's still in a register when the subroutine returns is read if the code after a call reads that register (e.g. A after `lda count : rts`).

What's read is found by following the code (from the subroutine's start, or from after each call to it): on through labels, both ways at a conditional branch (only on at the target of one that's always taken, rather than into the code after it, and only on into the code after one that's never taken), on at the target of a JMP or BRA, and over a call to a subroutine whose summary is known (or that `subroutine()` declares what it preserves), counting what that subroutine reads (found in the same way from its start, three calls deep), and what it gives back (e.g. `txa : rts` gives back X in A). At an RTS, the code goes on after each call to the subroutine it returns from (and to those that jump into it), so e.g. a subroutine that a caller's caller relies on to keep X keeps the note; for an "On Entry" note, only what the subroutine has moved goes on, so a register it leaves as it was isn't one of its inputs. It stops at an RTI, an indirect jump, a call or an instruction whose effects aren't known, or an RTS whose callers aren't known. What each register and flag holds is followed, so a value read is the one it had at the start: a register copied (TAX etc.) is read where the copy is, and one pushed with PHA, PHX or PHY is read if it's pulled back and read (so `pha : … : pla : rts` doesn't read A, but `txa : pha : … : pla : sta` reads X). After a TSX, the stack read or written through X (while X is what the TSX gave it) is what was pushed there: `tsx : lda $0102,x` after `pha : txa : pha` gets what A held, and `sta $0102,x` changes what a later pull gets back (any other use of the stack with an index is taken to read, or change, everything pushed). The N and Z flags a copy or a pull sets hold what it copied (so `tax : beq` reads A), BIT doesn't read A but the Z flag it sets holds it (so `bit flag : bvc` doesn't read A, but `bit mask : beq` does), and a flag saved with PHP is read if it's read after the matching PLP. Where the code stops at a call or instruction whose effects aren't known, a value moved into another register or pushed is taken to be read there (e.g. `tax : jsr unknown`).

A subroutine whose `subroutine()` gives its own `on_entry` or `on_exit` notes doesn't get those notes. `config.set_subroutine_exit_uses(True)` adds where each thing noted is read, to check a note by: for "On Entry", the instruction that reads it, e.g. `A: &3001 cmp`; for "On Exit", each call whose code after it reads it, then the first instruction there that does, e.g. `X: &2005 -> &2009 txa`, or the call there whose subroutine reads it, and where, e.g. `X: &2005 -> &2009 jsr -> &3001 stx`, or the RTS the code returns through, and where it's read after the call, e.g. `X: &2005 -> &2010 rts -> &2203 stx`. `config.set_subroutine_summaries(False)` turns this off (nothing is known after a JSR).

Also, for the 6502:

- each of A, X and Y is known as the set of values it could have (see `py8dis/valuesets.py`), so a register can be partly known: e.g. after `and #$0f` it's 0 to 15, after `ora #$80` it's $80 or more, and after `asl` it's even. AND, ORA and EOR with an immediate value (and AND and ORA with a byte of memory whose value isn't known, which keep the bits of A that are clear, or set, in all its values: so `lda #$40 : ora table,x` leaves A non-zero), the shifts and rotates of A, INX, DEX, INY, DEY (and the 65C02's INC A and DEC A), ADC and SBC with an immediate value, and the transfers work out exactly the values it could have afterwards, and each flag they set is known when it's the same for all of them: e.g. N is clear after `lsr`, Z is clear after `ora #1`, C is clear after `and #$7f : asl`, and V is clear after `and #$0f : adc #$10`. So after `cmp #$cf : bcc skip : asl`, A is one of the even values $9E to $FE (and C is set), and a value can wrap round: after `ldx #16 : loop: … dex : bpl loop` X is 0 to 16 at the loop and $FF after it;
- after a compare with an immediate value and a BCS or BCC that isn't taken, the register is less than the value (C clear) or at least it (C set): e.g. after `cmp #7 : bcs skip` A is 0 to 6. What a compare says is forgotten once the register changes, e.g. after `cmp #7 : lda $70 : bcs skip`;
- after a transfer (TAX, TAY, TXA or TYA, or the 6510's LAX), the two registers hold the same value until either changes, so what a branch that isn't taken shows about one of them is true of the other too: e.g. after `tax : cmp #$13 : bcs skip`, X is 0 to 18 as well as A (so a jump table that X indexes can be marked), and after `tay : bne skip`, A is 0 as well as Y. After `txa : tay`, all three are the same. A subroutine that doesn't change two registers that were the same before a call to it leaves them the same;
- a compare with an immediate value sets each flag when it's the same for all the values the register could have: e.g. after `and #$0f`, `cmp #$10` clears C (A is less than $10). ADC and SBC with an immediate value are only worked out when D is known to be clear (in decimal mode the result is different);
- a rotate of memory puts C into bit 7 or bit 0: so `sec : ror flag` sets N (and clears Z), and LSR of memory always clears N;
- after a conditional branch that isn't taken, its flag is known;
- after a BNE that isn't taken, so is the register whose result set Z: it's 0 after e.g. `dey : bne loop` or `lda $70 : bne skip`, and after a compare with an immediate value it's that value, e.g. A is $7B after `cmp #$7b : bne skip` (and X is 3 after `cpx #3 : bne skip`);
- after a BEQ that isn't taken, that register isn't that value: e.g. A is 1 after `and #1 : beq skip`;
- after a BPL or BMI that isn't taken, bit 7 of the register whose result set N is known, e.g. A is $80 or more after `lda $70 : bpl skip`;
- where code can come from more than one place (see above), a register could have any of the values it could have on any of the ways in: e.g. 0 or $80 after `lda $70 : bmi neg : lda #0 : beq done : neg: lda #$80 : done:`;
- a branch to the next instruction says nothing.

On the 6502, zero page is known in the same way: the set of values each byte could have, from what the code stores there. It's taken that nothing else (e.g. an interrupt) changes it while the code runs, except in a loop (see below).

- A store (STA, STX, STY, or the 65C02's STZ) gives the byte the register's values (or 0), and a load (LDA, LDX or LDY) from a byte whose values are known gives the register those values, with N and Z. INC, DEC, ASL, LSR, ROL and ROR of a byte whose values are known work out its values afterwards, with N, Z (and C). AND, ORA, EOR, ADC, SBC, CMP, CPX, CPY and BIT with a byte whose value is known work as they do with an immediate operand, and BIT also sets N and V from bits 7 and 6 of it. So e.g. after `lda #$ff : sta count : inc count`, a `beq` is always taken, and after `lda #$0f : sta mask : … lda $70 : and mask : tax`, X is 0 to 15.
- The byte can be given as zero page, as an absolute address in zero page, indexed by a register whose value is known (e.g. `sta $90,x` after `ldx #2` writes $92), or through a pointer in zero page whose bytes are known (e.g. `lda (ptr),y` after `lda #<table : sta ptr : lda #>table : sta ptr+1`). A write whose address isn't known (e.g. `sta $90,x` with X not known, or `sta (ptr),y` with the pointer not known) forgets every byte it could write, and any other write (e.g. TSB, or the 6510's SAX or DCP) forgets the byte it writes.
- After a JSR to a subroutine in the code, a byte the subroutine never writes (counting the subroutines it calls) is as it was before the call, and a byte it writes is what's known at its RTSs. If it could write anywhere in zero page (through a pointer or with an index it doesn't know), nothing is known afterwards. After a call to code outside the binary (e.g. an OS routine), nothing is known about zero page unless its [`subroutine()`](commands.md#subroutine) gives `zero_page_written`, the addresses it may write: then the rest are as they were before the call. [`acorn.bbc()`](machines/acorn.md) gives &90 to &FF (the OS's and the filing systems' part of zero page) for OSWRCH, OSASCI, OSNEWL, OSRDCH and OSBYTE (and the Master's VDUCHR, NVWRCH and NVRDCH), so what's known about &00 to &8F is kept after a call to them; not for OSWORD, OSFILE, OSARGS, OSGBPB or OSCLI, which write to a control block that can be in zero page, or can run anything. (For a subroutine in the code, it limits what py8dis works out.) Nothing is known about zero page at a label where nothing about the registers is known (see above), e.g. at an entry point; at the start of a subroutine, it's what all the calls agree on.
- At the start of a loop, the only bytes known are those the loop writes and the pointers it uses (e.g. `ptr` for `sta (ptr),y`): code that waits for a byte to change, e.g. `lda #$e0 : sta flag : loop: lda flag : bmi loop`, waits for an interrupt to change it, so its `bmi` isn't taken to be always taken.
- Bytes in I/O (see [`io_range()`](commands.md#io_range)) aren't tracked, nor (on the C64, C128 and Plus/4) the 6510's port at $00 and $01.

What's known about zero page is shown in the CPU state (`config.set_show_cpu_state(True)`) after the flags, for each byte with a hex digit known, e.g. `[70]:05 [71]:2-`, and in the JSON output (see [json-format.md](json-format.md)). It's used as what's known about the registers is (e.g. for `; ALWAYS branch`, and for jump tables and data tables), and a loop that sets memory through a pointer whose bytes are known says where, e.g. `; Clear 256 bytes of memory from buffer onwards` rather than "from (ptr) onwards". Where the pointer was set with immediate loads in the code that runs on into the loop (back as far as a write whose address isn't known, or a JSR to a subroutine that may write the pointer: a call to one that doesn't, in the code or declared with `zero_page_written`, doesn't stop it), e.g. `lda #0 : sta ptr : lda #4 : sta ptr+1`, they're written as the low and high bytes of the label where it points (`lda #<buffer`).

The state is shown like this: `A:0- X:-- Y:00 n---Zc`, where each register is shown as two hex digits, with `-` for a digit that the values it could have don't all agree on (so `0-` is a value from 0 to $0F), and each flag is upper case if it's set, lower case if it's clear, `-` if it isn't known, or `?` if it's unknown but follows from a compare (a BNE that isn't taken then says C is set). The JSON output has the bits that the values of a register that's partly known all agree on, e.g. `"a_bits": "0000----"`.

What's known is used for comments, which are all on by default:

- a register's value, when an instruction changes it to one that's known, e.g. `; Y=1` on the `iny` of `ldy #0 : ... : iny`;
- an ADC with carry set, or an SBC with carry clear, e.g. `; Carry is set, so adding 4` on the `adc #3` of `cmp $71 : bne skip : adc #3`;
- a conditional branch that's always taken, `; ALWAYS branch`, e.g. the `bmi` of `ora #$80 : bmi skip`;
- a rotate with the carry known, `; Rotate in a set bit` or `; Rotate in a clear bit`, e.g. `sec : ror flag`; and a rotate or shift of A whose bit shifted out is known, e.g. `; Shift clear bit out (clears carry)` on the `asl` of `and #$7f : asl : adc #1`, but only if the carry is relied on afterwards: an instruction reads it (ADC, SBC, ROL, ROR, BCC, BCS or PHP) before anything sets it (so not on the first two of `asl : asl : asl`, nor before a jump, call or return, e.g. the RTS of the RTS trick);
- where a register whose value is known was set well before (more than four instructions back, or before a label, e.g. round a loop), the value a store stores, e.g. `; A=0` on the `sta table,y` of `lda #0 : tay : loop: sta table,y : iny : bne loop`, and the index of an indexed instruction, e.g. `; Offset Y=$11` on `sta (ptr),y` (not just after `ldy #$11`, where it's plain). A value isn't said again while it's the same and there's no label in between, e.g. only the first of `stx a : stx b` says `; X=0`.

An immediate operand that the code itself changes (self-modifying code, e.g. `sta modified+1 : ... modified: ldx #0`) isn't taken to be known: the instruction is treated as if its operand came from memory. That's any operand that an instruction in the traced code writes to with an address (zero page or absolute, not indexed or indirect).

For the 8080, A to L, SP and the flags S, Z, P, CY and AC are tracked.

For the Z80, the registers (including IX, IY, their halves, I and the alternate set) and the flags S, Z, H, P/V, N and C are tracked. As on the 6502, an 8 bit register is known as the set of values it could have: e.g. after `and $0f`, A is 0 to 15, whatever it was; after `cp 10 : jr nc,big` falls through, A is 0 to 9 (and after `jr z` falls through after `dec b`, B isn't 0); at a label two ways into which have A 4 and 5, A is 4 or 5; and the flags are known when every value gives the same (e.g. the carry after `cp 10` with A 0 to 9). The arithmetic and logic with a value that's known (`add a,n`, `sub n`, `and n`, `cp n` and so on), INC, DEC, the rotates and shifts, CPL, NEG, BIT, RES and SET work out the set of results; a conditional jump, return or DJNZ says something about the register the flags were last set from (A after `cp n` or `and n`, the register after `inc` or `dec`). A register pair (BC, DE, HL, IX, IY and the alternate set's) can also be known to be one of a few 16 bit values (up to 8), e.g. HL is $4000 or $5800 at a label two ways into which load each, which INC, DEC, `add hl,rr` and EX DE,HL and EXX follow (anything that writes one of its halves leaves only what's known about the halves). A set that keeps changing round a loop is given up on after a few times round. The state is shown like this: `A:41 BC:12-- DE:---- HL:---- IX:---- IY:---- SP:---- sZh-nc`, where `--` is a byte that isn't known (and e.g. `0-` one whose values all have the same high hex digit), and a flag is upper case if it's set, lower case if it's clear, or `-` if it isn't known. Also:

- memory isn't tracked, so a value loaded from memory isn't known;
- after a conditional jump or return that isn't taken, its condition is known to be false (e.g. Z is set after `jr nz` falls through), as is B after DJNZ (it's 0), and BC after LDIR (0);
- a loop comment for LDIR and the like gives a count that's one of a few values as those, e.g. `; Copy 16 or 32 bytes of memory from l6000 to l7000`.

As for the 6502 (see above), what's known at a label is what all the ways into it agree on: the instruction before it, if the code runs on into it, and the jumps to it (JR, JP and DJNZ; for a conditional one, with its condition met: e.g. Z is clear at the target of `jr nz`), worked out until it settles, round loops; and at the start of a subroutine, what all the CALLs and RSTs to it agree on (with `config.set_subroutine_entry_states(True)`, the default), e.g. HL is $4000 if every call does `ld hl,$4000` first. Nothing is known at an entry point, a label that an expression names, or one that anything else refers to (e.g. `ld hl,(label)`) or nothing refers to. A conditional jump whose condition is known to be met is commented `; ALWAYS branch`, and nothing is known on after it.

After a CALL or RST to a subroutine in the code, what's known is what the subroutine leaves behind, whoever calls it: what it doesn't change (counting what it saves with PUSH and gets back with POP, the alternate set it uses between two EXXs, and the subroutines it calls and jumps into) is as it was before the call, a register it leaves holding another's value (e.g. `ld a,b : ret`) holds that register's value from before the call, and the rest is what's known at all its returns (including RET cc, with its condition met), e.g. A is 0 after a call to `xor a : ret`. After CALL cc, it's what both ways agree on. A jump to code outside the binary, or JP (HL), JP (IX) or JP (IY), at the end of a subroutine is taken to return to its caller. Nothing is known after a call to a subroutine whose use of the stack py8dis doesn't follow (one that pops more than it pushed, e.g. its return address, returns with something still pushed, changes SP, uses EX (SP),HL on its return address, or ends with RETI or RETN), or that calls one, nor after a call to code outside the binary (e.g. a ROM routine), or to a subroutine with a hook, except for the registers its [`subroutine()`](commands.md#subroutine) declares `(preserved)` in its `on_exit` (a register, e.g. `'b'`, a pair, e.g. `'hl'`, or `'f'` for the flags).

After a subroutine's label, indented, an "On Entry" note says which registers and flags it reads before changing them, with what's known about each from all the calls (e.g. `HL: $4000`, `carry: set`, or for a register known to be one of a few values, `A: 1 or $ff`, `A: $20 to $7f` or `HL: $4000 or $5800`), and then, on one line, those about which nothing is known (e.g. `A and BC are inputs`); and an "On Exit" note says what it leaves behind that the code after a call to it relies on: a value known at all its returns (e.g. `A: 0`, `carry: clear`), and then, on one line, the registers and flags it doesn't change, when something after a call reads them (e.g. `BC and DE are preserved`). A pair whose two halves are both noted is written as the pair (e.g. `HL`), the flags as words (`carry`, `zero`, `sign`, `parity/overflow`, `half carry` and `subtract`), and those of the alternate set with a `'` (e.g. `HL'`). What it reads is followed as for the 6502: a register copied to another (e.g. `ld a,b`) is read when the copy is, and one pushed when it's popped (into any pair) and read, so `push bc : ... : pop bc` doesn't read BC. On the ZX Spectrum (with [`spectrum.spectrum48()`](machines/spectrum.md)), IY isn't noted, since the ROM keeps it fixed. With `config.set_subroutine_exit_uses(True)`, the notes also say where each thing noted is read (e.g. `BC: $8002 -> $8006 ld`).

## Jump tables

On the 6502, py8dis finds jump tables itself when it knows the possible values of the index (from the code before it, in the same straight run: see above), and marks each entry as the address of code, as [`code_ptr()`](commands.md#code_ptr) would: the code is traced, and each entry is written as its label, with a comment before the table. E.g. in

```
    cmp #7
    bcs bad
    asl
    tax
    lda table+1,x
    pha
    lda table,x
    pha
    rts
```

X is 0, 2, ... or 12, so the table has 7 entries (each the address minus 1, for the RTS). The ways of jumping through a table it finds:

- the RTS trick: pushing the high byte, then the low byte, then RTS;
- storing the address and jumping through it: `lda lo,x : sta ptr : lda hi,x : sta ptr+1 : jmp (ptr)`;
- storing the address in the operand of a JSR or JMP that follows (self-modifying code);
- storing the address in a vector that a `jmp (vector)` somewhere else in the code jumps through, e.g. OS 1.20's `lda lc4aa,x : sta l035d : lda lc4ab,x : sta l035e` for its plotting routines, with `jmp (l035d)` in another subroutine. This is only taken to be a jump table if the code does nothing else with the vector than store to it, load it or compare it (OS 1.20 checks which routine is there with `ldy l035e : cpy #$c5`): not if it changes it (e.g. `inc vector`), does arithmetic with it, indexes from it (`lda vector,x`) or uses it as a pointer in zero page (`lda (vector),y`), which would make it more likely to hold the address of data. Its comment says what it's for, e.g. "A jump table of 2 entries (for the JMPs through $035d)". No note is printed for one that can't be marked;
- the 65C02's `jmp (table,x)`.

The low and high bytes can be in two tables, or together as words. A table isn't marked if any of its bytes is already classified or has an expression (so a control file can mark it itself, e.g. with [`rts_code_ptr()`](commands.md#rts_code_ptr)), if its entries overlap, if an entry points into the table or into an instruction or data, or if the index has more than 64 possible values. The index must be bounded by code that py8dis can follow to the table, including through the branches to labels on the way (see above), e.g. `cpx #10 : bcc ok : ... ok: lda table,x`, or a loop's counter, or, for an index at the start of a subroutine, by all the calls to it (e.g. `cmp #7 : bcs bad : tax : jsr dispatch`, with the table in `dispatch`). For the RTS trick, the code that pushes the address can be before a label that the code runs on into, e.g. an RTS that's also a branch's target (`return`), as well as in the same run of code as the RTS. `config.set_find_jump_tables(False)` turns it off.

When py8dis finds a jump through a table but can't mark it because what the index can be isn't known (or it can be more than 64 values), it prints a note (to stderr) after tracing, with how many entries the table seems to have and the lines that would mark them, ready to paste into the control file:

```
note: &a99d: the RTS there jumps through a table (the low bytes at &a99e and the high bytes at &a9a7, indexed by X), but what X can be isn't known. It seems to have 9 entries; to mark them, put this in the control file:
    for i in range(9): rts_code_ptr(0xa99e + i, 0xa9a7 + i)
```

The entries counted are those from the first index (0, or the lowest value the index can have; for a table of words, the index goes up in twos) for as long as each looks like an entry: its bytes aren't classified yet, and it points to the start of an instruction (or to an opcode that isn't classified yet, other than BRK), not into the table. A table of low bytes can't run into the table of high bytes. Nothing is printed unless there are at least two such entries, so a table the control file already marks (or one whose entries are mixed in with other data, such as the names in a command table, starting with that data) gets no note. It's only a suggestion: check that the entries are right before using it. `config.set_jump_table_suggestions(False)` turns the notes off.

### Jump tables on the Z80

On the Z80, py8dis finds jump tables from how the code works out the address it jumps to, following each straight run of code with what the registers hold as a table's address plus an index, rather than as values. E.g. in

```
    cp 3
    ret nc
    add a,a
    ld e,a
    ld d,0
    ld hl,table
    add hl,de
    ld a,(hl)
    inc hl
    ld h,(hl)
    ld l,a
    jp (hl)
```

HL holds the word at `table` plus 0, 2 or 4, so the table has 3 entries, which are marked as for the 6502 (with a comment, e.g. "A jump table of 3 entries (for the JP (HL) at $8025)"), and the `ld hl,nn` that loads the table's address is written as its label. The jump can be JP (HL), JP (IX) or JP (IY), or a RET with the address pushed before it (after `push hl` or `ex (sp),hl`, or another register pair, or with other instructions in between, e.g. `push hl : ld hl,(k_cur) : ret`), or a jump to a subroutine that returns to the address pushed before it (e.g. `push hl : jp po_fetch`, where the subroutine's use of the stack is known: see [below](#what-py8dis-knows-about-the-registers)); the table's bytes can be read through HL, BC, DE, IX or IY (e.g. `ld l,(ix+0)`), as words or as low and high bytes in two tables. A table can also be of one-byte offsets, each from itself to where it points, as in the ZX Spectrum's ROM: e.g. after `ld hl,table : add hl,de : ld e,(hl) : add hl,de` (with D 0), HL holds the address of the entry plus the byte there. Each entry is written as `label - $`, with a comment, e.g. "A jump table of 9 offsets (for the RET at $0f9f), each the offset from itself to where it points" (the Spectrum ROM's editing keys and control characters are found this way, though `spectrum.rom()` marks them itself). What the index can be comes from the run:

- a value read from memory, or a register that isn't known where the run starts, can be anything;
- `and n` leaves only the bits of n;
- `cp n` followed by a jump, return or call away from the run on the carry leaves it less than n (if the run goes on with the carry set) or at least n;
- `add a,a`, `sla a`, `srl a`, `inc a`, `add a,n` and the like change its values to match, as does `add hl,hl` for an index in a register pair.

A call keeps what the subroutine called doesn't change (see [below](#what-py8dis-knows-about-the-registers)), and nothing else. If where the table is isn't known from the run alone (e.g. `ld hl,table1 : jr dispatch` and `ld hl,table2 : dispatch: …`), each way into the run is followed (the code that runs on into it, and each jump to it, each from the start of its own run), and each table found is marked, with the index's values from the ways that lead to it, unless code can come there some other way (e.g. it's an entry point). As for the 6502, a table that can't be marked because what the index can be isn't known gets a note with the lines that would mark the entries it seems to have (with entries that point to 0 or $FF, more likely padding, not counted), e.g. `for i in range(0, 116, 2): code_ptr(0x0d5b + i)`. A table's entries don't run into another table that's found. `config.set_find_jump_tables(False)` and `config.set_jump_table_suggestions(False)` turn them off.

## Data tables

On the Z80, tables of bytes (and words) are found in the same way as jump tables (see [above](#jump-tables-on-the-z80)): a byte read, written or changed at a table's address plus an index whose values are known is part of a table, e.g. after `and 7 : ld c,a : ld b,0 : ld hl,masks : add hl,bc : ld a,(hl)`, the 8 bytes at `masks` ("A table of 8 bytes, indexed by BC (0 to 7), read at $33ac"), which is marked as described below for the 6502, and the `ld hl,nn` is written as the table's label. A table of pointers is found the same way, where the code reads an entry and then uses it as a pointer in the same run of code (reads or writes through it, or copies from it with LDIR or the like), e.g. `ld hl,messages : add hl,de : ld a,(hl) : inc hl : ld h,(hl) : ld l,a : ld a,(hl)`: each entry is marked as the address of data, as [`data_ptr()`](commands.md#data_ptr) would (written as its label), with a comment, e.g. "A table of 4 pointers (for the LD at $8108)", as for the 6502 (with at most 64 entries). So is a table of one-byte offsets to data (see above), e.g. `ld hl,table : add hl,de : ld e,(hl) : add hl,de : ld a,(hl)`, each entry written as `label - $` ("A table of 3 offsets (for the LD at $807b), each the offset from itself to where it points").

On the 6502, after tracing, py8dis also marks the tables of data that the code reads or writes with an index whose possible values it knows (at least two of them, and fewer than 120: more usually means the index wasn't known before something that only halves it or rules out a value, e.g. 0 to 127 after a BPL, or all but $61 after `cpy #$61 : bne loop` when the loop calls an OS routine):

- **Tables of pointers:** where the code copies an entry into zero page and uses it there, e.g. `lda lo,x : sta ptr : lda hi,x : sta ptr+1 : ldy #0 : lda (ptr),y`, each entry is marked as the address of data, as [`data_ptr()`](commands.md#data_ptr) would: written as the label it points to (without tracing anything there), with a comment before the table, e.g. "A table of 4 pointers (for the LDA at $2068)". As for jump tables, the low and high bytes can be in two tables or together as words, the code must be in one straight run (with no JSR between the stores and the use), and a table isn't marked if any of its bytes is already classified or has an expression, if its entries overlap, or if the index has more than 64 possible values.
- **Tables of bytes:** for each instruction that uses `table,x` or `table,y`, the table is the bytes from the least value the index can have to the greatest, with a comment before it saying how many there are and how the code uses them, e.g. "A table of 17 bytes, indexed by X (0 to 16), read at $fe01" (for all the instructions with that operand: read, written or changed, e.g. by INC). The same goes for `(ptr),y` where the pointer's bytes in zero page are known (see above): the table gets a label where the pointer points, and if the pointer was set with immediate loads in the code that runs on into the instruction (e.g. `lda #$92 : sta ptr : lda #$20 : sta ptr+1`), they're written as the label's low and high bytes (`lda #<l2092`), as for a loop (see above). A pair one byte apart whose index goes up in twos from 0 (e.g. `lda table,x : … lda table+1,x` after `asl : tax`) is a table of words. Tables can overlap (each gets its own comment). A table any of whose bytes isn't loaded, is already classified or has an expression is left alone.

The bytes of the tables of bytes are classified as bytes (or words), so the bytes after a table start on a line of their own, and no string is found in or across one, e.g. `"ON["` among a table of addresses' high bytes. In a table that looks like text, its runs of at least three printable characters are strings instead, and the rest of it bytes (so it still ends where the table does): one with a run of at least four letters, digits or spaces with at least three letters, each word upper case, lower case or capitalised (e.g. `PRINT `, `Library` or `0123456789ABCDEF`, but not `3DUfw`), in the session's text encoding. `config.set_find_data_tables(False)` turns this off.

A table of addresses that's already marked (e.g. by [`wordentry()`](commands.md#wordentry) or [`code_ptr()`](commands.md#code_ptr) in the control file) may be too long, so that its last entries are really other data, and the code they seem to point to is traced when it isn't code. When the code reads a table of data, with an index whose values are known, that starts inside such a table (at an entry other than the first) and runs on past its end, with more of it past the end than in it, into bytes that aren't classified, py8dis prints a note saying how many entries the table has if it ends where that data starts:

```
note: &8826: the table of addresses marked from here may be too long: it has 117 entries, but the code reads &890a (its 115th entry) to &894e, past its end, as a table of data (at &8ae3, with X 1 to 69). If the table ends at &890a, it has 114 entries.
```

(That's what basic4's control file had, with `wordentry(0x8826, 117)`.) This is part of finding data tables, so `config.set_find_data_tables(False)` turns it off too.

Tracing runs on past every conditional branch, even one that turns out to be always taken (see above), so the bytes after such a branch can be traced as code when they're data. Once the CPU states are known, py8dis takes that code back, as data, when the code reads those bytes as a table and, as code, they run straight into an opcode that doesn't exist (or, on the 6510, one that halts the CPU), all within the table. E.g. in OS 1.20, `tay : beq loop` (Y is 0) is followed by `a1 00 22 11 00 88 cc`, which `ora table,y` reads with Y from 0 to 6: as code it was `lda ($00,x)`, then $22, which isn't an opcode. It's then marked as a table like any other. Only instructions that just read or write memory, or change the registers, are taken back (a branch, jump, call or return could be real code, e.g. code that's copied somewhere else before it runs), and only if nothing jumps, calls or branches to any of their bytes and none is an entry point. This is part of finding data tables, so `config.set_find_data_tables(False)` turns it off too.

## Code that nothing traced reaches

On the 6502 and the Z80, after tracing, py8dis looks through the bytes that nothing has classified for code that nothing traced reaches (e.g. code that a table of addresses the control file doesn't mark points to, or a command table whose addresses are high byte first), and prints a note listing what it finds, with the lines that would trace it:

```
note: these bytes look like code, but nothing traced reaches them (they call subroutines that the code calls, or jump or branch to code). If they're code, put this in the control file to trace them:
    entry(0xe043)   # to $e04d: calls $e03a, and goes to $e03a and $e040
    entry(0xe342)   # to $e376: calls $e03a, $e043, $e045 and $fff4, and goes to $e310
```

Bytes look like code if, starting where code could start, they decode one documented instruction after another (not BRK on the 6502, nor NOP or RST $38 on the Z80, which are more likely to be padding), with each branch (on the Z80, JR, JR cc, DJNZ and JP cc) going within them or to the start of an instruction, until a return or an unconditional jump (RTS, RTI, JMP or BRA; RET, RETI, RETN, JP, JR or JP (HL)), going on past one that a branch before it jumps over, or into code that's traced, with at least 4 instructions; and if they call subroutines that the code calls (2 points for each JSR, CALL or RST to one), jump to code (2 for each JMP or JP) or branch to code (1 for each branch), for at least 3 points. A call or jump into other bytes that look like code counts too. Code could start at a label, after a return or a jump (or bytes that could be one: on the 6502 $60, $40, or a zero, e.g. the end of an error message after a BRK, or $4C, $6C or $7C three bytes before; on the Z80 $C9 or a zero, $18 two bytes before or $C3 three bytes before), after something classified that isn't an instruction that runs on, or where other bytes that look like code end. It's only a suggestion, since it's a guess: check the code before using the line (the start given is where the bytes first look like code, which can be after the real start, e.g. after an instruction that jumps over a JMP). The 6502 examples got notes for OS 1.20 (its `*BASIC` and `*FX` code, among others, reached from its command table, whose addresses are high byte first: its control file now marks the table), and still get them for ANFS 4.18, Open ROMs and Starship Command (its unused title screen code); the Z80 examples get none. `config.set_untraced_code_notes(False)` turns them off.

## Redundant instructions

For the 6502 and the Z80, an instruction whose results are never used is commented `; Redundant instruction?`. That's when every register and flag it changes is changed again before anything reads it, e.g. `lda foo` just before `pla`, or `lda foo : and #3` before `lda bar` (both are redundant), or `sec` before `cmp`. On the 6502, an instruction without an operand is also redundant if what it would change is known for certain to be that already (see above): e.g. `sec` after `cmp #10 : bcc less` (the carry is already set), or `tay` when A and Y are both 0 (and the flags already agree). A load of a constant that happens to equal the register isn't counted, since the constant may mean something else (e.g. `ldx #>handler`). This can point to a bug, or to code that was left behind. `config.set_redundant_instruction_comments(False)` turns it off.

It's only looked for within a straight run of code: a label, a branch, a call or the end of the run counts as reading everything.

On the 6502, at the start of a subroutine (or another place that a JSR, JMP or BRA goes to), what's known can be only what all the calls to it happen to agree on (see above). An instruction there that would be redundant only because of that (what it changes isn't changed by any instruction before it in the run) is commented `; Technically not needed, given the existing callers` instead, e.g. `clc` at the start of a subroutine that every call calls with the carry clear, or `lda #0 : tay` when every call has Y 0 already. It isn't redundant, since a new call might not do that, so what it reads still counts as read.

On the 6502, only instructions that just change registers and flags can be redundant: loads, transfers, arithmetic and logic, compares, shifts of A, CLC, SEC and CLV. An instruction isn't redundant if it reads memory mapped I/O (see [`io_range()`](commands.md#io_range)), or reads an address that isn't known (an indirect load), or if code jumps into the middle of it (the BIT trick, e.g. `bit $02a9` skipping `lda #2`).

On the Z80, the same is done, e.g. `ld a,(hl)` just before `pop af`, or `scf` before `cp`. The instructions that can be redundant are: loads into registers (not `ld (hl),a` etc., nor `ld i,a` or `ld r,a`), INC and DEC of registers, arithmetic and logic, compares, rotates and shifts, BIT, RES and SET of registers, DAA, CPL, SCF, CCF, NEG and `ex de,hl`. IN isn't, nor is a read of memory mapped I/O; with any I/O named, a read through HL, BC, DE, IX or IY isn't either, since its address isn't known. A CALL, RST, jump or return (including `ret cc`) counts as reading everything.
