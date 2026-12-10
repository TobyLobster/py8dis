# Acorn: BBC Micro, B+, Master, Electron and Atom

For a program for one of Acorn's 6502 machines, add this after `load()`:

```python
from commands import *
import acorn

load(0x1900, "game.bin", "6502")
acorn.bbc()
entry(0x1900)
go()
```

Use `acorn.bbc()` for the BBC Micro, `acorn.b_plus()` for the B+, `acorn.master()` for the Master (load it with the CPU `"65C02"` if it uses the 65C02's instructions) and `acorn.electron()` for the Electron. For the Atom, see [below](#the-acorn-atom).

The output is for beebasm by default; for Baron, its successor, run the control file with `--baron` (see [assemblers.md](../assemblers.md#baron)). Any of the other 6502 assemblers works too.

## What it does

**Names the OS calls.** The MOS's entry points get their names, in capitals as in Acorn's documentation: `OSWRCH`, `OSBYTE`, `OSWORD`, `OSFILE`, `OSCLI`, `OSASCI`, `OSNEWL`, `OSRDCH`, `OSARGS`, `OSBGET`, `OSBPUT`, `OSGBPB`, `OSFIND`, `GSINIT`, `GSREAD` and the rest (with `OSWRSC` on the B+ and Master). `config.set_upper_case_os_calls(False)`, before `acorn.bbc()`, gives `oswrch` etc. Like all the machine names, they're only in the disassembly if the program uses them.

**Comments the OS calls.** Each call is commented with what it does, when the registers are known. The number in A is named, and the address of a parameter block in X and Y is written with its label:

```
    lda #osbyte_set_user_flag
    ldx #&22
    ldy #0
    jsr OSBYTE              ; Set user flag byte to 34
    lda #osword_read_clock
    ldx #<osword1block
    ldy #>osword1block
    jsr OSWORD              ; Read system clock
    lda #&41
    jsr OSWRCH              ; Write character 65
```

**Says what the OS calls preserve.** As the Electron User Guide gives it, OSWRCH, OSASCI and OSNEWL leave A, X and Y as they were, OSRDCH leaves X and Y, and all of them clear D (their `on_exit`, see [`subroutine()`](../commands.md#subroutine)). So what's known before a call to one of them is still known after it: e.g. in a loop that prints a message with `lda message,y : jsr OSWRCH : iny : cpy #5 : bne loop`, Y is 0 to 4 at the load (so the message is a table of 5 bytes, see [cpus.md](../cpus.md#data-tables)) and 5 after the loop, and `lda #65 : jsr OSWRCH : jsr OSWRCH` writes 65 twice. And since the OS and the filing systems use only &90 to &FF of zero page (the Advanced User Guide gives &00 to &8F to the current language and the user), OSWRCH, OSASCI, OSNEWL, OSRDCH and OSBYTE (and the Master's VDUCHR, NVWRCH and NVRDCH) are declared to write only there (their `zero_page_written`), so what's known about &00 to &8F before a call to one of them is still known after it (see [cpus.md](../cpus.md#what-py8dis-knows-about-the-registers)).

**Says that BRK doesn't return.** A BRK raises an error (with the error number and message after it), so tracing stops there, and a subroutine with a BRK in it is still understood (see [BRK on the 6502](../cpus.md#brk-on-the-6502)).

**Decodes VDU sequences.** The characters the code writes with OSWRCH are decoded as VDU commands, however A is set: e.g. `; Select mode 7` before `lda #22 : jsr OSWRCH : lda #7 : jsr OSWRCH`, or `; Position text cursor at (X,Y)`, `; PLOT 69,640,512` (PLOT 4 and 5 as BASIC's `; MOVE 640,512` and `; DRAW 640,512`), `; Print "Hi"`, with a new line written after the text (CR and LF, or OSASCI's CR) at the end of it, in the quotes, as it's written (`; Print "Hi\r\n"` for CR then LF, `\n\r` for LF then CR, and `\n` for OSASCI's CR, which writes a new line), or otherwise on its own as `; Start a new line`. VDU 23,0, which sets a register of the 6845 CRTC, says what that does, e.g. `; Disable the cursor (CRTC register 10 = 32)`, `; Show a slow blinking cursor from scan line 0 (CRTC register 10 = 96)` or `; Set the characters displayed per row to 80 (CRTC register 1)`. A run of calls can start part way through a sequence that earlier code started, so this is a best guess: py8dis takes the way of reading the characters that explains the most of them (zeros, as VDU 0 does nothing, count as more likely to be parameters), preferring fewer, longer commands.

**Names the OS vectors** (`userv`, `brkv`, `irq1v`, `wrchv` and so on, with `wrchv+1` for the high byte), and **follows the code that sets them**: the address stored is traced as code, named after the vector (e.g. `handle_wrchv`), and the code is commented, e.g. `; Set write character vector to 'handle_wrchv'`. This is found from the values stored, so it works in any order, with any registers, and with other instructions in between. A vector with only one byte set to a known value has a comment on that store, e.g. `; Set the low byte of IRQ 2 vector to &00`.

**Names the hardware**, in FRED, JIM and SHEILA (&FC00-&FEFF), e.g. `crtc_address_register`, `system_via_ier`, `system_via_register_b`, for the machine's own hardware. The CRTC register numbers stored to `crtc_address_register` are named too. &FC00-&FEFF is marked as I/O (see [`io_range()`](../commands.md#io_range)).

**Says what stores straight to the hardware do** (the BBC Micro, B+ and Master; `acornhardware.py`). Games often write to the hardware themselves rather than through the OS, so each store of a known value is commented, on a line of its own before the code that does it: the store and the code that sets up its value (and, for the CRTC, the code that selects the register first; for a timer, the store of its low byte), as VDU sequences are. E.g. `; Disable the cursor (CRTC register 10 = 32)` goes before `lda #crtc_cursor_start : sta crtc_address_register : lda #32 : sta crtc_register_data`. The comments are:

- the CRTC, once a register has been selected: `; Disable the cursor (CRTC register 10 = 32)`, as for VDU 23,0; with a value that isn't known, `; Set the screen start address (high byte) to A (CRTC register 12)`;
- the video ULA's control register: `; Set video ULA control: 80 columns, 2 MHz clock, cursor segment 0`, as for OSBYTE &9A;
- its palette: `; Set palette entry 1 to physical colour 1 (red)` (the top four bits are the entry, the bottom four the physical colour EOR 7);
- the paged ROM select register: `; Page in sideways ROM 4`;
- the System VIA's port B, which sets a line of the addressable latch:
  - `; Enable the sound chip` and `; Disable keyboard auto-scanning`;
  - `; Turn the CAPS LOCK light on`;
  - C0 and C1, with `; Set the screen start for hardware scrolling to &3000 (C0 = 1, C1 = 1)` once both are known (one comment for two stores in a row that set both);
- the VIAs' interrupt enable and flag registers: `; Enable System VIA interrupts: vertical sync`, `; Clear all User VIA interrupt flags`;
- the auxiliary control and data direction registers: `; Set User VIA auxiliary control: timer 1 continuous, timer 2 one-shot`, `; Make bits 0 to 6 of System VIA port A outputs, and bit 7 an input`;
- the timers: `; Start User VIA timer 1 at 10000 (counting down at 1 MHz)` when the low byte was stored just before.

The System VIA's port A is the slow data bus, which the keyboard and the sound chip are on. A byte stored there and then sent to the sound chip (line 0 of the latch set low) is described as the SN76489 takes it: `; Silence tone 1 (sound chip byte &9F)`, `; Set tone 1's volume to 15 out of 15 (sound chip byte &90)`, `; Set the low 4 bits of tone 1's pitch to 10 (sound chip byte &8A)`, `; Set the high 6 bits of the pitch to 12 (sound chip byte &0C)`, `; Set the noise to white noise at the medium rate (sound chip byte &E5)`. A key's internal number stored there and read back (with keyboard auto-scanning off, bit 7 is set if the key is pressed) is `; Is the 'SPACE' key pressed? (reading the keyboard directly)`. A routine that does either with a register it's called with (straight code to an RTS, perhaps with a delay loop) gets a comment after its label, `; Write A to the sound chip (SN76489)` or `; Test whether the key whose internal key number is in X is pressed ...`, and a name, `write_a_to_sound_chip` or `test_key_x` (if nothing else names it); and each call to it with that register known gets the comment for its value, before the code that sets it.

A loop that sets CRTC registers from a table (storing each register's number to the address register and a byte of the table to the data register) gets e.g. `; Set CRTC registers 0 to 13 from the table at l3494` (or `... (their numbers from the table at l1260)`, or `... from the table of registers and values at l1fa6` for pairs), and each byte of the table says what it sets, e.g. `equb &28 ; Set the characters displayed per row to 40 (CRTC register 1)`. Only for registers the 6845 has (0 to 17).

A value counts only if it's known for certain. What an earlier store set (the CRTC register selected, a timer's low byte, C0 and C1, port A) is remembered through straight-line code, up to a label or a JSR. Loops that wait for one of the VIAs' interrupt flags say what it is, e.g. `; Wait until bit 1 of system_via_ifr is set (vertical sync)`.

**Comments calls to routines that wrap OSBYTE and OSWORD** (see `acornwrappers.py`). A routine that loads A (and perhaps Y) with immediate values and then calls OSBYTE or OSWORD (with JMP, or JSR then up to three compares and RTS), leaving X (and Y) to the caller, is often how a program tests keys. Each call to it whose caller loads X (and Y, for OSWORD's parameter block) with an immediate value is commented as the OS call it makes, as a direct call would be: `ldx #inkey_key_space : jsr inkey ; Is the 'SPACE' key pressed?`, `; SOUND command` with the parameter block's fields commented, `; Flush all buffers (X=0)`. A call whose X isn't known, or to a routine that sets every register itself, isn't commented (the call inside the routine already is).

**Says what loops wait for a key.** A loop that reads characters with OSRDCH (or OSBYTE &81 with a time limit), or tests keys with OSBYTE &81 (directly or through a routine that wraps it, with the result in X, Y or C), OSBYTE &79 or &7A, or the keyboard read directly through the System VIA's port A (on the BBC Micro and Master, in the loop or a routine it calls), until one of some is typed or pressed, gets e.g. `; Wait until 'K' or 'P' is typed (either case)`, `; Wait until '1' to '4' is typed`, `; Wait until SPACE to '~' is typed`, `; Wait until a character other than ESCAPE is typed`, `; Wait until '£' or RETURN is typed` (character 96, ASCII's backtick, is the pound sign on these machines), `; Wait until the 'SPACE' key is pressed` or `; Wait until a key is pressed`; one that goes round while a key is held, `; Wait while the 'SHIFT' key is pressed` or `; Wait until no key is pressed` (see `acorninput.py`, and [snippets-and-hooks.md](../snippets-and-hooks.md)).

Chains of compares on a character just read (with OSRDCH, OSBYTE &81 with a time limit, or OSBYTE &91 from the keyboard buffer) show the characters, e.g. `; If A is 'Y' go to yes, if 'N' go to no, if RETURN go to done` (see [snippets-and-hooks.md](../snippets-and-hooks.md)).

**Says how sprites are drawn on the screen.** The screen's layout (8 bytes a character, a byte for each row of pixels, and 640 or 320 bytes a character row) lets py8dis describe a loop that draws a sprite down the screen a row at a time (the pointer's low byte stepped, with a jump to the next character row after every 8th row) by the rows and columns it covers: `; Exclusive-OR 24 bytes from sprite onto (screen), a row at a time down the screen (640 bytes a character row)` or `; Exclusive-OR 32 bytes from sprite onto (screen), 2 bytes across by 16 rows down the screen (640 bytes a character row)` (see `combineloops6502.py`, and [snippets-and-hooks.md](../snippets-and-hooks.md)).

**Says what keys a loop tests from a table.** A loop that reads key numbers from a table (INKEY numbers for OSBYTE &81, or internal key numbers for the keyboard read directly) and tests them gets e.g. `; Test the 10 keys in the table at l1d98` (or `(every 2nd byte)`, for a table with a mask after each key, or `(as loaded: the program changes them)`, for keys the player can choose), and each byte of the table is shown as its key, e.g. `equb inkey_key_z` or `equb 255 - inkey_key_space` (an internal key number).

**Says how long loops wait for vertical sync.** A loop that calls OSBYTE 19 a number of times gets e.g. `; Wait for 25 vertical syncs (about 0.5 seconds)`, or `; Wait for A vertical syncs (0 for 256)` when the count isn't known coming in (see [waitloops6502.py](../snippets-and-hooks.md)).

**Names some of the OS workspace** (`os_text_ptr`, `romsel_copy`, `osrdsc_ptr`), and groups the memory locations at the top of the disassembly by region (zero page, the stack, the OS vectors, the OS and language workspace, user memory, paged ROM, the MOS ROM, the hardware and the MOS entry points).

**Says what loops that print write.** A loop that writes characters with OSWRCH, OSASCI, NVWRCH or OSNEWL is followed, from what's known coming into it and the bytes it reads from a table, and what it writes is described as VDU commands (see [snippets-and-hooks.md](../snippets-and-hooks.md)): e.g. `; Position text cursor at (33,17)` and `; Print "ENERGY"` before Starship Command's `ldx #8 : loop lda energy_string,x : jsr oswrch : dex : bpl loop` (`; (read from the table last byte first)`, since the table holds it backwards). Where that can't be worked out, the snippet below still says `; print message`.

**Recognises some common pieces of code** (see [snippets](../snippets-and-hooks.md#snippets)), and comments them: a loop that prints a message (`; print message`), a loop that prints the same character several times (`; print character 32 repeatedly`), and tables of the screen address (or the offset from the start of the screen) of each character row.

## Sideways ROMs

`acorn.is_sideways_rom()`, for a paged ROM loaded at &8000, names its header (`rom_header`, the language and service entries and their handlers, `rom_type`, `copyright_offset`, `binary_version`, `title`, `version` and `copyright`), marks its strings, and traces the code the entries jump to.

```python
load(0x8000, "dfs226.rom", "6502")
acorn.bbc()
acorn.is_sideways_rom()
go()
```

## The OS's numbers, for your own use

The tables py8dis uses for the comments are there for a control file to use too, e.g. with `expr()` or `constant()`: `acorn.inkey_enum` (the INKEY numbers of the keys), `acorn.osbyte_enum`, `acorn.osword_enum`, `acorn.osfile_enum`, `acorn.osfind_enum`, `acorn.osgbpb_enum`, `acorn.buffer_enum`, `acorn.event_enum`, `acorn.baud_rate_enum` and `acorn.crtc_registers_enum`. Each is a dictionary from the number to its name:

```python
expr(0x2101, acorn.inkey_enum)       # lda #inkey_key_space, rather than lda #&9d
```

`acorn.os_call_name("osbyte")` gives an OS call's name in the case chosen with `config.set_upper_case_os_calls()`.

See `examples/tests/python/acorn_os_calls.py`, `acorn_vdu.py` and `acorn_vectors.py` for small examples, and `examples/disassemblies/python/planb.py`, `dfs226.py` and `anfs418.py` for real programs.

## The Acorn Atom

For a program for the Acorn Atom, use `acorn.atom()` after `load()`:

```python
from commands import *
import acorn

load(0x2900, "game.bin", "6502")
acorn.atom()
entry(0x2900)
go()
```

An ATM file (the format of the Atom's emulators and AtoMMC) can be loaded with [`load_atm()`](../commands.md#load_atm), which reads its load and execution addresses from its header, and makes the output assemble to the whole file:

```python
start = load_atm("game.atm")
acorn.atom()
```

The Atom's operating system is a different design from the BBC Micro's MOS (it has no OSBYTE or OSWORD, and its own entry points, vectors and hardware), so `acorn.atom()` sets up its own names and comments:

**Names the OS calls**, in capitals as in Acorn's *Atomic Theory and Practice*: `OSSHUT`, `OSFIND`, `OSBPUT`, `OSBGET`, `OSSTAR`, `OSRDAR`, `OSSAVE`, `OSLOAD`, `OSRDCH`, `OSECHO`, `OSASCI`, `OSCRLF`, `OSWRCH` and `OSCLI` (#FFCB-#FFF7). `config.set_upper_case_os_calls(False)`, before `acorn.atom()`, gives `oswrch` etc.

**Comments the OS calls**, e.g. `; Write character 65`, `; Open file for input (C=1)` (with the carry, if it's known), `; Close all files (Y=0)` or `; Load a file`, and where the registers they use are set (e.g. `; Y=file handle`, `; X=zero page address of the load parameter block`) and where what they return is used (`; A=character read`).

**Says what the OS calls preserve**, as *Atomic Theory and Practice* (section 25.1) gives it: OSWRCH (and so OSASCI) leaves A, X and Y as they were, OSCRLF leaves X and Y (with N and Z clear), and OSRDCH, OSECHO, OSBGET and OSBPUT leave X and Y (their `on_exit`, see [`subroutine()`](../commands.md#subroutine)). So what's known before a call is still known after it: e.g. a loop that prints with OSWRCH keeps its counter, and `jsr OSCRLF : bne loop` is always taken.

**Says that BRK doesn't return.** A BRK raises an error, so tracing stops there (see [BRK on the 6502](../cpus.md#brk-on-the-6502)). The error number comes from the BRK's address, so the byte after it can be code, which needs an `entry()` if nothing else leads to it.

**Comments what's written with OSWRCH**, OSASCI and OSCRLF, however A is set: runs of printable characters (`; Print "HELLO"`), and the control codes OSWRCH acts on, e.g. `; Clear the screen` (12), `; Page mode on` (14), `; Sound the bell` (7), `; Stop screen output` (21), with CR and LF together (or OSASCI's CR) at the end of the text before them, as for the BBC Micro (`; Print "HELLO\r\n"`, or `\n` for OSASCI's CR), or otherwise as `; Start a new line`.

**Names the kernel routines** that programs call, and comments the calls with what they do: `print_inline_string` (#F7D1), `print_hex` (#F802), `print_hex_digit`, `print_hex_space`, `print_hex_2_bytes`, `print_hex_4_bytes`, `print_space`, `skip_input_buffer_spaces` (#F876), `wait_tenth_second` (#FB8A), `wrch_bell` (#FD1A), `restore_xy_and_return` (#FE60), `wait_for_flyback` (#FE66), `wait_for_flyback_or_now`, `scan_keyboard` (#FE71), `find_control_code` (#FEC5) and `send_to_printer` (#FEFB), and the kernel's own handlers that the vectors point to by default, e.g. `kernel_wrch` (#FE52, as in `jmp kernel_wrch` at the end of a replacement OSWRCH). After a call to #F7D1, the string it prints is marked, and tracing carries on at the first byte with bit 7 set, where the kernel continues:

```
    jsr print_inline_string     ; Print the string after the JSR, up to a byte with bit 7 set, and carry on there
    equs "HELLO ATOM"
    nop
```

**Names the vectors** at #0200-#021F (`nmivec`, `brkvec`, `irqvec`, `comvec`, `wrcvec`, `rdcvec`, `lodvec`, `savvec`, `rdrvec`, `strvec`, `bgtvec`, `bptvec`, `fndvec`, `shtvec`, and Econet's `in1vec` and `in2vec`), and **follows the code that sets them**, as for the BBC Micro: the handler is traced and named (e.g. `handle_wrcvec`), and the code is commented, e.g. `; Set write character vector to 'handle_wrcvec'`.

**Names the hardware**: the 8255 PPI at #B000-#B003 (`ppi_port_a`, the keyboard row and the 6847's mode; `ppi_port_b`, the keyboard columns; `ppi_port_c`, the tape, speaker and sync; `ppi_control`), the VIA at #B800 (`via_register_a` etc., as on the BBC Micro) and the ROM latch at #BFFF (`rom_latch`). #B000-#BFFF is marked as I/O.

**Comments what's written to the 8255**, when the value is known (or after `lda port`, then `ora #n`, `and #n` and `eor #n`, which set, clear and toggle bits):

```
    lda #&f0
    sta ppi_port_a              ; Select graphics mode 4 (256x192, 2 colours)
    lda ppi_port_a
    and #&f0
    ora #3
    sta ppi_port_a              ; Select keyboard row 3
    lda ppi_port_c
    eor #4
    sta ppi_port_c              ; Toggle the speaker
    lda #5
    sta ppi_control             ; Set port C bit 2 (speaker high)
```

For #B000, that's the 6847's mode in bits 4-7 (text mode, CLEAR 1-4's 2-colour graphics modes, or the 4-colour ones, 1a-4a, e.g. `Select graphics mode 1a (64x64, 4 colours)`) and the keyboard row in bits 0-3. For #B002 (port C), it's the tape output, the 2.4 kHz tape tone, the speaker and the colour set (bit 3, `Select colour set 1`). For #B003, it's the bit of port C set or cleared, or the 8255's modes.

It **comments tests of the inputs** too:
- `bit ppi_port_c` before `bpl` or `bmi` is `Test the field sync`, and before `bvc` or `bvs`, `Test the REPT key`.
- For #B001, the same are `Test the SHIFT key` and `Test the CTRL key`.
- Before one of each (e.g. `bpl` then `bvc`, as the kernel waits for SHIFT and CTRL to be let go), it's both, e.g. `Test the SHIFT key and the CTRL key`.
- Before `beq` or `bne`, the comment names the bits in A, if A is known (e.g. `Test the 2.4 kHz tape tone input`).
- With no branch after it, it names both bits 7 and 6.
- `lda ppi_port_b : and #&40` is `Test the CTRL key`, and the same for the other input bits (#B001's bits 0-5 are the keyboard row's columns).

**Names some of the workspace**: the OS's (`screen_line_address`, `cursor_column`, `cursor_mask`, `page_mode_count`, `lock_flag`, `nomon_flag`, `printer_ignore_char`, `irq_save_a`, `input_buffer` at #0100, `string_buffer` at #0140 and `plot_vector` at #03FE) and BASIC's (`basic_error_number`, `basic_line_number`, `parsing_ptr_offset`, `workspace_stack_pointer`, `parsing_ptr_low` and `parsing_ptr_high`, `rnd_seed`, `basic_error_handler`, `text_space_page`, and the workspace stack's four tables, `int_workspace_stack_low`, `_mid1`, `_mid2` and `_high`, where the two bytes before each table are named from it, e.g. `lda int_workspace_stack_mid1-1,x`, as code reads the levels below the top with them), and groups the memory locations at the top of the disassembly by region (zero page, the input and string buffers, the stack, the OS vectors, the workspace, extension and user memory, the screen, the utility, BASIC, floating point, DOS and kernel ROMs, the I/O and the OS entry points).

**Recognises loops that print** a message, or the same character several times, with OSWRCH, as for the BBC Micro.

### Atom BASIC programs

`acorn.atom_basic_program(runtime_addr=0x2900)`

Marks the Atom BASIC program at `runtime_addr`, by default #2900, where BASIC's text space starts. Atom BASIC isn't tokenised: a program is a CR, then each line's number (high byte first), its text and a CR, ending with #FF. The CR at the start is labelled `basic_start`, and each line is labelled (`basic_line_10`), with its number as two bytes, its text as a string and its CR, and listed in a comment. The #FF at the end is labelled `basic_end`:

```
; 20 P."HELLO, WORLD"
.basic_line_20
    equb 0, 20
    equs "P.", '"', "HELLO, WORLD", '"'
    equb &0d
```

An address that a LINK calls (`LINK #2950`, or in decimal), in the loaded data, is traced as code, and named `link_entry` (then `link_entry_2` etc.) unless it already has a name. It returns the address after the program, or None if there isn't a valid program there. For a program saved as an ATM file (whose execution address is BASIC's, #C2B2):

```python
load_atm("game.atm")
acorn.atom()
acorn.atom_basic_program()
go()
```

### The Atom's kernel ROM

`examples/disassemblies/python/atom_kernel.py` disassembles the Atom's kernel ROM (its OS, and the BASIC statements and COS commands it adds), loaded at #F000, with `acorn.atom()`, as a larger example. It traces the code from:
- the 6502's vectors;
- the default vectors the kernel copies to #0204 on reset;
- its two command tables (the BASIC statements PLOT, DRAW, MOVE, CLEAR, DIM, `[`, OLD and WAIT at #F000, and the * commands at #F8BE, each entry a name and then the routine's address, high byte first);
- the plot routine for each graphics mode;
- the tables of OSWRCH's control code handlers and OSRDCH's key handlers (the low bytes of their addresses);
- the routines BASIC calls.

It classifies and names the tables, and names every OS entry point and kernel routine, whether it's used or not.

### The Atom's BASIC ROM

`examples/disassemblies/python/atom_basic_rom.py` disassembles the Atom's BASIC ROM, loaded at #C000, with `acorn.atom()`. Atom BASIC isn't tokenised: it finds each keyword in the program's text as it runs it, with two matchers, which it calls with a starting index in X (`ldx #n : jmp #C233`, or `jmp #C27B` for single characters). The control file finds those calls, then decodes the matchers' tables, to trace every routine they give and name it after its keyword (e.g. `statement_print`, `function_rnd`, `op_add`), and marks the tables as text and the routines' high and low bytes. It also traces and names the routines the kernel calls, and the BASIC ROM's calls to the floating point ROM's handlers (through #D002 and #D004), and marks its other data: the powers of ten for printing numbers, and its default error handler, which is a line of BASIC.

### The Atom's floating point ROM

`examples/disassemblies/python/atom_float_rom.py` disassembles the Atom's floating point ROM, loaded at #D000, with `acorn.atom()`. It names the ROM's workspace (the two floating point accumulators, `float8A` and `float8B`, and the temporary values at #03C5-#03D8) and its keyword table at #D006 (each keyword, then its routine's address, high byte first), traces each keyword's routine, and marks the series of coefficients that LOG, ATN and EXP evaluate, and the COLOUR statement's tables of plot routines.

### The Atom's DOS ROM

`examples/disassemblies/python/atom_dos_rom.py` disassembles the Atom's DOS ROM, loaded at #E000, with `acorn.atom()`. It traces the code from the vectors the DOS sets up (OSCLI, NMI, and LODVEC to SHTVEC), its command table (in the same format as the kernel's), and the vectors that *VDU, *EXEC and *SPOOL set. It names the 8271 disc controller's registers at #0A00 and the routines that drive it, and comments the commands the DOS sends to it when it starts. The NMI routines that move each byte to or from the 8271 run in zero page, at #F2, where one of two is copied, so they're disassembled there with two `move()`s to the same address; py8dis warns that the NMI handler's jump to #F2 isn't traced, since it can't tell which is there. *VDU's screen driver uses a 6845 CRTC at #0800, and the assembler source of its keyboard routine is left over at the end of the ROM.

The tables are in `acornatom` (e.g. `acornatom.atom_vectors`, `acornatom.atom_control_codes`). See `examples/tests/python/atom_test.py`.
