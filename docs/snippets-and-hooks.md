# Snippets and hooks

These are for going further than the ordinary commands: teaching py8dis to recognise a piece of code, or to choose names your own way. The machine modules (`acorn.py`, `commodore.py`, `spectrum.py` and `cpm.py`) are built from these, and are good examples to read.

- [Snippets](#snippets): recognising a sequence of instructions (a regex snippet)
- [Effect patterns](#effect-patterns): recognising what code does, however it's written
- [Subroutine hooks](#subroutine-hooks)
- [Label maker hook](#label-maker-hook)

## Snippets

A snippet recognises a common piece of 6502 code and comments it, or traces the code it leads to. (The Z80's loops are commented without snippets: see [cpus.md](cpus.md#the-z80).) py8dis has some built in, for loops, using what's known about the registers coming into the loop (these comments are indented, on lines of their own: before the loop's label if the code before runs on into the loop, so they read as part of that code, or otherwise after it, and after any notes there, so they read as part of the routine the loop starts):

- loops that copy memory;
- loops that set memory, e.g. `; Clear 16 bytes of memory from buffer onwards` before `sta buffer,y : iny : cpy #16 : bne loop`, and the 65C02's `stz buffer,x` loops;
- loops that search memory for a byte: e.g. `; Search 16 bytes from key_table for A` before `cmp key_table,x : beq found : inx : cpx #16 : bne loop`, `; Search 256 bytes from (ptr) for 0` before `lda (ptr),y : beq found : iny : bne loop`, and `; Search 40 bytes from buffer for a byte other than $20` before `lda buffer,y : cmp #' ' : bne found : iny : cpy #40 : bcc loop`;
- loops that compare two runs of bytes, leaving at the first difference: e.g. `; Compare 4 bytes from a with b` before `lda a,x : cmp b,x : bne differ : dex : bpl loop` (or `eor b,x`), or with each run indexed by its own register, both stepping, e.g. `; Compare 7 bytes from a+Y-6 with b` before `lda a,y : cmp b,x : bne differ : dey : dex : bpl loop` (and `, in reverse` when one register counts up and the other down). There, the count's first value must be known, and it must count down or up to a compare; one that counts up round to zero from somewhere else is more likely a match that runs until the bytes differ, and says so, e.g. `; Compare up to 251 bytes from (os_text_ptr)+Y with l8d3d, until one differs` before ANFS's `ldx #5 : loop lda (os_text_ptr),y : cmp l8d38,x : bne differ : iny : inx : bne loop`.

The search and compare loops can count with the register they index with, or with the other one (e.g. `cmp table,y : beq found : iny : dex : bpl loop`). Where the count's first value isn't known, the comment is in terms of it, e.g. `; Search X+1 bytes from table for A` for `dex : bpl loop`, or `; Search from table+X to table + 7 for A` for `inx : cpx #8 : bne loop`. Where the first byte isn't the operand's address, it's named by its own label and the operand is written as that label minus the difference (`stz table - 1,x`), unless the operand's address has a name of its own (e.g. from `label()`), when the first byte is e.g. `buffer + 1`. For loops that set or search memory, an absolute operand that the code changes (self-modifying code) is "the address in" the label of its bytes, e.g. `; Set Y+1 bytes of memory from the address in dest_low onwards`, if the loop starts at the operand's address; otherwise the loop gets no comment, since the operand assembled isn't where it looks.

Loops that do nothing but count (delay loops) are commented the same way, though not by a snippet (see `delays6502.py`), with how many cycles they take: e.g. `; Wait for 1279 cycles` before `ldx #0 : loop dex : bne loop`, or `; Wait for 1281 cycles` before nested loops such as `ldx #2 : outer ldy #$7f : inner dey : bne inner : dex : bne outer`. Their instructions can only be NOPs; DEX, DEY, INX, INY, or DEC or INC of a byte of memory, each followed at once by a branch back (BNE, BEQ, BPL or BMI) that tests it; and LDX or LDY, setting an inner count. So `dey : dex : bpl loop`, which takes X+1 from Y, isn't one. The code must come into the loop only by running on into it. X and Y come from what's known coming in, and a byte of memory that it counts from a store to it in the code just before the loop (e.g. `lda #3 : sta count`, with no JSR in between). Where one of them can be a few values, the comment gives the least and the greatest (`; Wait for 9 to 14 cycles`). Where the outermost count isn't known, it gives a formula, if the loop counts down to 0 (DEX, DEY or DEC, then BNE): `; Wait for 5*X-1 cycles`, or for a byte of memory `; Wait for 1289*N-1 cycles, N being count (0 for 256)`. The cycles are the 6502's, with a branch that's taken to another page taking 4, but not counting interrupts. A delay loop inside a loop that isn't one (e.g. a short wait each time round a loop that writes to hardware) is commented on its own.

Polling loops, which read a byte of memory until something about it changes, are commented too (also not by a snippet: see `delays6502.py`, and `waits.py`), with what they wait for: e.g. `; Wait until bit 6 of tube_status_register_2 is set` before `loop bit tube_status_register_2 : bvc loop`, `; Wait until bit 4 of ppi_port_c is set` before `lda #$10 : loop bit ppi_port_c : beq loop`, `; Wait until cia1_tod_seconds is 1` before `loop lda cia1_tod_seconds : cmp #1 : bne loop`, or `; Wait until bit 0 of fdc_status is set` before `loop lda fdc_status : ror a : bcc loop`. Such a loop is one to three instructions that read one byte (zero page or absolute: LDA, LDX, LDY, BIT, CMP, CPX or CPY), perhaps change it in A (AND, ORA or EOR with an immediate value, a shift or rotate, or a compare with one), then a branch back to the first, with no other way into its middle. What it waits for is worked out from what it does with each of the 256 values the byte could have, and what's known of A, X and Y coming in, and is said as a bit set or clear, a value or not that value, any of some bits set (or clear), all of them clear (or set), or a range (`; Wait until status is $10 or more`). A compare with a register that isn't known is `; Wait until timer changes` if the register was loaded from the same byte just before the loop (`lda timer : loop cmp timer : beq loop`), or e.g. `; Wait until timer is X`.

Loops that print are described too (see `prints6502.py`), on the machines whose modules say which routines write characters and how to describe them: OSWRCH and the like on Acorn's machines (as VDU commands), CHROUT on Commodore's (in PETSCII), and COUT and the like on the Apple II. A loop that calls one (or a routine in the binary that does) is followed, from what's known coming into it (A, X and Y, and what the code just before stores in memory, e.g. a pointer: `lda #<msg : sta ptr : lda #>msg : sta ptr+1`) and the bytes it loads (from a table, or through a pointer: `lda (ptr),y`, from the binary as loaded, except bytes the code writes anywhere, which aren't known), until it leaves; what it writes is then described, a line for each command or run of text, e.g. `; Print "Hello\r\n"` (a new line written after text is put at the end of it, in the quotes, as the machine's describer says: on Acorn's machines as it's written, `\r\n` or `\n\r`, or `\n` for OSASCI's CR; on a Commodore `\n` for RETURN, and on the Apple II for a carriage return), `; Position text cursor at (33,17)`. The same characters again and again are said once, e.g. `; Print 10 spaces`, `; Print "_", 40 times` or `; Print characters 32, 224, 225, 13 times`, and a table read last byte first gets `; (read from the table last byte first)`. So is a call to a routine in the binary that prints, from what's known at the call, if what it prints depends on the call: e.g. `; Print "Get Ready"` (with the VDU commands around it) before Chuckie Egg's `ldx #<string_getready : ldy #>string_getready : jsr printstring`, or `; Print "170"` before a call to a routine that prints A in decimal with A = &AA; a parameter the code changes is `?` (`; MOVE 32,?`). A routine that prints the same thing however it's called isn't described at its calls (its loop is). Code isn't described if it does anything else (e.g. calls an OS routine that doesn't print, or reads a variable it needs whose value isn't known), or if any byte doesn't mean something there (not whole VDU commands; on a Commodore, a byte that isn't printable, RETURN or a control code, e.g. code sent to a disk drive), or if it writes more than 24 lines' worth.

The text printed is shown as text in the data too (see `note_printed_strings()` and `mark_printed_strings()` in `prints6502.py`; for the Z80's too). Where the characters of a message were read one after another from the binary, its bytes become strings, a line at a time: each with its line endings (CR and LF) and, at the end, the byte that ended it, e.g. `!text "B Cockburn", $0d` rather than `!text "B Cockburn"` then `!byte $0d`, `!text "End addresses may be replaced by +<length>", $0d, $0a, 0`, `!pet "hello, world", $0d, 0`, or with the last character's bit 7 set, `db "tw", $80 + 'o'`. A message with any other control code (e.g. a VDU sequence's, or the Spectrum's AT) is left as it is, as are bytes the control file has classified (e.g. with `string()`), and a string is split at a label. This happens after tracing and before strings are looked for (see `autostring()` in `classification.py`).

Arithmetic on a number of two or more bytes in memory, low byte first, is commented too (see `arith6502.py`; for the Z80's, see [cpus.md](cpus.md)), on a line before the run of instructions that does it: an increment, `; Increment ptr (16 bits)` before `inc ptr : bne skip : inc ptr+1 : skip` (or more bytes, each `bne` going to the same place: `; Increment total (24 bits)`); a decrement, `; Decrement ptr (16 bits)` before `lda ptr : bne skip : dec ptr+1 : skip dec ptr` (or LDX or LDY); and an addition or subtraction, `clc : lda a : adc b : sta c`, then either `bcc skip : inc c+1 : skip` or `lda a+1 : adc b+1 : sta c+1` (and so on for more bytes), or the same with `sec`, `sbc` and `bcs skip : dec c+1 : skip`. The CLC (or SEC) can come after the LDA, or be left out if the CPU state knows the carry; without the LDA, what's added is A, or X or Y after `txa` or `tya` just before (or its value, if that's known). The comment says what changes: `; Add $28 to screen (16 bits)`, `; Add the byte at count to ptr (16 bits)`, `; Add Y to ptr (16 bits)`, `; Subtract dest from ptr (16 bits)`, or with the result somewhere else, `; Set total to ptr - dest (16 bits)` or `; Set ptr to table + the byte at count (16 bits)` (with `#<table` and `#>table` as the immediate bytes). The carry is taken into account (`; Add Y + 1 to ptr (16 bits)` after SEC), adding 1 is `; Increment`, adding a number such as $fff8 is `; Subtract 8`, and `0 - ptr` is `; Negate ptr (16 bits)`. A number is named by its low byte, if its bytes are next to each other (`ptr`, `l1000,X`); otherwise by each of its bytes, high byte first: `; Increment speed_high:speed_low (16 bits)`, or `; Set ptr to ptr+1:A + table (16 bits)` for A shifted into ptr+1 just before. If every number of three or more bytes is high byte first, each is named by its high byte: `; Add big2 to big (24 bits, high byte first)`. But if its bytes' labels are one name with something after it (or before it) that says which byte each is, it's called by that name: `; Add A to starship_velocity (16 bits)` for `starship_velocity_low` and `starship_velocity_high`, `dest` for `dest_lo` and `dest_hi` (or `destlo`, `DEST_L`, `lo_dest`), `int_workspace_stack-1,X` for `int_workspace_stack_low-1,X`, `int_workspace_stack_mid1-1,X` and `int_workspace_stack_mid2-1,X`. The low byte's must be `low`, `lo`, `lsb` or `l`, the high byte's `high`, `hi`, `msb` or `h`, and any in between `mid`, `mid1` and so on (a single letter needs a `_` before it), or the words given to `byte_names()` in the control file, e.g. `byte_names("fraction", "pixels", "screens")` for Starship's `enemy_ships_x_fraction,X` etc. (`; Set enemy_ships_y,X to temp9 + rotated_y_correction,Y (24 bits)`); and the name mustn't be a label somewhere else. There's no comment in decimal mode (after SED), through a pointer (`adc (ptr),y`), with the carry not known, or with the same byte twice in a number. (Two bytes next to each other that the code treats as one number are described as one, e.g. `; Set lb31e,X:lb31c,X to playerShipX + $0602 (16 bits)`, if the carry from the first addition goes into the second, even if they're two variables.)

Code that multiplies by a constant gets a comment too (see `comment_multiplication()` in `arith6502.py`): a straight run of shifts (ASL, and ROL taking the carry into a high byte), copies (loads, stores and transfers) and additions (ADC, SBC, and `bcc skip : inc hi : skip` for a high byte), worked out as a sum of what it reads before writing, multiplied by whole numbers (see `linear.py`). If it multiplies a byte or a 16-bit number by a constant that isn't a power of two, or makes a 16-bit number of a byte times 4 or more, the comment says what it works out: `; Multiply A by 10` before `sta t : asl a : asl a : adc t : asl a`, `; Multiply n by 5 (16 bits)`, `; Set A to Y * 7`, `; Set ptr to A * 4 + table (16 bits)` (with `#<table` and `#>table`), `; Set hi:A to A * 8 (16 bits)`, `; Set A:X to cell_x * 8 + screen_address_table,Y (16 bits)` (a 16-bit number in memory is called by the name its bytes' labels share, as for the arithmetic above), `; Add m * 10 to A`, `; Set X to X * 10 + quadrant`. It takes the code to mean whole numbers that don't overflow: the carry left by a shift or addition is 0 unless ROL or a high byte's ADC takes it on. Before the first shift, a byte changed by a constant (INX etc., or ADC or SBC of an immediate value) is shown as changed, e.g. `; Set hiscoreaddr to (X - 1) * 16 + hiscoretab (16 bits)` after `dex : txa`. The comment goes before the first instruction the result depends on; the run stops at an instruction it doesn't follow (e.g. AND, a branch or JSR) or one that other code comes into. An addition inside such a run doesn't get its own comment (see the 16-bit arithmetic above). The Z80's are in [cpus.md](cpus.md).

Some small idioms get a comment too (see `idioms6502.py`; for the Z80's, see [cpus.md](cpus.md)), on a line before them:

- Code that turns a number into the character of its hex digit, found by following it for each number from 0 to 15 (and 0 to 255): `; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')` before `cmp #10 : bcc skip : adc #6 : skip: adc #'0'`. After `and #$0f` it's `; Convert the low 4 bits of A to ...`; in lower case it's `('0' to '9', 'a' to 'f')`, or with bit 7 set (`ora #$b0`, as on the Apple II) `('0' to '9', 'A' to 'F', with bit 7 set)`; and `sed : cmp #10 : adc #'0'` gets `, using decimal mode`. A D flag that isn't known to be set is taken to be clear, as for the arithmetic above.
- Negating A: `eor #$ff : clc : adc #1` is `; Negate A`. With SEC, or another number, it's e.g. `; Set A to 9 - A` for `eor #$ff : sec : adc #9`, or `; Set A to count - A` for `eor #$ff : sec : adc count`. Without CLC or SEC, the carry must be known. An `eor #$ff` before arithmetic on a number in memory is in that comment, e.g. `; Set volume to -A (16 bits)`.
- Absolute values and differences: a BPL or BCS that skips negating A. `bpl skip : eor #$ff : clc : adc #1 : skip:` after something that sets the N flag from A without changing it (`lda n`, TXA, TYA, PLA, or `cmp #0`) is `; Set A to the absolute value of n` (or `; Set A to its absolute value`); `sec : sbc m : bcs skip : eor #$ff : adc #1 : skip:` is `; Set A to the difference between A and m` (or between n and m after `lda n`). With only `eor #$ff`, it's one less for a negative number: `; Set A to the difference between x_pixels and temp10, less 1 if the first is smaller` (Starship's distances, quikman2k8's).
- A loop that copies or sets whole pages of memory through pointers in zero page, with Y 0 coming in: `; Copy X pages of memory from the address in src to the address in dest` before `loop: lda (src),y : sta (dest),y : iny : bne loop : inc src+1 : inc dest+1 : dex : bne loop` (`; Copy 4 pages ...` with X known; `; Clear 4 pages of memory at the address in dest`; `; Set N pages ... to $20, N being count (0 for 256)` for `dec count`).

None of these is commented if other code comes into it part way: `bpl skip : eor #$ff : skip: clc : adc #1` isn't negating A.

Small subroutines are recognised by running them (see `routines6502.py` and `recognise.py`; for the Z80's, see [cpus.md](cpus.md)). A subroutine called with JSR, of at most 80 instructions (with those it calls), with a shift or rotate and an ADC or SBC, that calls nothing outside the binary (e.g. the OS), is run about a hundred times by an interpreter for the 6502 (with decimal mode as an NMOS 6502 does it), with random values in what it reads: A, X, Y and the bytes of memory it reads before writing them (other than a table's: bytes the binary holds that the program never writes). The numbers in what it reads and what it leaves (a byte; two to four bytes of memory next to each other, low byte first; two registers, e.g. `A:X` with A the high byte; or for what it leaves, a register and a byte of memory) are tested against some well-known calculations: the product of two numbers (and the product divided by 256 or 65536), the quotient and remainder, the square root, and binary-coded decimal and back. A test counts only the runs whose result fits in the number that would hold it (so a routine that gives up when the result is too big, or leaves only its low bytes, still counts), and it must agree with every run, with enough runs that tell, and with different results. After a first few runs, each test that could be what the routine works out gets runs with numbers chosen so that its result fits (e.g. two 16-bit numbers whose product fits in 16 bits). A routine recognised gets a comment after its label (after its notes), e.g. planb's `; Divide temp_counter by temp_slash_divisor, giving the quotient in temp_counter and the remainder in A`, open_roms_basic's `; Set X:A to A * basic_index2+1`, `; Set product (16 bits) to num1 * num2`, `; Set root to the square root of n (16 bits), rounded down`, `; Convert A from binary-coded decimal`. The runs are random, but seeded with the routine's address, so the output is the same each time.

A routine that reads or writes through a pointer in zero page that it's given (`lda (src),y`, or `(zp)` on the 65C02) is run with the pointer at a scratch area of its own (with Y kept small, and runs mostly with small numbers, so that a count of bytes is small enough), and the bytes there are numbers too, e.g. Starship's `; Set output_pixels (16 bits) to starship_rotation_sine_magnitude * the 16 bits at temp0+Y / 256, rounded down`. Such a routine (with a loop that stores through a pointer) is also tried as a copy or a fill: the bytes it writes from one pointer, for a count (a register, or a byte or two of memory it reads, or one more than that), must each be the byte at the same place from the other pointer, or one byte, in every run, e.g. `; Copy Y bytes from the address in src to the address in dst`, DFS 2.26's `; Set X bytes at the address in l00b4 to A`, and OS 1.20's `; Copy N bytes from the address in l00da to the address in l00d8, N being l034c (16 bits)`. A short routine (at most 40 instructions) with a compare or SBC that stores nothing (but on the stack) is tried for the flags it leaves: the carry set if one number is less than another, or not less, the zero flag if they're the same, or for a number of more than a byte, if it's 0, e.g. `; Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if they're the same` (open_roms_basic and open_roms_kernal have one each). Besides the runs every routine gets, each pair of numbers that could be compared gets runs with them the same, one more or less, the same but for a byte, or one of them 0, and with everything else 0 or $ff, as random numbers seldom are. Not a routine that reads memory at an address it's given in X or Y (as they come in) or through a pointer it's given: its flags say something about that memory too.

Signed (two's complement) calculations are tested too: the product (and divided by 256), the quotient and remainder (rounded towards 0, as dividing the sizes and then giving the results their signs does), negating and the absolute value; and signed comparisons, with the carry or the N flag. A short routine (at most 40 instructions) with an SBC is tried for these even if it stores. Other than negating, they're only tried for a routine that tests a sign (BMI, BPL, BVC or BVS), which gets more runs with any bytes (so that half its numbers are negative); and a signed result must differ from the unsigned one in enough runs with negative numbers (a product's low bytes are the same either way, so an unsigned multiply isn't taken for a signed one). A negation that carries on into another number it reads (e.g. one high byte first, as basic4's at &83AA) isn't commented, as `Negate l0034` would say only half of the number. What's found can be only part of what a routine does: a routine whose only finding is negating a number or making it positive, if it changes other memory too (LISP's DIVPM `; Set AUXL (16 bits) to its absolute value`: it then divides ACL by AUXL, which isn't found, as it divides XTNDL:ACL, with XTNDL 0 only where it's called), or one that stores at an address it's given, e.g. `ldx count : sta buffer,x` with `count` read from memory (ANFS's at &978D, `; Set Y to Y mod A`, which also adds the digit of Y / A to the end of a buffer). Those are commented at the routine, as describing part of a routine is still useful there, but not at calls to it (where a comment should say all of what the call does, or nothing), and they aren't named from it (see below). E.g. `; Set product (16 bits) to num1 * num2 (signed)`, `; Negate a (16 bits)`, `; Set b (16 bits) to its absolute value`, `; Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b`, and basic4's `; Set l002a (32 bits) to its absolute value` and `; Negate l002a (32 bits)`.

A routine that writes a number in decimal is recognised too: one that prints it through a routine that prints (e.g. OSWRCH, see `prints6502.add_print_routine()`, which the machine modules call: such a call doesn't stop a routine being tried, and what each call prints is noted, with the registers and flags it doesn't keep random afterwards), or writes it at a buffer at an index it reads (`ldx count : sta buffer,x`, with `count` read from memory), or through a pointer it's given. In every run the characters must be the number's digits (from what the first run says `0` is: `'0'` to `'9'`, or 0 to 9), with leading zeros left out, or always as many digits, with leading zeros or spaces, and the same characters before and after each time, at most 16 characters in all; with enough runs that tell, with different numbers (and with leading zeros left out, numbers of different lengths). It says where, and whether an index goes up by the number of characters written: subroutine_test's `; Print A as 3 decimal digits`, planb's `; Print temp_counter in decimal`, ANFS's `; Write A in decimal at l0101+l00b2, adding the number of characters to l00b2` (at &977C) and `; Write A in decimal at l0101+l00b2, adding the number of characters to l00b2, with " " before it` (at &9771). A routine that writes at a buffer, or prints, more than a number in decimal is only partly described (as above). A run that writes at a buffer where its own stack is (e.g. at l0101, in page 1, at an index of 250) is left out, as no caller would make it. Not ANFS's at &AF85 and &AF88, which print through OSASCI: they test V after it, which OSASCI doesn't keep, so what they print can't be said (100 can come out as `10`). A call to a routine that prints that's already commented with what it prints (e.g. `; Print "170"`, see above) doesn't get the routine's comment too. Not yet for the Z80.

Each JSR to a recognised routine (unless what's found is only part of what it does, see above) gets the routine's comment too, on a line before it, with a number in registers that the routine takes given as its value if the CPU state knows it there, as the `lda #` (or the like) that loaded it shows it: e.g. ANFS's `lda #$64 : jsr sub_c978d` gets `; Set Y to Y mod $64`. Not a number the routine leaves (`; Multiply HL by DE` stays so), nor a count of bytes that's 0 (which may mean 256).

A recognised routine that nothing else names (the control file, a symbol file, a machine's ROM labels) is named from what it does, as an optional label (see `optional_label()`): `multiply`, `multiply_high` (the product / 256 or 65536), `divide`, `y_mod_a`, `square_root`, `to_bcd`, `negate`, `absolute_value`, `copy_bytes`, `fill_bytes`, `compare` (or `signed_compare`, for one that's signed, even if it also leaves the unsigned carry), `print_a_in_decimal`, `write_a_in_decimal` and so on. If each number it takes has a name, the names are in it, in the comment's order: a register or register pair's (`multiply_hl_by_de`, `divide_hl_by_c`, `signed_compare_hl_with_de`), or for a number in memory, the name the control file (or a symbol file, or the machine's labels) gives it, or the name its bytes' names share, as in the comment (`multiply_num1_by_num2`, `divide_dividend_by_divisor`, `negate_ptr` for `ptr_lo` and `ptr_hi`), but not a name py8dis makes up (`l0070`), which says nothing. A number after it if the name's taken (`multiply_2`). E.g. BASIC 4's `negate` and `absolute_value`, DFS 2.26's `fill_bytes`, OS 1.20's `copy_bytes`, Open ROMs' `multiply` and `compare`, and ANFS's `write_a_in_decimal` and `write_space_and_a_in_decimal`.

`acorn.bbc()`, `commodore.c64()` etc. add more snippets (e.g. code that sets an OS vector). A control file can add its own:

`snippets6502.register_snippet(pre_trace_fn, post_trace_fn, snippet)`

py8dis calls `pre_trace_fn(p)` for each match before tracing the code (for adding entry points, with `p.entry()`), and `post_trace_fn(p)` after (for comments and expressions). Either can be None. `p` is a `SnippetHelper`, whose methods give where each named line of the snippet matched (`p.get_binary_location(name)`), the bytes there, and so on.

There are two kinds of snippet. The first, a *regex snippet*, matches a sequence of instructions:

```
loop
    lda (zp1),y
    sta (zp2),y
    dey
    bne loop
```

Each line is:

- an instruction, indented (an operand that's a name matches any value: a name starting `zp` is a zero page address, and any other name in an address is two bytes);
- `.` (any instruction);
- `!byte` or `!word` and numbers;
- alternatives separated by `|`;
- or a sequence separated by `:`.

A number is decimal, hex after `$`, `&` or `0x`, or binary after `%`, where `.` and `#` can stand for 0 and 1 (`%..##....`). An immediate value or a branch's offset can be negative (`lda #-1` is `lda #$ff`), and a number after a branch is its offset, not its target. `A` is the accumulator (`asl A`), never a name.

`?` at the start of a line makes it optional. A name at the start of a line, not indented, names that position, and can have an instruction after it (`loop lda (zp1),y`). A line py8dis can't read stops it with an error saying why. See `snippet6502.parse_snippet()`.

## Effect patterns

The second kind, an *effect pattern*, matches what the code does rather than how it does it: the values it stores to memory, and the registers at an instruction. So it matches whatever the order of the instructions, the registers used, or the other instructions between them. For example, code that sets one of two vectors to a known address:

```
lo
?   [vector = $0300 | $0302] = lo_value
hi
?   [vector+1] = hi_value
```

`[target] = value` means that code earlier in the same run of code (up to a branch target, or the end of a block such as RTS) stored the value at the target, and nothing has overwritten it, or possibly overwritten it (a JSR, or an indexed store), since.

- A **target** is an address, a variable given its addresses (`vector = $0300 | $0302`), or a variable plus or minus a number.
- A **value** is a number, a name (`lo_value`: a known value, the same wherever the name is used), or `?` (any value stored, known or not).
- `a = value` (or `x`, `y`) is a register's value.

An effect pattern can also have **instruction lines**, as a regex snippet does. Then it matches where they match (starting at an instruction in the traced code) and its effect lines hold, each effect line applying just before the instruction line after it. So the effect lines are conditions on a regex snippet's lines. For example, a call with its arguments in memory and a register, set up in any way:

```
    [$02] = bank
    a = $41
call
    jsr $ff6e
```

or two calls to OSWRCH, the first with A=22 and the second with A known, with up to two instructions between them (`lda #7`, or `ldx #7 : txa`, ...):

```
    a = 22
    jsr $ffee
?   .
?   .
mode
    a = n
    jsr $ffee
```

A match's instructions aren't matched again by the same pattern.

Without instruction lines, an effect pattern matches as soon as all its lines hold; or, if some are optional (`?`) and not all hold, when those that do stop holding, if that's enough (every line that isn't optional, and at least one line).

A match's pre-trace function is called once, while tracing (which carries on from any entry points it adds), and its post-trace function once, for the code as finally traced. In them:

- `p.matched(name)` says whether an optional line holds;
- `p.value(name)` and `p.binding(variable)` give what a value or variable matched;
- `p.store(name)` gives the store;
- `p.value_operand(name)` gives where a line's value was loaded (e.g. for `#<handler`);
- `p.extent()` gives the code from the first load to the last instruction.

The instruction lines' names work as in a regex snippet. See `effectpattern.py`.

## Subroutine hooks

Two kinds of hook can be given for a subroutine:

- `hook_subroutine(addr, name, hook)` says where the code carries on after a call, e.g. after the string that follows it (see [commands.md](commands.md#hook_subroutine));
- `subroutine(addr, ..., hook=my_hook)` comments the calls. `my_hook(runtime_addr, state, subroutine)` is called for each call to the subroutine (for the 8080 and Z80, a CALL, RST or jump to it) and for the code at its address, with the CPU's state before the instruction (see [cpus.md](cpus.md#what-py8dis-knows-about-the-registers)) and the subroutine's details (its `title`, `on_entry` and so on). The OS call comments in `acorn.py` and `commodore.py` are hooks like this.

## Label maker hook

`set_label_maker_hook(hook)`

Sets a function of your own for choosing labels' names. Given a place where a label is used, the hook can choose another name for the label. It's given a `LabelMakingData`, e.g.:

```python
def my_label_maker(d):
    # Replace one label's name with another, where it's used between two
    # binary addresses
    if d.in_range(0x0900, 0x0ab1):
        d.replace("keys", "keycounter")
        d.replace("score", "disallowedkeytab")
    elif d.in_range(0x1a26, 0x1a3a):
        d.replace("write", "string")
        d.replace("write + 1", "string + 1")
    elif d.in_range(0x2733, 0x2734):
        d.replace("birddata", "birdpixelx")
    elif d.in_range(0x277c, 0x293e):
        d.replace("read", "hiscoreaddr")
        d.replace("read + 1", "hiscoreaddr + 1")

set_label_maker_hook(my_label_maker)
```

The hook is called once for each place a label is used or defined, so for a label used in many places it's called many times. It should decide from the `LabelMakingData` it's given (the address, where the label is used, the suggested name), not from how many times it's been called or in what order. It can only be set once.
