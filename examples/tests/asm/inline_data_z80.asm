; Subroutines that use the data after the calls to them (November 2026),
; for inline_data_z80 (see its control file, which gives no hooks): py8dis
; follows what each does for each call (or RST), marks the data, and goes
; on where it returns to.
; Assemble with: z88dk-z80asm -mz80 -b -o../orig/inline_data_z80.orig inline_data_z80.asm
;
; (It isn't meant to do anything useful when run.)

print_char  = $f000                 ; (outside the program: prints C)
warm_start  = $f003                 ; (outside the program)
output_on   = $8000                 ; (not loaded: so not known)
error_number = $8001
saved_sp    = $8002

    ORG $0000

    jp start
    defs 5, 0

; RST $08: an error, whose number is the byte after the RST
rst08:
    jp error
    defs 5, 0

; RST $10: print the character after the RST, and return after it (finding
; it with EX (SP),HL, and returning through a jump to print_char)
rst10:
    ex (sp),hl
    ld c,(hl)
    inc hl
    ex (sp),hl
    jp print_char

start:
    ; 1. print_stringz prints the string after the call, up to a zero, and
    ;    returns after the zero (finding it with EX (SP),HL)
    call print_stringz
    defm "Hello", 0
    ; 2. print_counted prints the string after the call, whose length is the
    ;    byte before it, if output_on (which isn't known: both ways are
    ;    followed), and returns after it with JP (HL)
    call print_counted
    defb 5
    defm "World"
    ; 3. skip_word skips the two bytes after the call, adding 2 to its
    ;    return address on the stack through IX (and SP)
    call skip_word
    defw $1234
    ; 4. save_registers takes its return address off the stack, pushes HL
    ;    and BC, and puts it back, so it returns after the call as usual
    call save_registers
    pop bc
    pop hl
    ; 5. RST $10 prints the character after it
    rst $10
    defb '!'
    ; 6. print_stringz again, for a string with control codes (marked as a
    ;    string, since most of the rest is text)
    call print_stringz
    defm "Done", 13, 10, 0
    ; 7. An error: RST $08, with the error number after it, which doesn't
    ;    return (since error sets SP to what it saved): so nothing after the
    ;    error number is traced from here
    rst $08
    defb 3
    defb $ff, $ff                   ; (not code)

print_stringz:
    ex (sp),hl
loop1:
    ld a,(hl)
    inc hl
    or a
    jr z,done1
    ld c,a
    push hl
    call print_char
    pop hl
    jr loop1
done1:
    ex (sp),hl
    ret

print_counted:
    pop hl
    ld b,(hl)
    inc hl
loop2:
    ld c,(hl)
    inc hl
    push hl
    push bc
    ld a,(output_on)
    or a
    call nz,print_char
    pop bc
    pop hl
    djnz loop2
    jp (hl)

skip_word:
    ld ix,0
    add ix,sp
    ld l,(ix+0)
    ld h,(ix+1)
    inc hl
    inc hl
    ld (ix+0),l
    ld (ix+1),h
    ret

save_registers:
    pop de
    push hl
    push bc
    push de
    ret

error:
    pop hl
    ld a,(hl)
    ld (error_number),a
    ld sp,(saved_sp)
    jp warm_start
