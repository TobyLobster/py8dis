; CP/M loops that print (December 2026), for print_loops_cpm (see its
; control file): a loop that writes characters with C_WRITE, a routine that
; prints the string at HL, and C_WRITESTR, which py8dis comments with what
; they print.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/print_loops_cpm.orig print_loops_cpm.asm

bdos = 5

    ORG $0100

start:
    ld de,banner
    ld c,9
    call bdos
    call line
    ld hl,ready
    call print
    ld hl,ding
    call print
    ret

; 2. Print "Line\r\n" (C_WRITE, up to a zero)
line:
    ld hl,line_text
line_loop:
    ld a,(hl)
    or a
    ret z
    ld e,a
    push hl
    ld c,2
    call bdos
    pop hl
    inc hl
    jr line_loop

; 3. The string at HL, up to a zero: called with "Ready\r\n" and "Ding" and
; a bell
print:
    ld a,(hl)
    or a
    ret z
    push hl
    ld e,a
    ld c,2
    call bdos
    pop hl
    inc hl
    jr print

banner:
    defm "Hello, world!"
    defb 13, 10
    defm "$"
line_text:
    defm "Line"
    defb 13, 10, 0
ready:
    defm "Ready"
    defb 13, 10, 0
ding:
    defm "Ding"
    defb 7, 0
