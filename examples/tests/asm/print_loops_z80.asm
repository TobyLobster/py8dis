; ZX Spectrum loops that print (December 2026), for print_loops_z80 (see its
; control file): loops that print with RST $10, a routine that prints the
; string at HL, and calls to the ROM's PR-STRING and PO-MSG, which py8dis
; comments with what they print.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/print_loops_z80.orig print_loops_z80.asm

pr_string = $203c
po_msg = $0c0a

    ORG $8000

start:
    call zero_terminated
    call counted
    call top_bit
    call with_at
    call calls
    call rom_calls
    call not_known
    call spaces
    ret

; 1. Print "Hello" (up to a zero)
zero_terminated:
    ld hl,hello
zero_loop:
    ld a,(hl)
    and a
    ret z
    rst $10
    inc hl
    jr zero_loop

; 2. Print "World" (5 characters, with DJNZ)
counted:
    ld hl,world
    ld b,5
counted_loop:
    ld a,(hl)
    rst $10
    inc hl
    djnz counted_loop
    ret

; 3. Print "Done" (the last character with bit 7 set)
top_bit:
    ld hl,done
top_bit_loop:
    ld a,(hl)
    and $7f
    rst $10
    bit 7,(hl)
    inc hl
    jr z,top_bit_loop
    ret

; 4. Print AT 10,5;"Score" (up to $FF)
with_at:
    ld hl,score
with_at_loop:
    ld a,(hl)
    cp $ff
    ret z
    rst $10
    inc hl
    jr with_at_loop

; 5. Print "Lives" and Print "Time", calls to a routine that prints the
; string at HL
calls:
    ld hl,lives
    call print_string
    ld hl,time
    call print_string
    ret

print_string:
    ld a,(hl)
    and a
    ret z
    rst $10
    inc hl
    jr print_string

; 6. Print "Hi!" (PR-STRING) and Print "two" (PO-MSG, message 1 of the table)
rom_calls:
    ld de,hi
    ld bc,3
    call pr_string
    ld de,messages
    ld a,1
    call po_msg
    ret

; 7. No comment: where IX points isn't known
not_known:
    ld b,4
not_known_loop:
    ld a,(ix+0)
    rst $10
    inc ix
    djnz not_known_loop
    ret

; 8. Print 10 spaces
spaces:
    ld b,10
spaces_loop:
    ld a,' '
    rst $10
    djnz spaces_loop
    ret

hello:
    defm "Hello"
    defb 0
world:
    defm "World"
done:
    defm "Don"
    defb 'e' | $80
score:
    defb $16, 10, 5
    defm "Score"
    defb $ff
lives:
    defm "Lives"
    defb 0
time:
    defm "Time"
    defb 0
hi:
    defm "Hi!"
messages:
    defb $80
    defm "on"
    defb 'e' | $80
    defm "tw"
    defb 'o' | $80
