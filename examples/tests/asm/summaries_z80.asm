; What's known across Z80 code (November 2026), for summaries_z80 (see its
; control file, which shows the CPU state after each instruction): what's
; known at a label from all the ways into it, at the start of a subroutine
; from all the calls to it, and after a call, from what the subroutine
; leaves behind; and the "On Entry" and "On Exit" notes.
; Assemble with: z88dk-z80asm -mz80 -b -o../orig/summaries_z80.orig summaries_z80.asm

    ORG $8000

start:
    ; 1. save_bc pushes BC, changes it and pops it back: so B is still 7
    ;    after the call, and the code after it relies on that ('On Exit: B
    ;    is preserved')
    ld b,7
    call save_bc
    ld a,b                          ; A=7
    ld (result),a

    ; 2. clear_a always returns with A 0 and the carry clear
    call clear_a
    ld (result),a                   ; A=0
    jr nc,ok2                       ; (always taken)
    nop
ok2:
    ; 3. Every call to fill sets HL to $4000 first ('On Entry: HL: $4000')
    ld hl,$4000
    call fill
    ld hl,$4000
    call fill

    ; 4. copy_b returns with A holding what B held: so A is 5 after the call
    ld b,5
    call copy_b
    ld (result),a                   ; A=5

    ; 5. use_alternates changes only the alternate registers (between two
    ;    EXXs): so DE is still $1234 after the call
    ld de,$1234
    call use_alternates
    ld (result),de                  ; DE=$1234

    ; 6. tail jumps into clear_a, so it leaves A 0 too
    call tail
    ld (result),a                   ; A=0

    ; 7. CALL Z, with Z not known: after it, only what both ways agree on
    ;    (C is 3 either way; A is 0 or what it was)
    ld c,3
    ld a,(result)
    or a
    call z,clear_a
    ld (result),bc                  ; C=3

    ; 8. throw_away pops its return address: nothing is known after a call
    ;    to it
    ld c,9
    call throw_away
    ld (result),bc

    ; 9. DJNZ: B is 0 after the loop, whatever it was before
    ld b,4
loop:
    djnz loop
    ld (result),bc                  ; B=0
    ret

save_bc:
    push bc
    ld b,0
    ld c,b
    pop bc
    ret

clear_a:
    xor a
    ret

fill:
    ld b,16
fill_loop:
    ld (hl),0
    inc hl
    djnz fill_loop
    ret

copy_b:
    ld a,b
    ret

use_alternates:
    exx
    ld de,0
    exx
    ret

tail:
    ld b,1
    jp clear_a

throw_away:
    pop hl
    ret

result:
    defw 0
