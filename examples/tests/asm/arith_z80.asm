; 16-bit arithmetic on the Z80 (December 2026), for arith_z80 (see its
; control file): compares and subtractions with SBC HL, and numbers in memory
; loaded into a register pair, changed and stored back, which py8dis
; comments with what they do.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/arith_z80.orig arith_z80.asm

screen = $4000
counter = $9000                     ; (not loaded: what's there isn't known)
ptr = $9002
src = $9004
dest = $9006
offset = $9008
total = $900a
amount = $900c

    ORG $8000

; The cases, each entered from this table (so that nothing's known about
; the registers or flags coming in)
start:
    dw compare
    dw compare_push
    dw compare_value
    dw subtract
    dw subtract_carry
    dw subtract_value
    dw carry_not_known
    dw from_value
    dw negate
    dw from_de
    dw zero
    dw carry_mask
    dw increment
    dw decrement
    dw add_value
    dw subtract_from_memory
    dw add_de
    dw sum
    dw add_memory
    dw add_ix
    dw increment_de
    dw add_negative
    dw writes_memory
    dw reads_memory

; 1. Compare HL with DE (carry set if less, zero set if equal)
compare:
    and a
    sbc hl,de
    add hl,de
    ret

; 2. Compare HL with BC, with PUSH and POP
compare_push:
    push hl
    or a
    sbc hl,bc
    pop hl
    ret

; 3. Compare HL with screen (the operand is 'screen', from the control file)
compare_value:
    ld de,screen
    and a
    sbc hl,de
    add hl,de
    ret

; 4. Subtract DE from HL
subtract:
    or a
    sbc hl,de
    ret

; 5. Subtract BC + 1 from HL
subtract_carry:
    scf
    sbc hl,bc
    ret

; 6. Subtract 5 from HL
subtract_value:
    ld bc,5
    and a
    sbc hl,bc
    ret

; 7. No comment: the carry isn't known
carry_not_known:
    sbc hl,de
    ret

; 8. Set HL to $8000 - DE
from_value:
    ld hl,$8000
    and a
    sbc hl,de
    ret

; 9. Set HL to -BC
negate:
    ld hl,0
    or a
    sbc hl,bc
    ret

; 10. Subtract BC from DE
from_de:
    ex de,hl
    or a
    sbc hl,bc
    ex de,hl
    ret

; 11. Set HL to 0
zero:
    and a
    sbc hl,hl
    ret

; 12. Set HL to $ffff if the carry is set, otherwise 0
carry_mask:
    sbc hl,hl
    ret

; 13. Increment counter (16 bits)
increment:
    ld hl,(counter)
    inc hl
    ld (counter),hl
    ret

; 14. Decrement counter (16 bits)
decrement:
    ld hl,(counter)
    dec hl
    ld (counter),hl
    ret

; 15. Add $28 (40) to ptr (16 bits)
add_value:
    ld hl,(ptr)
    ld de,40
    add hl,de
    ld (ptr),hl
    ret

; 16. Subtract 8 from ptr (16 bits)
subtract_from_memory:
    ld hl,(ptr)
    ld bc,8
    and a
    sbc hl,bc
    ld (ptr),hl
    ret

; 17. Add DE to ptr (16 bits)
add_de:
    ld hl,(ptr)
    add hl,de
    ld (ptr),hl
    ret

; 18. Set dest to src + offset (16 bits)
sum:
    ld hl,(src)
    ld de,(offset)
    add hl,de
    ld (dest),hl
    ret

; 19. Add amount to total (16 bits)
add_memory:
    ld hl,(total)
    ld de,(amount)
    add hl,de
    ld (total),hl
    ret

; 20. Add 2 to ptr (16 bits), with IX
add_ix:
    ld ix,(ptr)
    inc ix
    inc ix
    ld (ptr),ix
    ret

; 21. Increment ptr (16 bits), with DE
increment_de:
    ld de,(ptr)
    inc de
    ld (ptr),de
    ret

; 22. Subtract 8 from ptr (16 bits): adding $fff8
add_negative:
    ld hl,(ptr)
    ld de,$fff8
    add hl,de
    ld (ptr),hl
    ret

; 23. No comment: it writes to memory before storing
writes_memory:
    ld hl,(ptr)
    inc hl
    ld (hl),a
    ld (ptr),hl
    ret

; 24. Increment ptr (16 bits), reading memory before storing
reads_memory:
    ld hl,(ptr)
    ld a,(hl)
    inc hl
    ld (ptr),hl
    ret
