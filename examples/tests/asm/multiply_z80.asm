; Multiplying by a constant on the Z80 (December 2026), for multiply_z80 (see
; its control file): runs of doublings (ADD HL,HL, ADD A,A, SLA), copies and
; additions that multiply a byte or a register pair by a constant, which
; py8dis comments with what they work out.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/multiply_z80.orig multiply_z80.asm

table = $9000

    ORG $8000

; The cases, each entered from this table (so that nothing's known about
; the registers coming in)
start:
    dw times_ten, table_entry, times_five, from_c, incremented, into_de
    dw power_of_two, with_sla, with_push

; 1. Multiply HL by 10
times_ten:
    ld d,h
    ld e,l
    add hl,hl
    add hl,hl
    add hl,de
    add hl,hl
    ret

; 2. Set HL to A * 8 + table (the operand is 'table', from the control file)
table_entry:
    ld l,a
    ld h,0
    add hl,hl
    add hl,hl
    add hl,hl
    ld de,table
    add hl,de
    ret

; 3. Multiply A by 5
times_five:
    ld b,a
    add a,a
    add a,a
    add a,b
    ret

; 4. Set A to C * 10
from_c:
    ld a,c
    add a,a
    ld b,a
    add a,a
    add a,a
    add a,b
    ret

; 5. Set HL to (B + 2) * 4 + DE
incremented:
    ld l,b
    ld h,0
    inc hl
    inc hl
    add hl,hl
    add hl,hl
    add hl,de
    ret

; 6. Set DE to A * 4
into_de:
    ld l,a
    ld h,0
    add hl,hl
    add hl,hl
    ex de,hl
    ret

; 7. No comment: a power of two
power_of_two:
    add hl,hl
    add hl,hl
    add hl,hl
    add hl,hl
    ret

; 8. Multiply A by 10, with SLA
with_sla:
    sla a
    ld b,a
    sla a
    sla a
    add a,b
    ret

; 9. Set HL to A * 5, with PUSH DE between
with_push:
    ld l,a
    ld h,0
    push de
    ld d,h
    ld e,l
    add hl,hl
    add hl,hl
    add hl,de
    pop de
    ret
