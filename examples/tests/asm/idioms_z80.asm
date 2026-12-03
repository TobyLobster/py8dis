; Small idioms (December 2026), for idioms_z80 (see its control file): hex
; digits, negating A, setting A from the carry with 'sbc a,a', and absolute
; values and differences, which py8dis comments with what they do.
; Assemble with: z88dk-z80asm -mz80 -b -o../orig/idioms_z80.orig idioms_z80.asm

    org $8000

; The cases, each entered from this table (so that nothing's known about
; the registers coming in)
start:
    dw low_bits, lower_case, daa_add, daa_or, not_hex
    dw bit_seven, less_than, more_than, shifted, sign_extend
    dw two_rotates, added, increment, negate, nine_minus
    dw minus_b, known_carry, absolute, absolute_bit, absolute_less
    dw difference, difference_less, not_difference

; 1. Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
low_bits:
    and $0f
    cp 10
    jr c,low_bits_1
    add a,7
low_bits_1:
    add a,'0'
    ret

; 2. Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
lower_case:
    cp 10
    jr c,lower_case_1
    add a,$27
lower_case_1:
    add a,$30
    ret

; 3. With DAA: add a,$90 : daa : adc a,$40 : daa
daa_add:
    and $0f
    add a,$90
    daa
    adc a,$40
    daa
    ret

; 4. With DAA: or $f0 : daa : add a,$a0 : adc a,$40
daa_or:
    or $f0
    daa
    add a,$a0
    adc a,$40
    ret

; 5. Not a hex digit: 10 becomes '@'
not_hex:
    cp 10
    jr c,not_hex_1
    add a,6
not_hex_1:
    add a,'0'
    ret

; 6. Set A to $ff if bit 7 of B is set, otherwise 0
bit_seven:
    ld a,b
    rla
    sbc a,a
    ret

; 7. Set A to 2 if B < 3, otherwise 0
less_than:
    ld a,b
    cp 3
    sbc a,a
    and 2
    ret

; 8. Set A to $ff if D > 7, otherwise 0
more_than:
    ld a,7
    cp d
    sbc a,a
    ret

; 9. Set A to $0f if bit 0 of B was set, otherwise 0
shifted:
    rr b
    sbc a,a
    and $0f
    ret

; 10. Sign-extend E into DE
sign_extend:
    ld a,e
    rla
    sbc a,a
    ld d,a
    ret

; 11. Set A to $ff if bit 1 of A is set, otherwise 0
two_rotates:
    rra
    rra
    sbc a,a
    ret

; 12. Set A to $ff if A >= $1d, otherwise 0
added:
    add a,$e3
    sbc a,a
    ret

; 13. Set A to 0 if the carry is set, otherwise 1
increment:
    sbc a,a
    inc a
    ret

; 14. Negate A
negate:
    cpl
    inc a
    ret

; 15. Set A to 9 - A
nine_minus:
    cpl
    add a,10
    ret

; 16. Set A to -B
minus_b:
    xor a
    sub b
    ret

; 17. Not commented: the carry is known to be clear, so A is 0
known_carry:
    and a
    sbc a,a
    ret

; 18. Set A to the absolute value of B
absolute:
    ld a,b
    and a
    jp p,absolute_1
    neg
absolute_1:
    ret

; 19. Set A to its absolute value
absolute_bit:
    bit 7,a
    jr z,absolute_bit_1
    cpl
    inc a
absolute_bit_1:
    ret

; 20. Set A to its absolute value, less 1 if it's negative
absolute_less:
    rlca
    rrca
    jr nc,absolute_less_1
    cpl
absolute_less_1:
    ret

; 21. Set A to the difference between B and C
difference:
    ld a,b
    sub c
    jr nc,difference_1
    neg
difference_1:
    ret

; 22. Set A to the difference between A and 10, less 1 if A < 10
difference_less:
    sub 10
    jr nc,difference_less_1
    cpl
difference_less_1:
    ret

; 23. Not commented: the jump doesn't go to just after the negation
not_difference:
    sub c
    jr nc,not_difference_1
    neg
    ld b,a
not_difference_1:
    ret
