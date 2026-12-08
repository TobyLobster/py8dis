; Z80 subroutines recognised by running them (December 2026), for
; routines_z80 (see its control file): multiplying, dividing and
; binary-coded decimal, numbers and blocks of memory through register pairs,
; comparisons, signed calculations, and strings, which py8dis comments with
; what they work out.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/routines_z80.orig routines_z80.asm

outside = $1234

    ORG $8000

start:
    ; (At the call: 'Multiply HL by $0a')
    ld de,10
    call mult_hl_de
    call mult_h_e
    call div_hl_c
    call to_bcd
    ld (first),hl
    ld (second),de
    call mult_memory
    call calls_outside
    ; (At the call: 'Set 8 bytes at buffer to 0')
    ld hl,buffer
    ld b,8
    xor a
    call fill
    call copy
    call mult_index
    call compare
    call compare_strings
    call compare_two
    call signed_compare
    call signed_mult
    call negate32
    call string_length
    call copy_string
    call compare_cr
    ret

; 1. Multiply HL by DE (as the Spectrum ROM's HL-MULT, giving up if the
; product doesn't fit)
mult_hl_de:
    push bc
    ld b,16
    ld a,h
    ld c,l
    ld hl,0
mult_hl_de_loop:
    add hl,hl
    jr c,mult_hl_de_end
    rl c
    rla
    jr nc,mult_hl_de_again
    add hl,de
    jr c,mult_hl_de_end
mult_hl_de_again:
    djnz mult_hl_de_loop
mult_hl_de_end:
    pop bc
    ret

; 2. Set HL to H * E
mult_h_e:
    ld d,0
    ld l,d
    ld b,8
mult_h_e_loop:
    add hl,hl
    jr nc,mult_h_e_next
    add hl,de
mult_h_e_next:
    djnz mult_h_e_loop
    ret

; 3. Divide HL by C: the quotient in HL, the remainder in A
div_hl_c:
    xor a
    ld b,16
div_hl_c_loop:
    add hl,hl
    rla
    jr c,div_hl_c_take
    cp c
    jr c,div_hl_c_next
div_hl_c_take:
    sub c
    inc l
div_hl_c_next:
    djnz div_hl_c_loop
    ret

; 4. Convert A to binary-coded decimal (0 to 99)
to_bcd:
    ld c,a
    xor a
    ld b,8
to_bcd_loop:
    sla c
    adc a,a
    daa
    djnz to_bcd_loop
    ret

; 5. Set product (16 bits) to first (16 bits) * second (16 bits)
mult_memory:
    ld hl,(first)
    ld de,(second)
    call mult_hl_de
    ld (product),hl
    ret

; 6. Not run: it calls a routine outside the binary
calls_outside:
    add hl,hl
    add hl,de
    call outside
    ret

; 7. Set B bytes at HL to A
fill:
    ld (hl),a
    inc hl
    djnz fill
    ret

; 8. Copy B bytes from HL to DE
copy:
    ld a,(hl)
    ld (de),a
    inc hl
    inc de
    djnz copy
    ret

; 9. Set the 16 bits at IX+2 to the byte at IX * the byte at IX+1
mult_index:
    ld h,(ix+0)
    ld e,(ix+1)
    call mult_h_e
    ld (ix+2),l
    ld (ix+3),h
    ret

; 10. Compare first (16 bits) with second (16 bits): the carry set if first
; < second, the zero flag if they're the same
compare:
    ld hl,(first)
    ld de,(second)
    or a
    sbc hl,de
    ret

; 11. Not commented: the flags say something about the bytes at HL and DE,
; not HL and DE themselves
compare_strings:
    ld a,(de)
    cp (hl)
    ret nz
    inc hl
    inc de
    djnz compare_strings
    ret

; 12. Not commented: if B and C are the same, the carry says what D and E
; are
compare_two:
    ld a,c
    cp b
    ret nz
    ld a,e
    cp d
    ret

; 13. Compare HL with DE (signed): the carry set if HL < DE, the zero flag
; if they're the same (as BBC BASIC's ICP)
signed_compare:
    ld a,h
    xor d
    jp m,signed_compare_signs
    sbc hl,de
    add hl,de
    ret
signed_compare_signs:
    ld a,h
    rla
    ret

; 14. Set HL to H * E (signed): the product of their sizes, negated if
; their signs differ
signed_mult:
    ld a,h
    xor e
    push af
    ld a,h
    or a
    jp p,signed_mult_h
    neg
    ld h,a
signed_mult_h:
    ld a,e
    or a
    jp p,signed_mult_e
    neg
    ld e,a
signed_mult_e:
    call mult_h_e
    pop af
    or a
    ret p
    xor a
    sub l
    ld l,a
    sbc a,a
    sub h
    ld h,a
    ret

; 15. Negate DE:HL
negate32:
    xor a
    sub l
    ld l,a
    ld a,0
    sbc a,h
    ld h,a
    ld a,0
    sbc a,e
    ld e,a
    ld a,0
    sbc a,d
    ld d,a
    ret

; 16. Set B to the length of the string at HL (up to a 0), so it's named
; from it
string_length:
    ld b,0
string_length_loop:
    ld a,(hl)
    or a
    ret z
    inc hl
    inc b
    jr string_length_loop

; 17. Copy the string at HL, and the CR at its end, to DE, so it's named
; from it
copy_string:
    ld a,(hl)
    ld (de),a
    inc hl
    inc de
    cp 13
    jr nz,copy_string
    ret

; 18. Compare the strings at DE and HL, up to a CR: the zero flag set if
; they're the same, the carry set if the first (at DE) is less, so it's
; named from it
compare_cr:
    ld a,(de)
    cp (hl)
    ret nz
    cp 13
    ret z
    inc hl
    inc de
    jr compare_cr

buffer:
    ds 8

first:
    dw 0
second:
    dw 0
product:
    dw 0
