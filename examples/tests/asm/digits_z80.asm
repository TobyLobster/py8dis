; ZX Spectrum routines that print a number in decimal or hex with RST $10,
; or write one at HL, or read one from text at HL (December 2026), for
; digits_z80 (see its control file), which py8dis comments with what they
; do.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/digits_z80.orig digits_z80.asm

    ORG $8000

start:
    ld a,123
    call print_decimal
    ld a,$4f
    call print_hex
    ld hl,buffer
    ld a,$a5
    call write_hex
    ld hl,1234
    call print_number
    ld hl,hex_text
    call read_hex
    ret

; 1. Print A in decimal, without leading zeros, so it's named from it
print_decimal:
    ld b,0
    ld c,100
    call decimal_digit
    ld c,10
    call decimal_digit
    add a,'0'
    rst $10
    ret

; (The digit of A / C, unless it's a leading zero (B 0 says no digit's
; been printed), leaving A mod C)
decimal_digit:
    ld d,'0' - 1
dd_loop:
    inc d
    sub c
    jr nc,dd_loop
    add a,c
    ld e,a
    ld a,d
    cp '0'
    jr nz,dd_print
    bit 0,b
    jr z,dd_skip
dd_print:
    rst $10
    ld b,1
dd_skip:
    ld a,e
    ret

; 2. Print A as 2 hex digits, so it's named from it
print_hex:
    push af
    rrca
    rrca
    rrca
    rrca
    call print_hex_digit
    pop af

; 3. Print the low 4 bits of A as a hex digit, so it's named from it
print_hex_digit:
    and $0f
    cp 10
    jr c,phd_digit
    add a,7
phd_digit:
    add a,'0'
    rst $10
    ret

; 4. Write A as 2 hex digits at HL, so it's named from it
write_hex:
    push af
    rrca
    rrca
    rrca
    rrca
    call write_hex_digit
    pop af

; 5. Write the low 4 bits of A as a hex digit at HL, so it's named from it
write_hex_digit:
    and $0f
    cp 10
    jr c,whd_digit
    add a,7
whd_digit:
    add a,'0'
    ld (hl),a
    inc hl
    ret

; 6. Print HL in decimal, without leading zeros, for HL up to 9999 (as the
; Spectrum ROM's OUT-NUM-1: the thousands digit of 10000 or more isn't a
; digit), so it says so, and its call isn't commented
print_number:
    ld e,0
    ld bc,-1000
    call number_digit
    ld bc,-100
    call number_digit
    ld bc,-10
    call number_digit
    ld a,l
    add a,'0'
    rst $10
    ret

; (The digit of HL / -BC, unless it's a leading zero (E 0 says no digit's
; been printed), leaving HL mod -BC)
number_digit:
    xor a
nd_loop:
    add hl,bc
    inc a
    jr c,nd_loop
    sbc hl,bc
    dec a
    jr nz,nd_print
    bit 0,e
    ret z
nd_print:
    add a,'0'
    rst $10
    ld e,1
    ret

; 7. Read a hex number from the text at HL into DE, leaving HL at the
; character after it, so it's named from it
read_hex:
    ld de,0
rh_loop:
    ld a,(hl)
    sub '0'
    jr c,rh_end
    cp 10
    jr c,rh_digit
    sub 'A' - '0' - 10
    cp 10
    jr c,rh_end
    cp 16
    jr nc,rh_end
rh_digit:
    ex de,hl
    add hl,hl
    add hl,hl
    add hl,hl
    add hl,hl
    or l
    ld l,a
    ex de,hl
    inc hl
    jr rh_loop
rh_end:
    ret

buffer:
    defs 2
hex_text:
    defm "1F3", 13
