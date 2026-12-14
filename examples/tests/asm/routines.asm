; Subroutines recognised by running them (December 2026), for routines (see
; its control file): multiplying, dividing, a square root and binary-coded
; decimal, numbers and blocks of memory through pointers, comparisons,
; signed calculations, writing a number in decimal or hex, reading one,
; strings, a division only right for some divisors, and dividing by a
; number the routine has itself (10), which py8dis comments with what they
; work out.
; Assemble with: acme -o ../orig/routines.orig routines.asm

num1 = $70
num2 = $71
product_lo = $72
product_hi = $73
a_lo = $74
a_hi = $75
b_lo = $76
b_hi = $77
result = $78                        ; four bytes
dividend = $7c                      ; two bytes
divisor = $7e
n_lo = $80
n_hi = $81
root = $82
rem = $83
bin = $84
bcd = $85                           ; two bytes
temp = $87
src = $88                           ; two bytes
dst = $8a                           ; two bytes
count = $8c
text_ptr = $8d                      ; two bytes
number = $8f                        ; two bytes
str1 = $91                          ; two bytes
str2 = $93                          ; two bytes
long = $95                          ; four bytes
dvs = $99                           ; two bytes
buffer = $0400
oswrch = $ffee

    * = $2000

start
    jsr mul8
    jsr mul16
    jsr div16
    jsr sqrt16
    jsr bin_to_bcd
    jsr bcd_to_bin
    jsr mul_high
    jsr calls_os
    jsr not_multiply
    ; (At the call: 'Set $10 bytes at the address in dst to $20')
    ldx #16
    lda #$20
    jsr fill
    jsr copy
    jsr mul_pointer
    jsr compare
    jsr compare_indexed
    jsr compare_two
    jsr signed_mul8
    jsr negate
    jsr absolute
    jsr signed_compare
    jsr negate_high_first
    jsr absolute_then_add
    jsr digit
    jsr decimal
    jsr hex
    jsr read_decimal
    jsr string_length
    jsr copy_string
    jsr compare_strings
    jsr woz_divide
    jsr mod_10
    jsr print_number
    jsr divide_x_by_5
    jsr same_16
    jsr bytes_same
    jsr sum_zero
    rts

; 1. Set product (16 bits) to num1 * num2
mul8
    lda #0
    sta product_hi
    ldx #8
-
    lsr num1
    bcc +
    clc
    adc num2
+
    ror
    ror product_lo
    dex
    bne -
    sta product_hi
    rts

; 2. Set result (32 bits) to a (16 bits) * b (16 bits)
mul16
    lda #0
    sta result+2
    sta result+3
    ldx #16
-
    lsr b_hi
    ror b_lo
    bcc +
    lda result+2
    clc
    adc a_lo
    sta result+2
    lda result+3
    adc a_hi
    sta result+3
+
    ror result+3
    ror result+2
    ror result+1
    ror result
    dex
    bne -
    rts

; 3. Divide dividend (16 bits) by divisor: the quotient in dividend, the
; remainder in A
div16
    lda #0
    ldx #16
-
    asl dividend
    rol dividend+1
    rol
    bcs +
    cmp divisor
    bcc ++
+
    sbc divisor
    inc dividend
++
    dex
    bne -
    rts

; 4. Set root to the square root of n (16 bits), rounded down
sqrt16
    lda #0
    sta root
    sta rem
    ldx #8
-
    sec
    lda n_hi
    sbc #$40
    tay
    lda rem
    sbc root
    bcc +
    sty n_hi
    sta rem
+
    rol root
    asl n_lo
    rol n_hi
    rol rem
    asl n_lo
    rol n_hi
    rol rem
    dex
    bne -
    rts

; 5. Set bcd (16 bits) to bin in binary-coded decimal
bin_to_bcd
    lda #0
    sta bcd
    sta bcd+1
    ldx #8
    sed
-
    asl bin
    lda bcd
    adc bcd
    sta bcd
    lda bcd+1
    adc bcd+1
    sta bcd+1
    dex
    bne -
    cld
    rts

; 6. Set A to A, from binary-coded decimal
bcd_to_bin
    tax
    and #$0f
    sta temp
    txa
    and #$f0
    lsr
    sta bcd
    lsr
    lsr
    clc
    adc bcd
    adc temp
    rts

; 7. Set A to num1 * num2 / 256 (the product's high byte only)
mul_high
    lda #0
    ldx #8
-
    lsr num1
    bcc +
    clc
    adc num2
+
    ror
    dex
    bne -
    rts

; 8. Not run: it calls the OS
calls_os
    asl
    adc #1
    jsr oswrch
    rts

; 9. Not commented: it multiplies, but wrongly (the ROR is missing)
not_multiply
    lda #0
    ldx #8
-
    lsr num1
    bcc +
    clc
    adc num2
+
    dex
    bne -
    rts

; 10. Set X bytes at the address in dst to A
fill
    ldy #0
-
    sta (dst),y
    iny
    dex
    bne -
    rts

; 11. Copy Y bytes from the address in src to the address in dst
copy
-
    dey
    lda (src),y
    sta (dst),y
    tya
    bne -
    rts

; 12. Set product (16 bits) to the byte at src * the byte at src+1
mul_pointer
    ldy #0
    lda (src),y
    sta num1
    iny
    lda (src),y
    sta num2
    jmp mul8

; 13. Compare a (16 bits) with b (16 bits): the carry set if a >= b, the
; zero flag if they're the same
compare
    lda a_hi
    cmp b_hi
    bne +
    lda a_lo
    cmp b_lo
+
    rts

; 14. Not commented: the flags say something about the bytes at X and Y,
; not X and Y themselves
compare_indexed
    lda 1,x
    cmp 1,y
    bne +
    lda 0,x
    cmp 0,y
+
    rts

; 15. Not commented: if num1 and num2 are the same, the carry says what
; temp and rem are
compare_two
    lda num1
    cmp num2
    bne +
    lda temp
    cmp rem
+
    rts

; 16. Set product (16 bits) to num1 * num2 (signed): the unsigned product,
; less num2 * 256 if num1 is negative, and num1 * 256 if num2 is
signed_mul8
    lda num1
    sta temp
    jsr mul8
    lda temp
    bpl +
    sec
    lda product_hi
    sbc num2
    sta product_hi
+
    lda num2
    bpl +
    sec
    lda product_hi
    sbc temp
    sta product_hi
+
    rts

; 17. Negate a (16 bits)
negate
    sec
    lda #0
    sbc a_lo
    sta a_lo
    lda #0
    sbc a_hi
    sta a_hi
    rts

; 18. Set b (16 bits) to its absolute value
absolute
    lda b_hi
    bpl +
    sec
    lda #0
    sbc b_lo
    sta b_lo
    lda #0
    sbc b_hi
    sta b_hi
+
    rts

; 19. Compare a (16 bits) with b (16 bits), signed: N set if a < b (and
; the carry if a >= b, unsigned)
signed_compare
    lda a_lo
    cmp b_lo
    lda a_hi
    sbc b_hi
    bvc +
    eor #$80
+
    rts

; 20. Not commented: it negates the 32-bit number at result, high byte
; first, which isn't a number here, and 'Negate result+3' would say only
; part of it
negate_high_first
    sec
    lda #0
    sbc result+3
    sta result+3
    lda #0
    sbc result+2
    sta result+2
    lda #0
    sbc result+1
    sta result+1
    lda #0
    sbc result
    sta result
    rts

; 21. Set b (16 bits) to its absolute value: only part of what it does, as
; it then adds b to result (16 bits), so it isn't named from it (as LISP's
; DIVPM, which makes AUXL and ACL positive, then divides them)
absolute_then_add
    lda b_hi
    bpl +
    sec
    lda #0
    sbc b_lo
    sta b_lo
    lda #0
    sbc b_hi
    sta b_hi
+
    clc
    lda result
    adc b_lo
    sta result
    lda result+1
    adc b_hi
    sta result+1
    rts

; 22. Set Y to Y mod A: only part of what it does, as it also stores the
; digit of Y / A at the end of a buffer, at buffer+count, which the numbers
; here can't say, so it isn't named from it (as ANFS's at &978D, called
; with A 100 and then 10)
digit
    sta temp
    tya
    ldx #'0' - 1
    sec
-
    inx
    sbc temp
    bcs -
    adc temp
    tay
    txa
    ldx count
    sta buffer,x
    inc count
    rts

; 23. Write A in decimal at buffer+count, adding the number of characters
; to count: its digits, without leading zeros (as ANFS's at &977C), so it's
; named from it
decimal
    ldx count
    ldy #100
    jsr decimal_digit
    ldy #10
    jsr decimal_digit
    ora #'0'
    sta buffer,x
    inx
    stx count
    rts

; (Set A to A mod Y: only part of what it does, as it also writes the digit
; of A / Y at buffer,X, unless it's a leading zero)
decimal_digit
    sty temp
    ldy #'0' - 1
    sec
-
    iny
    sbc temp
    bcs -
    adc temp
    cpy #'0'
    bne +
    cpx count
    beq ++
+
    pha
    tya
    sta buffer,x
    pla
    inx
++
    rts

; 24. Write A as 2 hex digits (in lower case) at buffer+count, adding the
; number of characters to count, so it's named from it
hex
    pha
    lsr
    lsr
    lsr
    lsr
    jsr hex_digit
    pla

; 25. Write the low 4 bits of A as a hex digit (in lower case) at
; buffer+count, adding the number of characters to count, so it's named
; from it
hex_digit
    and #$0f
    ora #'0'
    cmp #'9' + 1
    bcc +
    adc #'a' - '9' - 2
+
    ldx count
    sta buffer,x
    inc count
    rts

; 26. Read a decimal number from the text at text_ptr+Y into number (16
; bits), leaving Y at the character after it, so it's named from it
read_decimal
    lda #0
    sta number
    sta number+1
read_loop
    lda (text_ptr),y
    sec
    sbc #'0'
    cmp #10
    bcs read_end
    pha
    asl number
    rol number+1
    lda number
    ldx number+1
    asl number
    rol number+1
    asl number
    rol number+1
    clc
    adc number
    sta number
    txa
    adc number+1
    sta number+1
    pla
    clc
    adc number
    sta number
    bcc +
    inc number+1
+
    iny
    bne read_loop
read_end
    rts

; 27. Set Y to the length of the string at the address in str1 (up to a
; 0), so it's named from it
string_length
    ldy #0
-
    lda (str1),y
    beq +
    iny
    bne -
+
    rts

; 28. Copy the string at str1+Y, and the CR at its end, to str2+Y, so it's
; named from it
copy_string
-
    lda (str1),y
    sta (str2),y
    iny
    cmp #13
    bne -
    rts

; 29. Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag
; set if they're the same, the carry set if the first isn't less, so it's
; named from it
compare_strings
-
    lda (str1),y
    cmp (str2),y
    bne +
    iny
    cmp #13
    bne -
    lda #0
+
    rts

; 30. Divide long (32 bits) by dvs (16 bits), giving the quotient in long
; (16 bits) and the remainder in long+2 (16 bits), for dvs up to $7fff (as
; Woz's, in LISP's DIV, which loses the top bit of the remainder as it
; shifts it), so it says so, and its call isn't commented
woz_divide
    ldy #16
-
    asl long
    rol long+1
    rol long+2
    rol long+3
    sec
    lda long+2
    sbc dvs
    tax
    lda long+3
    sbc dvs+1
    bcc +
    stx long+2
    sta long+3
    inc long
+
    dey
    bne -
    rts

; 31. Set A to A mod 10, by subtracting: a number the routine has itself,
; so it's named mod_10 (a_mod_10)
mod_10
    sec
-
    sbc #10
    bcs -
    adc #10
    rts

; 32. Inside a bigger routine (which prints too), a loop that divides
; number (16 bits) by 10, a bit at a time: 'Divide number (16 bits) by 10,
; giving the quotient in number (16 bits) and the remainder in A', at the
; 'ldx #16'
print_number
    ldx #16
    lda #0
-
    asl number
    rol number+1
    rol
    cmp #10
    bcc +
    sbc #10
    inc number
+
    dex
    bne -
    ora #'0'
    jsr oswrch
    rts

; 33. A divide that leaves the remainder where the number was, in X, as
; well as in A: 'Divide X by 5, giving the quotient in Y and the remainder
; in A and X' (Waffle's)
divide_x_by_5
    txa
    ldy #0
divide_loop
    cmp #5
    bcc divide_done
    iny
    sec
    sbc #5
    jmp divide_loop
divide_done
    tax
    rts

; 34. Two 16-bit numbers compared a byte at a time, high bytes only if the
; low bytes are the same, so the carry says nothing: 'Set the zero flag if
; a (16 bits) and b (16 bits) are the same' (whichever seed: random numbers
; are seldom the same, so it's tried when nothing else is found)
same_16
    lda b_lo
    cmp a_lo
    bne same_16_done
    lda b_hi
    cmp a_hi
same_16_done
    rts

; 35. The two bytes of a number compared with each other: the zero flag
; set whenever it's 0, but also for $0101, $ffff and the like, so no
; comment
bytes_same
    ldx n_lo
    txa
    cmp n_hi
    rts

; 36. The zero flag for n_lo * 52 + n_hi * 13, as a byte: set when n (16
; bits) is 0, but also for $0080, so no comment
sum_zero
    lda #0
    ldy n_lo
sum_zero_lo
    cpy #0
    beq sum_zero_hi
    dey
    clc
    adc #52
    jmp sum_zero_lo
sum_zero_hi
    ldy n_hi
sum_zero_loop
    cpy #0
    bne sum_zero_add
    tay
    rts
sum_zero_add
    dey
    clc
    adc #13
    jmp sum_zero_loop
