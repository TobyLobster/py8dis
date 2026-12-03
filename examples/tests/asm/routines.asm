; Subroutines recognised by running them (December 2026), for routines (see
; its control file): multiplying, dividing, a square root and binary-coded
; decimal, numbers and blocks of memory through pointers, and comparisons,
; which py8dis comments with what they work out.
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
    jsr fill
    jsr copy
    jsr mul_pointer
    jsr compare
    jsr compare_indexed
    jsr compare_two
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
