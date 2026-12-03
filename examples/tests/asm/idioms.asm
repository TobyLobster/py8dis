; Small idioms (December 2026), for idioms (see its control file): hex
; digits, negating A, copying or setting whole pages of memory, and
; absolute values and differences, which py8dis comments with what they do.
; Assemble with: acme -o ../orig/idioms.orig idioms.asm

src = $70                           ; two bytes
dst = $72                           ; two bytes
count = $74
vol_lo = $75
vol_hi = $76

    * = $2000

; The cases, each entered from this table (so that nothing's known about
; the registers coming in)
start
    !word hex_digit, low_bits, decimal, lower_case, high_bit
    !word not_hex, negate, nine_minus, count_minus, known_carry
    !word conditional, sixteen_bits, copy_pages, clear_pages, set_pages
    !word inner_to_outer, y_not_known, absolute, absolute_less, difference
    !word difference_less, not_difference

; 1. Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')
hex_digit
    cld
    cmp #10
    bcc +
    adc #6
+
    adc #'0'
    rts

; 2. Convert the low 4 bits of A to a hex digit
low_bits
    cld
    and #$0f
    cmp #10
    bcc +
    adc #6
+
    adc #'0'
    jmp $ffee

; 3. The same, using decimal mode
decimal
    sed
    cmp #10
    adc #'0'
    cld
    rts

; 4. Lower case
lower_case
    cld
    cmp #10
    bcc +
    adc #$26
+
    adc #'0'
    rts

; 5. With bit 7 set (as an Apple II prints them), after ORA
high_bit
    cld
    and #$0f
    ora #$b0
    cmp #$ba
    bcc +
    adc #6
+
    rts

; 6. Not a hex digit: 10 becomes '@'
not_hex
    cld
    cmp #10
    bcc +
    adc #5
+
    adc #'0'
    rts

; 7. Negate A
negate
    eor #$ff
    clc
    adc #1
    rts

; 8. Set A to 9 - A
nine_minus
    eor #$ff
    sec
    adc #9
    rts

; 9. Set A to count - A
count_minus
    eor #$ff
    sec
    adc count
    rts

; 10. Negate A, with the carry known to be clear
known_carry
    clc
    eor #$ff
    adc #1
    rts

; 11. Not negating A, as the EOR is skipped for A positive: Set A to its
; absolute value, less 1 if it's negative (then add 1)
conditional
    cmp #0
    bpl +
    eor #$ff
+
    clc
    adc #1
    rts

; 12. Set the 16-bit vol to -A (with the arithmetic on vol)
sixteen_bits
    eor #$ff
    clc
    adc #1
    sta vol_lo
    lda #$ff
    adc #0
    sta vol_hi
    rts

; 13. Copy X pages from the address in src to the address in dst
copy_pages
    ldy #0
-
    lda (src),y
    sta (dst),y
    iny
    bne -
    inc src+1
    inc dst+1
    dex
    bne -
    rts

; 14. Clear 4 pages at the address in dst
clear_pages
    ldx #4
    ldy #0
    tya
-
    sta (dst),y
    iny
    bne -
    inc dst+1
    dex
    bne -
    rts

; 15. Set N pages at the address in dst to $20, N being count
set_pages
    ldy #0
-
    lda #$20
    sta (dst),y
    iny
    bne -
    inc dst+1
    dec count
    bne -
    rts

; 16. Copy X pages, the inner BNE going to the outer one
inner_to_outer
    ldy #0
--
    lda (src),y
    sta (dst),y
    iny
    bne +
    inc src+1
    inc dst+1
    dex
+
    bne --
    rts

; 17. Not commented: Y isn't known to be 0 coming in
y_not_known
-
    lda (src),y
    sta (dst),y
    iny
    bne -
    inc src+1
    inc dst+1
    dex
    bne -
    rts

; 18. Set A to the absolute value of count
absolute
    lda count
    bpl +
    eor #$ff
    clc
    adc #1
+
    rts

; 19. Set A to its absolute value, less 1 if it's negative
absolute_less
    cmp #0
    bpl +
    eor #$ff
+
    rts

; 20. Set A to the difference between src and count
difference
    lda src
    sec
    sbc count
    bcs +
    eor #$ff
    adc #1
+
    rts

; 21. Set A to the difference between A and 10, less 1 if A < 10
difference_less
    sec
    sbc #10
    bcs +
    eor #$ff
+
    rts

; 22. Not commented: Y is set too when A is negated
not_difference
    sec
    sbc count
    bcs +
    eor #$ff
    ldy #0
+
    rts
