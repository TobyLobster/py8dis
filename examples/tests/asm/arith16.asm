; Arithmetic on numbers in memory (December 2026), for arith16 (see its
; control file): runs of instructions that increment, decrement, add to or
; subtract from numbers of two or more bytes, which py8dis comments with what
; they do, e.g. 'Add $28 to ptr (16 bits)'. A number whose bytes' labels are
; a name with e.g. '_lo' and '_hi' after it is called by the name ('dest').
; Assemble with: acme -o ../orig/arith16.orig arith16.asm

ptr = $70
dest_lo = $72
dest_hi = $73
count = $74
total = $75                         ; three bytes, low byte first
big = $78                           ; three bytes, high byte first
big2 = $7b                          ; three bytes, high byte first
score_hi = $7e                      ; two bytes, high byte first
score_lo = $7f
speed = $8f                         ; a label of its own (see case 3)
speed_low = $80                     ; a number split in two
speed_high = $88
values_low = $2500                  ; numbers split in two tables
values_high = $2510
table = $2400

    * = $2000

start
    jsr increment
    jsr increment24
    jsr increment_split
    jsr increment_indexed
    jsr decrement
    jsr decrement_ldx
    jsr add_immediate
    jsr add_word
    jsr add_table
    jsr add_memory
    jsr add_byte
    jsr add_y
    jsr add_a
    jsr add_carry_set
    jsr carry_known
    jsr carry_not_known
    jsr subtract_immediate
    jsr subtract_word
    jsr difference
    jsr sum
    jsr add_negative
    jsr add_one
    jsr negate
    jsr high_byte_first
    jsr high_byte_first16
    jsr decimal
    jsr indirect
    jsr not_a_number
    jsr shifted
    jsr split_tables
    rts

; 1. Increment ptr (16 bits)
increment
    inc ptr
    bne +
    inc ptr+1
+   rts

; 2. Increment total (24 bits)
increment24
    inc total
    bne +
    inc total+1
    bne +
    inc total+2
+   rts

; 3. Increment speed_high:speed_low (16 bits): not 'speed', which is a label
; somewhere else
increment_split
    inc speed_low
    bne +
    inc speed_high
+   rts

; 4. Increment values,X (16 bits)
increment_indexed
    ldx #2
    inc values_low,x
    bne +
    inc values_high,x
+   rts

; 5. Decrement ptr (16 bits)
decrement
    lda ptr
    bne +
    dec ptr+1
+   dec ptr
    rts

; 6. Decrement dest (16 bits), with LDX
decrement_ldx
    ldx dest_lo
    bne +
    dec dest_hi
+   dec dest_lo
    rts

; 7. Add $28 to ptr (16 bits)
add_immediate
    clc
    lda ptr
    adc #40
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 8. Add $0140 to ptr (16 bits)
add_word
    clc
    lda ptr
    adc #<$0140
    sta ptr
    lda ptr+1
    adc #>$0140
    sta ptr+1
    rts

; 9. Set ptr to table + the byte at count (16 bits) (with '#<table' and
; '#>table' from the control file)
add_table
    clc
add_table_low
    lda #<table
    adc count
    sta ptr
add_table_high
    lda #>table
    adc #0
    sta ptr+1
    rts

; 10. Add dest to ptr (16 bits)
add_memory
    clc
    lda ptr
    adc dest_lo
    sta ptr
    lda ptr+1
    adc dest_hi
    sta ptr+1
    rts

; 11. Add the byte at count to ptr (16 bits)
add_byte
    lda ptr
    clc
    adc count
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 12. Add Y to ptr (16 bits)
add_y
    tya
    clc
    adc ptr
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 13. Add A to ptr (16 bits)
add_a
    clc
    adc ptr
    sta ptr
    lda #0
    adc ptr+1
    sta ptr+1
    rts

; 14. Add 4 to ptr (16 bits): 3, with the carry set
add_carry_set
    sec
    lda ptr
    adc #3
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 15. Add 5 to ptr (16 bits), with the carry known to be clear (from the
; branch that isn't taken)
carry_known
    lda count
    cmp #5
    bcs +
    lda ptr
    adc #5
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 16. No comment: the carry isn't known
carry_not_known
    lda ptr
    adc #1
    sta ptr
    bcc +
    inc ptr+1
+   rts

; 17. Subtract 8 from ptr (16 bits)
subtract_immediate
    sec
    lda ptr
    sbc #8
    sta ptr
    bcs +
    dec ptr+1
+   rts

; 18. Subtract dest from ptr (16 bits)
subtract_word
    sec
    lda ptr
    sbc dest_lo
    sta ptr
    lda ptr+1
    sbc dest_hi
    sta ptr+1
    rts

; 19. Set total to ptr - dest (16 bits)
difference
    sec
    lda ptr
    sbc dest_lo
    sta total
    lda ptr+1
    sbc dest_hi
    sta total+1
    rts

; 20. Set total to dest + ptr (16 bits)
sum
    clc
    lda dest_lo
    adc ptr
    sta total
    lda dest_hi
    adc ptr+1
    sta total+1
    rts

; 21. Subtract 8 from ptr (16 bits): adding $fff8
add_negative
    clc
    lda ptr
    adc #$f8
    sta ptr
    lda ptr+1
    adc #$ff
    sta ptr+1
    rts

; 22. Increment ptr (16 bits): adding 1
add_one
    clc
    lda ptr
    adc #1
    sta ptr
    lda ptr+1
    adc #0
    sta ptr+1
    rts

; 23. Negate ptr (16 bits)
negate
    sec
    lda #0
    sbc ptr
    sta ptr
    lda #0
    sbc ptr+1
    sta ptr+1
    rts

; 24. Add big2 to big (24 bits, high byte first)
high_byte_first
    clc
    lda big+2
    adc big2+2
    sta big+2
    lda big+1
    adc big2+1
    sta big+1
    lda big
    adc big2
    sta big
    rts

; 25. Increment score (16 bits)
high_byte_first16
    inc score_lo
    bne +
    inc score_hi
+   rts

; 26. Decimal mode: numbers in binary-coded decimal ('Increment ptr (4
; digits, BCD)', see bcd_arithmetic)
decimal
    sed
    clc
    lda ptr
    adc #1
    sta ptr
    lda ptr+1
    adc #0
    sta ptr+1
    cld
    rts

; 27. No comment: through a pointer
indirect
    ldy #0
    clc
    lda (ptr),y
    adc #1
    sta (ptr),y
    iny
    lda (ptr),y
    adc #0
    sta (ptr),y
    rts

; 28. No comment: the same byte twice
not_a_number
    clc
    adc ptr
    sta ptr
    bcc +
    inc ptr
+   rts

; 29. Set ptr to ptr+1:A + table (16 bits), A being the low byte that the
; shift left made
shifted
    lda count
    asl
    rol ptr+1
    clc
shifted_low
    adc #<table
    sta ptr
    lda ptr+1
shifted_high
    adc #>table
    sta ptr+1
    rts

; 30. Add the byte at count to values,X (16 bits)
split_tables
    ldx #4
    clc
    lda values_low,x
    adc count
    sta values_low,x
    lda values_high,x
    adc #0
    sta values_high,x
    rts
