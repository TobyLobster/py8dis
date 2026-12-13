; Multiplying by a constant (December 2026), for multiply (see its control
; file): runs of shifts, copies and additions that multiply a byte, or a
; 16-bit number, by a constant, which py8dis comments with what they work out.
; Assemble with: acme -o ../orig/multiply.orig multiply.asm

ptr = $70
t = $72
m = $73
n = $74                             ; two bytes
hi = $76
u = $77
table = $2400
values_low = $2500                  ; a table of low bytes
values_high = $2510                 ; and one of high bytes

    * = $2000

; The cases, each entered from this table (so that nothing's known about
; the registers coming in)
start
    !word times_ten, in_memory, times_seven, widening, table_entry
    !word sixteen_bits, decremented, added, power_of_two, not_linear
    !word digit, split_table, long_run

; 1. Multiply A by 10
times_ten
    sta t
    asl
    asl
    adc t
    asl
    rts

; 2. Multiply m by 5
in_memory
    lda m
    asl
    asl
    adc m
    sta m
    rts

; 3. Set A to Y * 7
times_seven
    sty t
    tya
    asl
    asl
    asl
    sec
    sbc t
    rts

; 4. Set hi:A to A * 8 (16 bits)
widening
    ldy #0
    sty hi
    asl
    rol hi
    asl
    rol hi
    asl
    rol hi
    rts

; 5. Set ptr to A * 4 + table (16 bits), with '#<table' and '#>table' from
; the control file
table_entry
    ldy #0
    sty ptr+1
    asl
    rol ptr+1
    asl
    rol ptr+1
table_low
    adc #<table
    sta ptr
    lda ptr+1
table_high
    adc #>table
    sta ptr+1
    rts

; 6. Multiply n by 5 (16 bits)
sixteen_bits
    ldx n+1
    lda n
    asl n
    rol n+1
    asl n
    rol n+1
    adc n
    sta n
    txa
    adc n+1
    sta n+1
    rts

; 7. Set hi:A to (X - 1) * 4 (16 bits)
decremented
    lda #0
    sta hi
    dex
    txa
    asl
    rol hi
    asl
    rol hi
    rts

; 8. Add m * 10 to A
added
    sta u
    lda m
    asl
    asl
    adc m
    asl
    adc u
    rts

; 9. No comment: a power of two
power_of_two
    asl
    asl
    asl
    asl
    rts

; 10. No comment: AND isn't linear, so it stops before it
not_linear
    asl
    and #$f0
    asl
    asl
    rts

; 11. Set A to A * 10 + '0' (a named constant, from the control file)
digit
    sta t
    asl
    asl
    adc t
    asl
digit_add
    adc #'0'
    rts

; 12. Set A:X to A * 8 + values,Y (16 bits): values_low,Y and values_high,Y
; are called by the name their labels share
split_table
    ldy #0
    sty hi
    asl
    rol hi
    asl
    rol hi
    asl
    rol hi
    ldy u
    clc
    adc values_low,y
    tax
    lda hi
    adc values_high,y
    rts

; 13. A run longer than the follower first looks (16 instructions): 'Set
; ptr to A * 8 + table+1,Y:table,Y + $3200 (16 bits)' at the first ASL, and
; 'Set A:n to n * 8 (16 bits)' at the 'lda #0' (not 'n * 4' at the first
; ASL, where the 16 instructions end part way through the shifts)
long_run
    asl
    asl
    asl
    clc
    ldy u
    adc table,y
    sta ptr
    lda table+1,y
    adc #$32
    sta ptr+1
    lda #0
    asl n
    rol
    asl n
    rol
    asl n
    rol
    tax
    lda (ptr),y
    rts
