; Subroutines that use the data after the JSRs that call them (November
; 2026), for inline_data (see its control file, which uses acorn.bbc() but
; gives no hooks): py8dis follows what each does for each call, marks the
; data, and goes on where it returns to. Assemble with:
;
;   acme -o ../orig/inline_data.orig inline_data.asm
;
; (It isn't meant to do anything useful when run.)

oswrch = $ffee
ptr = $70

    * = $2000

start
    ; 1. print_stringz prints the string after the call, up to a zero, and
    ;    returns after the zero
    jsr print_stringz
    !text "Hello", 0
    ; 2. print_stringhi prints the string after the call, up to a byte with
    ;    bit 7 set, and returns to that byte (the next instruction, here
    ;    'lda #1', $a9)
    jsr print_stringhi
    !text "World"
    lda #1
    ; 3. skip_word skips the two bytes after the call (by adding 2 to its
    ;    return address on the stack)
    jsr skip_word
    !word $1234
    ; 4. save_registers takes its return address off the stack and puts it
    ;    back, so it returns after the call as usual
    jsr save_registers
    ldx #2
    ; 5. error raises an error with BRK, with the message after the call,
    ;    which doesn't return: so nothing after the message is traced from
    ;    here
    jsr error
    !text "Bad", 0
    !byte $ff, $ff          ; (not code)

print_stringz
    pla
    sta ptr
    pla
    sta ptr+1
    ldy #0
-   inc ptr
    bne +
    inc ptr+1
+   lda (ptr),y
    beq +
    jsr oswrch
    jmp -
+   inc ptr
    bne +
    inc ptr+1
+   jmp (ptr)

print_stringhi
    pla
    sta ptr
    pla
    sta ptr+1
    ldy #1
-   lda (ptr),y
    bmi +
    jsr oswrch
    iny
    bne -
+   tya
    clc
    adc ptr
    sta ptr
    bcc +
    inc ptr+1
+   jmp (ptr)

skip_word
    tsx
    lda $0101,x
    clc
    adc #2
    sta $0101,x
    bcc +
    inc $0102,x
+   rts

save_registers
    pla
    tax
    pla
    tay
    lda #0
    sta $71
    tya
    pha
    txa
    pha
    rts

error
    pla
    sta ptr
    pla
    sta ptr+1
    ldy #0
-   iny
    lda (ptr),y
    sta $0100,y
    bne -
    sta $0100
    jmp $0100
