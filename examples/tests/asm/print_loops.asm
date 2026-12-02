; Loops that print, on the BBC Micro (December 2026), for print_loops (see
; its control file): py8dis follows each one to work out what it writes with
; OSWRCH (or OSASCI), and describes it as VDU commands.
; Assemble with: acme -o ../orig/print_loops.orig print_loops.asm

oswrch = $ffee
osasci = $ffe3

    * = $2000

start
    jsr message
    jsr backwards
    jsr spaces
    jsr repeated
    jsr top_bit
    jsr bytes
    rts

; 1. A message up to a 0, with OSASCI's new line
message
    ldx #0
message_loop
    lda message_text,x
    beq message_done
    jsr osasci
    inx
    bne message_loop
message_done
    rts

; 2. A VDU sequence stored last byte first, printed with DEX
backwards
    ldx #backwards_end - backwards_text - 1
backwards_loop
    lda backwards_text,x
    jsr oswrch
    dex
    bpl backwards_loop
    rts

; 3. The same character again and again
spaces
    ldx #10
    lda #' '
spaces_loop
    jsr oswrch
    dex
    bne spaces_loop
    rts

; 4. The same characters again and again: a loop round straight-line code
repeated
    ldy #3
repeated_loop
    lda #'<'
    jsr oswrch
    lda #'>'
    jsr oswrch
    dey
    bne repeated_loop
    rts

; 5. A message whose last character has bit 7 set
top_bit
    ldy #0
top_bit_loop
    lda top_bit_text,y
    bmi top_bit_last
    jsr oswrch
    iny
    bne top_bit_loop
top_bit_last
    and #$7f
    jmp oswrch

; 6. Bytes that aren't a sequence of whole VDU commands (a VDU 22 without
;    its mode): what they do isn't described
bytes
    ldx #0
bytes_loop
    lda bytes_data,x
    jsr oswrch
    inx
    cpx #2
    bne bytes_loop
    rts

message_text
    !text "Hello", 13, "World", 0
backwards_text
    !text "YGRENE"                  ; ("ENERGY", backwards)
    !byte 17, 33, 31                ; (VDU 31,33,17, backwards)
backwards_end
top_bit_text
    !text "Don", 'e' + $80
bytes_data
    !byte 65, 22
