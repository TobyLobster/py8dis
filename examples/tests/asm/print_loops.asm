; Loops that print, on the BBC Micro (December 2026), for print_loops (see
; its control file): py8dis follows each one to work out what it writes with
; OSWRCH (or OSASCI), and describes it as VDU commands.
; Assemble with: acme -o ../orig/print_loops.orig print_loops.asm

oswrch = $ffee
osasci = $ffe3
ptr = $70                           ; (a pointer in zero page)
count = $72

    * = $2000

start
    jsr message
    jsr backwards
    jsr spaces
    jsr repeated
    jsr top_bit
    jsr bytes
    jsr pointer
    ldx #<first_message             ; 8. the same routine with two messages
    ldy #>first_message
    jsr print_xy
    ldx #<second_message
    ldy #>second_message
    jsr print_xy
    jsr print_fixed                 ; 9. a routine that prints the same
    jsr print_fixed                 ;    thing each time: no comments here
    jsr set_move_y                  ; 10. a VDU parameter the code changes,
    ldx #<move_message              ;     in a message with its length first
    ldy #>move_message
    jsr print_counted
    ldx #<rule                      ; 11. a row of underscores
    ldy #>rule
    jsr print_xy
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

; 7. Through a pointer set just before the loop
pointer
    lda #<pointer_text
    sta ptr
    lda #>pointer_text
    sta ptr+1
    ldy #0
pointer_loop
    lda (ptr),y
    beq pointer_done
    jsr oswrch
    iny
    bne pointer_loop
pointer_done
    rts

; A routine that prints the message whose address is in X and Y, up to a 0:
; each call says what it prints
print_xy
    stx ptr
    sty ptr+1
    ldy #0
print_xy_loop
    lda (ptr),y
    beq print_xy_done
    jsr oswrch
    iny
    bne print_xy_loop
print_xy_done
    rts

; Set the y of the MOVE in move_message (elsewhere, so at the call to
; print_xy it isn't known)
set_move_y
    lda #5
    sta move_y
    rts

; A routine that prints the message whose address is in X and Y, its length
; first (as Chuckie Egg's does): it goes on past a byte that isn't known
print_counted
    stx ptr
    sty ptr+1
    ldy #0
    lda (ptr),y
    sta count
print_counted_loop
    iny
    lda (ptr),y
    jsr oswrch
    cpy count
    bne print_counted_loop
    rts

; A routine that prints the same thing each time
print_fixed
    ldx #0
print_fixed_loop
    lda fixed_text,x
    beq print_fixed_done
    jsr oswrch
    inx
    bne print_fixed_loop
print_fixed_done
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
pointer_text
    !text "Pointer", 0
first_message
    !text "First", 0
second_message
    !text "Second", 0
fixed_text
    !text "Fixed", 0
move_message
    !byte 6                         ; (its length)
    !byte 25, 4, 1, 1               ; MOVE 257,
move_y
    !byte 1, 1                      ; (y's low byte, which the code changes)
rule
    !fill 40, '_'
    !byte 0
