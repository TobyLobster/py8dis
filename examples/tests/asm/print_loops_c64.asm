; Loops that print, on the C64 (December 2026), for print_loops_c64 (see its
; control file): py8dis follows each one to work out what it outputs with
; CHROUT, and describes it in PETSCII.
; Assemble with: acme -o ../orig/print_loops_c64.orig print_loops_c64.asm

chrout = $ffd2

    * = $c000

start
    jsr message
    jsr to_the_drive
    rts

; 1. A message with control codes, up to a 0
message
    ldx #0
message_loop
    lda message_text,x
    beq message_done
    jsr chrout
    inx
    bne message_loop
message_done
    rts

; 2. Bytes sent to a disk drive (after CHKOUT, say): code for the drive, not
;    text, so what they do isn't described
to_the_drive
    ldy #0
to_the_drive_loop
    lda drive_code,y
    jsr chrout
    iny
    cpy #6
    bne to_the_drive_loop
    rts

message_text
    !byte $93                       ; clear the screen
    !text "HELLO", 13
    !byte $1c                       ; red
    !text "THERE", 0
drive_code
    !byte $a9, $00, $8d, $00, $1c, $60
