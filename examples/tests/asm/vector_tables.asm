; Jump tables stored in a vector that code elsewhere jumps through (November
; 2026), for vector_tables (see its control file), and code that nothing
; traced reaches, for the warning test untraced_code. Assemble with:
;
;   acme -o ../orig/vector_tables.orig vector_tables.asm
;
; (It isn't meant to do anything useful when run.)

vector = $0400
pointer = $80

    * = $2000

start
    jsr set_handler
    jsr dispatch
    jsr set_pointer
    jsr use_pointer
    jsr print
    rts

; 1. The address from a table of words is stored in a vector, for a JMP
;    through it in another subroutine. X is 0 or 2, so the table has 2
;    entries, and the code they point to is traced. (Comparing the vector's
;    high byte doesn't stop it.)
set_handler
    lda $70
    and #2
    tax
    lda handlers,x
    sta vector
    lda handlers+1,x
    sta vector+1
    rts

dispatch
    lda vector+1
    cmp #>handler0
    bne dispatch_done
    jmp (vector)
dispatch_done
    rts

handlers
    !word handler0, handler1

handler0
    lda #0
    sta $71
    rts
handler1
    lda #1
    sta $71
    rts

; 2. A pointer in zero page is stored in the same way, and jumped through,
;    but also read through ('lda (pointer),y'), so its table isn't taken to
;    be one of code addresses
set_pointer
    lda $72
    and #2
    tax
    lda pointers,x
    sta pointer
    lda pointers+1,x
    sta pointer+1
    rts

use_pointer
    ldy #0
    lda (pointer),y
    bne use_done
    jmp (pointer)
use_done
    rts

pointers
    !word message1, message2

message1
    !text "One", 0
message2
    !text "Two", 0

print
    lda #'*'
    jsr oswrch
    rts

oswrch
    sta $77
    rts

; 3. Code that nothing traced reaches (as if from a table the control file
;    doesn't mark): it calls print, a subroutine the code calls, twice
untraced
    jsr print
    ldx #2
    jsr print
    dex
    rts
