; Zero page in the On Entry and On Exit notes (November 2026), for
; zero_page_notes (see its control file): which bytes of zero page a
; subroutine reads before changing them (its inputs), with what's known
; about them from all the calls, and the bytes it writes that the code after
; the calls reads, when they're known at all its returns. Assemble with:
;
;   acme -o ../orig/zero_page_notes.orig zero_page_notes.asm
;
; (It isn't meant to do anything useful when run.)

count = $70
ptr = $72
temp = $74
flag = $75
counter = $76
result = $77

    * = $2000

start
    ; 1. save_and_restore saves temp on the stack, changes it and puts it
    ;    back, so temp isn't one of its inputs: it has no notes
    jsr save_and_restore

    ; 2. both calls set count to 3 first, so 'count: 3'; and read_ptr reads
    ;    both bytes of ptr through 'lda (ptr),y' ('ptr and ptr+1 are
    ;    inputs'), as well as Y
    lda #3
    sta count
    ldy #0
    jsr read_ptr
    lda #3
    sta count
    ldy #1
    jsr read_ptr

    ; 3. clear_result always leaves result 0, and the code after the call
    ;    reads it, so 'result: 0' on exit
    jsr clear_result
    lda result
    sta $0400

    ; 4. get_temp returns temp in A, and the code after the call branches
    ;    on the Z flag the load set: so temp is an input
    jsr get_temp
    beq +
    nop
+
    ; 5. test_flag reads flag with BIT, and branches on the N flag that sets
    ;    (flag is an input); bump_counter increments counter (an input)
    jsr test_flag
    jsr bump_counter

    ; 6. copy_to_temp only stores X in temp, and the code after the call
    ;    doesn't read temp: so X is still an input (a store reads the
    ;    register), but temp isn't
    ldx #9
    jsr copy_to_temp
    rts

save_and_restore
    lda temp
    pha
    lda #0
    sta temp
    pla
    sta temp
    rts

read_ptr
    lda (ptr),y
    clc
    adc count
    sta $0401
    rts

clear_result
    lda #0
    sta result
    rts

get_temp
    lda temp
    rts

test_flag
    bit flag
    bmi +
    nop
+
    rts

bump_counter
    inc counter
    rts

copy_to_temp
    stx temp
    rts
