; Where a subroutine writes with an index or through a pointer (November
; 2026), for index_writes (see its control file, which shows the CPU state
; after each instruction): once what's known before each instruction has
; been worked out, what's known about the index or the pointer says where it
; writes, so what the subroutine leaves is known better. Assemble with:
;
;   acme -o ../orig/index_writes.orig index_writes.asm
;
; (It isn't meant to do anything useful when run.)

buffer = $0400

    * = $2000

start
    ; 1. fill_table saves A on the stack, and writes $c0 to $c7 with Y 0 to
    ;    7 ('sta $00c0,y', which could be as far as page 1 if Y weren't
    ;    known): so it doesn't change what it saved, and A is preserved
    lda #9
    jsr fill_table
    sta $81                 ; A=9

    ; 2. clear_zero_page writes $40 to $47 with X 0 to 7: so $90, which it
    ;    doesn't write, is still 7 after the call
    lda #7
    sta $90
    jsr clear_zero_page
    lda $90                 ; A=7
    sta $82

    ; 3. clear_buffer writes through the pointer at $70, which every call
    ;    sets to buffer: so it doesn't write to the stack, and A is
    ;    preserved
    lda #<buffer
    sta $70
    lda #>buffer
    sta $71
    lda #3
    jsr clear_buffer
    sta $83                 ; A=3
    rts

fill_table
    pha
    ldy #7
    lda #0
-   sta $00c0,y
    dey
    bpl -
    pla
    rts

clear_zero_page
    ldx #7
    lda #0
-   sta $40,x
    dex
    bpl -
    rts

clear_buffer
    pha
    ldy #0
    lda #0
-   sta ($70),y
    iny
    bne -
    pla
    rts
