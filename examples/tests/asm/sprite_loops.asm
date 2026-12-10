; Loops that draw sprites on the BBC Micro's screen (December 2026), for
; python/sprite_loops.py: combineloops6502.py follows each and comments what
; it does, with a pointer that goes a row at a time down the screen (the
; next character row 640 bytes on after every 8th row), in one column or a
; block of them, or along it 8 bytes (a character) at a time; a sprite whose
; address the code writes into the instruction; a sprite's bytes shifted
; before they're drawn; a sprite drawn last byte first; one that skips
; bytes of 0 (which exclusive-ORing would leave as they are); and a sprite
; combined with the background into a third place. Assemble with:
;
;   acme -o ../orig/sprite_loops.orig sprite_loops.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

screen = $70
src = $72
dst = $74
buffer = $3000

    * = $2000

start
    jsr column
    jsr block
    jsr along
    lda #<sprite4
    sta smc+1
    lda #>sprite4
    sta smc+2
    jsr modified
    jsr shifted
    jsr backwards
    jsr skip_zero
    jsr into_buffer
    rts

    ; 1. One column, a row at a time down the screen
column
    ldx #0
loop1
    ldy #0
    lda sprite1,x
    eor (screen),y
    sta (screen),y
    inc screen
    lda screen
    and #7
    bne same_row1
    lda screen
    clc
    adc #<(640-8)
    sta screen
    lda screen+1
    adc #>(640-8)
    sta screen+1
same_row1
    inx
    cpx #24
    bne loop1
    rts

    ; 2. Two columns (two bytes across), a row at a time down the screen
block
    ldx #0
loop2
    ldy #0
    lda sprite2,x
    eor (screen),y
    sta (screen),y
    inx
    ldy #8
    lda sprite2,x
    eor (screen),y
    sta (screen),y
    inx
    inc screen
    lda screen
    and #7
    bne same_row2
    lda screen
    clc
    adc #<(640-8)
    sta screen
    lda screen+1
    adc #>(640-8)
    sta screen+1
same_row2
    cpx #32
    bne loop2
    rts

    ; 3. Along the screen, a character (8 bytes) at a time
along
    ldx #0
loop3
    ldy #0
    lda sprite3,x
    ora (screen),y
    sta (screen),y
    lda screen
    clc
    adc #8
    sta screen
    bcc same_page3
    inc screen+1
same_page3
    inx
    cpx #10
    bne loop3
    rts

    ; 4. From the address written into the instruction (at the start)
modified
    ldy #15
loop4
smc
    lda $ffff,y
    eor (dst),y
    sta (dst),y
    dey
    bpl loop4
    rts

    ; 5. Shifted right 4 bits (the left pixels of a MODE 2 byte to the right)
shifted
    ldy #7
loop5
    lda (src),y
    lsr
    lsr
    lsr
    lsr
    eor (dst),y
    sta (dst),y
    dey
    bpl loop5
    rts

    ; 6. Last byte first (e.g. drawn upside down)
backwards
    ldx #0
    ldy #7
loop6
    lda sprite6,x
    eor (dst),y
    sta (dst),y
    inx
    dey
    bpl loop6
    rts

    ; 7. Skipping bytes of 0
skip_zero
    ldy #7
loop7
    lda (src),y
    beq skip7
    eor (dst),y
    sta (dst),y
skip7
    dey
    bpl loop7
    rts

    ; 8. Two runs of bytes into a third place
into_buffer
    ldx #15
loop8
    lda background,x
    eor sprite4,x
    sta buffer,x
    dex
    bpl loop8
    rts

sprite1
    !fill 24, $11
sprite2
    !fill 32, $22
sprite3
    !fill 10, $33
sprite4
    !fill 16, $44
sprite6
    !fill 8, $66
background
    !fill 16, $88
