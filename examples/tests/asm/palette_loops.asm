; Loops that set the BBC Micro's palette (December 2026), for palette_loops
; (see its control file), which py8dis comments with what they set.
; Assemble with: acme -o ../orig/palette_loops.orig palette_loops.asm

palette = $fe21                     ; the video ULA's palette register
ram_table = $0700                   ; a table that isn't in the program

    * = $2000

start
    ; 1. 'Set 16 palette entries from the table at colours', each byte of
    ; the table saying what it sets
    ldx #15
-
    lda colours,x
    sta palette
    dex
    bpl -

    ; 2. 'Set 4 palette entries from the table at four' (counting up)
    ldx #0
-
    lda four,x
    sta palette
    inx
    cpx #4
    bne -

    ; 3. 'Set palette entries 0 to 15 to physical colour 0 (black)': no
    ; table
    lda #7
    clc
-
    sta palette
    adc #$10
    bcc -

    ; 4. 'Set palette entries 0 to 7 to physical colour 0 (black), and 8
    ; to 15 to physical colour 7 (white)'
    ldy #0
-
    tya
    asl
    asl
    asl
    asl
    cpy #8
    bcc +
    ora #7
    eor #7
    bcs ++
+
    ora #7
++
    sta palette
    iny
    cpy #16
    bne -

    ; 5. 'Set 8 palette entries from the table at ram_table' (not in the
    ; program)
    ldx #7
-
    lda ram_table,x
    sta palette
    dex
    bpl -

    ; 6. Not commented: what's written isn't the byte of the table (which
    ; isn't in the program)
    ldx #7
-
    lda ram_table + 8,x
    eor #7
    sta palette
    dex
    bpl -
    rts

colours
    !byte $07, $16, $25, $34, $43, $52, $61, $70
    !byte $87, $96, $a5, $b4, $c3, $d2, $e1, $f0
four
    !byte $07, $17, $20, $30
