; A BBC Micro program (December 2026), for python/keys_and_crtc.py: more
; loops that wait for a key (waitloops6502.py and acorninput.py), loops
; that test keys from a table, and loops that set CRTC registers from a
; table (acornhardware.py). Waits: OSBYTE &81 with Y &81 (from TAY) and the
; result in C; while SHIFT is held; OSBYTE &7A for any key, or none; the
; keyboard read directly through a routine; a routine that can't be followed
; in the loop; a character with a time limit; a range of characters across
; kinds; and OSBYTE &76 in the loop. Tables: INKEY numbers tested with
; OSBYTE &81, and internal key numbers with masks (every 2nd byte) tested
; through the System VIA's port A. CRTC: registers 0 to 13 from a table,
; pairs of register and value, and registers from a table of their own. Not
; commented: a CRTC register that the 6845 doesn't have. Assemble with:
;
;   acme -o ../orig/keys_and_crtc.orig keys_and_crtc.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

osrdch = $ffe0
osbyte = $fff4
crtc_address = $fe00
crtc_data = $fe01
system_via_orb = $fe40
system_via_ddra = $fe43
system_via_ora_nh = $fe4f

count = $70
bits = $71
ptr = $72

    * = $2000

start
    ; 1. The SPACE key, with Y from TAY (&81) and the result in C
loop1
    lda #$81
    ldx #$9d
    tay
    jsr osbyte
    bcc loop1

    ; 2. While SHIFT is held
loop2
    lda #$81
    ldx #$ff
    ldy #$ff
    jsr osbyte
    cpx #0
    bne loop2

    ; 3. Any key, then none (OSBYTE &7A)
loop3
    lda #$7a
    jsr osbyte
    cpx #$ff
    beq loop3
loop3b
    lda #$7a
    jsr osbyte
    cpx #$ff
    bne loop3b

    ; 4. The SPACE key, read directly through a routine
loop4
    ldx #$62
    jsr test_key
    bpl loop4

    ; 5. A routine that can't be followed in the loop
loop5
    jsr osrdch
    cmp #'J'
    bne got5
    jsr unknown
    jmp loop5
got5

    ; 6. A character with a time limit
loop6
    lda #$81
    ldx #10
    ldy #0
    jsr osbyte
    bcs loop6
    cpx #'Y'
    bne loop6

    ; 7. SPACE to '~'
loop7
    jsr osrdch
    cmp #' '
    bcc loop7
    cmp #$7f
    bcs loop7

    ; 8. RETURN, with OSBYTE &76 (the keyboard lights) in the loop
loop8
    lda #$76
    jsr osbyte
    jsr osrdch
    cmp #13
    bne loop8

    ; 9. A table of INKEY numbers
    lda #3
    sta count
loop9
    ldy count
    ldx keys,y
    ldy #$ff
    lda #$81
    jsr osbyte
    cpx #$ff
    beq pressed9
    dec count
    bpl loop9
pressed9

    ; 10. Internal key numbers with masks, through port A
    jsr scan_keys

    ; 11. CRTC registers 0 to 13
    ldx #13
loop11
    stx crtc_address
    lda crtc,x
    sta crtc_data
    dex
    bpl loop11

    ; 12. Pairs of register and value
    ldx #0
loop12
    lda pairs,x
    sta crtc_address
    inx
    lda pairs,x
    sta crtc_data
    inx
    cpx #6
    bne loop12

    ; 13. Registers from a table of their own
    ldx #1
loop13
    lda registers,x
    sta crtc_address
    lda values,x
    sta crtc_data
    dex
    bpl loop13

    ; Not commented: a register the 6845 doesn't have
    ldx #1
loop14
    lda bad_registers,x
    sta crtc_address
    lda values,x
    sta crtc_data
    dex
    bpl loop14
    rts

test_key
    sei
    lda #$7f
    sta system_via_ddra
    lda #3
    sta system_via_orb
    stx system_via_ora_nh
    lda system_via_ora_nh
    pha
    lda #$0b
    sta system_via_orb
    cli
    pla
    rts

unknown
    ldy #0
    lda (ptr),y
    sta (ptr),y
    rts

scan_keys
    ldy #0
    sei
    lda #$7f
    sta system_via_ddra
    lda #3
    sta system_via_orb
    ldx #0
loop10
    lda key_bits,x
    cmp #$ff
    beq done10
    inx
    sta system_via_ora_nh
    lda system_via_ora_nh
    and #$80
    beq skip10
    tya
    ora key_bits,x
    tay
skip10
    inx
    jmp loop10
done10
    lda #$0b
    sta system_via_orb
    cli
    sty bits
    rts

keys
    !byte $9e, $bd, $b7, $97
key_bits
    !byte $61, 1, $42, 2, $62, 4, $ff
crtc
    !byte $7f, $50, $62, $28, $26, $00, $20, $22, $01, $07, $67, $08, $06, $00
pairs
    !byte 10, $20, 12, $06, 13, $00
registers
    !byte 6, 7
values
    !byte $1f, $22
bad_registers
    !byte 20, 6
