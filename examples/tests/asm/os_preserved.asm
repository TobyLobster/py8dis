; What the ROM routines of the C128, the Plus/4, the PET and the Apple II
; leave unchanged (November 2026), as commodore.c128(), commodore.plus4(),
; commodore.pet() and apple.apple2() declare it, for the os_preserved_c128,
; os_preserved_plus4, os_preserved_pet and os_preserved_apple2 tests (see
; their control files). Each part sets registers to known values, calls a
; routine, then uses them, so the CPU state shown after each instruction
; says what's known after the call. Assemble with:
;
;   acme -DMACHINE=128 -o ../orig/os_preserved_c128.orig os_preserved.asm
;   acme -DMACHINE=4 -o ../orig/os_preserved_plus4.orig os_preserved.asm
;   acme -DMACHINE=1 -o ../orig/os_preserved_pet.orig os_preserved.asm
;   acme -DMACHINE=2 -o ../orig/os_preserved_apple2.orig os_preserved.asm
;
; (It isn't meant to do anything useful when run.)

    * = $2000

!if MACHINE = 128 {
chrin   = $ffcf
chrout  = $ffd2
chkin   = $ffc6
scnkey  = $ff9f
indfet  = $ff74
primm   = $ff7d

start
    ; 1. BASIN (CHRIN) preserves X on the C128 (its cassette path changes Y)
    ldx #3
    ldy #4
    jsr chrin
    stx $fb                 ; X=3, Y not known

    ; 2. INDFET preserves Y (A is the byte fetched, X the bank's
    ;    configuration)
    ldy #2
    lda #$fa
    ldx #1
    jsr indfet
    sty $fc                 ; Y=2

    ; 3. PRIMM preserves A, X and Y, and goes on after its string
    lda #1
    ldx #2
    ldy #3
    jsr primm
    !text "HI", 0
    sta $fb                 ; A=1, X=2, Y=3

    ; 4. SCNKEY changes all three (whatever the guide's entry seems to say)
    ldx #4
    jsr scnkey
    stx $fb                 ; X not known

    ; 5. CHKIN sets Y to 0 on an error, so Y isn't preserved
    ldy #5
    ldx #2
    jsr chkin
    sty $fc                 ; Y not known

    ; 6. CHROUT writes only $90-$ff of zero page, as on the C64
    lda #1
    sta $80
    sta $90
    jsr chrout
    lda $80                 ; A=1
    lda $90                 ; not known
    rts
}

!if MACHINE = 4 {
chrin   = $ffcf
ciout   = $ffa8
close   = $ffc3
primm   = $ff4f

start
    ; 1. BASIN (CHRIN) preserves X and Y on the Plus/4
    ldx #3
    ldy #4
    jsr chrin
    stx $fb                 ; X=3, Y=4

    ; 2. CIOUT preserves A, X and Y (on the serial bus and the 1551's
    ;    parallel port alike)
    lda #$41
    jsr ciout
    sta $fc                 ; A=$41

    ; 3. PRIMM preserves A, X and Y
    lda #1
    ldx #2
    ldy #3
    jsr primm
    !text "HI", 0
    sta $fb                 ; A=1, X=2, Y=3

    ; 4. CLOSE changes Y (the guide gives A and X)
    ldy #1
    lda #2
    jsr close
    sty $fc                 ; Y not known
    rts
}

!if MACHINE = 1 {
chrout  = $ffd2
clrchn  = $ffcc

start
    ; 1. A loop that prints with CHROUT, which preserves Y: so the message
    ;    is a table of 5 bytes, and Y is 5 after the loop
    ldy #0
-   lda message,y
    jsr chrout
    iny
    cpy #5
    bne -
    sty $fb                 ; Y=5

    ; 2. CLRCHN preserves Y
    ldy #7
    jsr clrchn
    sty $fc                 ; Y=7

    ; 3. With BASIC 4, the Kernal uses zero page from $8d
    lda #1
    sta $8c
    sta $8d
    jsr chrout
    lda $8c                 ; A=1
    lda $8d                 ; not known
    rts

message
    !text "HELLO"
}

!if MACHINE = 2 {
wait    = $fca8
cout    = $fded
cout1   = $fdf0
setinv  = $fe80
plot    = $f800

start
    ; 1. A loop that prints with COUT1, which preserves A, X and Y: so the
    ;    message is a table of 5 bytes, and X is 5 after the loop
    ldx #0
-   lda message,x
    jsr cout1
    inx
    cpx #5
    bne -
    stx $06                 ; X=5

    ; 2. WAIT preserves X and Y
    ldx #3
    ldy #4
    lda #$10
    jsr wait
    stx $07                 ; X=3, Y=4

    ; 3. SETINV preserves A and X (and sets Y to $3f)
    lda #1
    ldx #2
    ldy #9
    jsr setinv
    sta $06                 ; A=1, X=2, Y not known

    ; 4. PLOT preserves X and Y
    ldx #6
    ldy #10
    lda #5
    jsr plot
    stx $07                 ; X=6, Y=10

    ; 5. COUT goes through CSW, which can point anywhere, so nothing is
    ;    preserved
    ldx #2
    lda #$c1
    jsr cout
    stx $06                 ; X not known
    rts

message
    !text "HELLO"
}
