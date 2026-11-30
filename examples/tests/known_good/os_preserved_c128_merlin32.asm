; Assemble with Merlin 32, which writes the program to the file DSK names
; (os_preserved_c128_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . os_preserved_c128_merlin32.asm

    typ $06
    dsk os_preserved_c128_merlin32

; Memory locations

; Zero page ($00-$ff)
POINT       equ $80
io_status   equ $90
l00fb       equ $fb
l00fc       equ $fc

; Kernal entry points ($ff47-$fff9)
INDFET  equ $ff74
PRIMM   equ $ff7d
SCNKEY  equ $ff9f
CHKIN   equ $ffc6
CHRIN   equ $ffcf
CHROUT  equ $ffd2

    org $2000

pydis_start
start
    ldx #3                                                            ; 2000: a2 03       ..  A:-- X:03 Y:-- n---z-
    ldy #4                                                            ; 2002: a0 04       ..  A:-- X:03 Y:04 n---z-
    jsr CHRIN                                                         ; 2004: 20 cf ff     O. A:-- X:03 Y:-- ------ ; Read a character from the input channel
    stx l00fb                                                         ; 2007: 86 fb       ..  A:-- X:03 Y:-- ------ [fb]:03
    ldy #2                                                            ; 2009: a0 02       ..  A:-- X:03 Y:02 n---z- [fb]:03 ; Y=index
    lda #$fa                                                          ; 200b: a9 fa       ..  A:fa X:03 Y:02 N---z- [fb]:03 ; A=zero page address of the pointer
    ldx #1                                                            ; 200d: a2 01       ..  A:fa X:01 Y:02 n---z- [fb]:03 ; X=bank
    jsr INDFET                                                        ; 200f: 20 74 ff     .. A:-- X:-- Y:02 ------ ; Read a byte from any bank (LDA (pointer),Y)
    sty l00fc                                                         ; 2012: 84 fc       ..  A:-- X:-- Y:02 ------ [fc]:02
    lda #1                                                            ; 2014: a9 01       ..  A:01 X:-- Y:02 n---z- [fc]:02
    ldx #2                                                            ; 2016: a2 02       ..  A:01 X:02 Y:02 n---z- [fc]:02
    ldy #3                                                            ; 2018: a0 03       ..  A:01 X:02 Y:03 n---z- [fc]:02
    jsr PRIMM                                                         ; 201a: 20 7d ff     .. A:01 X:02 Y:03 ------ ; Print the zero-terminated string that follows the JSR
    dfb $48, $49, 0 ; petscii "hi", $00                               ; 201d: 48 49 00    hi.

    sta l00fb                                                         ; 2020: 85 fb       ..  A:01 X:02 Y:03 ------ [fb]:01 ; A=1
    ldx #4                                                            ; 2022: a2 04       ..  A:01 X:04 Y:03 n---z- [fb]:01
    jsr SCNKEY                                                        ; 2024: 20 9f ff     .. A:-- X:-- Y:-- ------ ; Scan the keyboard
    stx l00fb                                                         ; 2027: 86 fb       ..  A:-- X:-- Y:-- ------
    ldy #5                                                            ; 2029: a0 05       ..  A:-- X:-- Y:05 n---z-
    ldx #2                                                            ; 202b: a2 02       ..  A:-- X:02 Y:05 n---z- ; X=logical file number
    jsr CHKIN                                                         ; 202d: 20 c6 ff     F. A:-- X:-- Y:-- ------ ; Open a channel for input
    sty l00fc                                                         ; 2030: 84 fc       ..  A:-- X:-- Y:-- ------
    lda #1                                                            ; 2032: a9 01       ..  A:01 X:-- Y:-- n---z- ; A=character to output
    sta POINT                                                         ; 2034: 85 80       ..  A:01 X:-- Y:-- n---z- [80]:01
    sta io_status                                                     ; 2036: 85 90       ..  A:01 X:-- Y:-- n---z- [80]:01 [90]:01
    jsr CHROUT                                                        ; 2038: 20 d2 ff     R. A:-- X:-- Y:-- ------ [80]:01 ; Output $01
    lda POINT                                                         ; 203b: a5 80       ..  A:01 X:-- Y:-- n---z- [80]:01 ; Redundant instruction?
    lda io_status                                                     ; 203d: a5 90       ..  A:-- X:-- Y:-- ------ [80]:01
    rts                                                               ; 203f: 60          .   A:-- X:-- Y:-- ------

pydis_end


; Label references by decreasing frequency:
;     l00fb:       3
;     POINT:       2
;     io_status:   2
;     l00fc:       2
;     CHKIN:       1
;     CHRIN:       1
;     CHROUT:      1
;     INDFET:      1
;     PRIMM:       1
;     SCNKEY:      1

; Automatically generated labels:
;     l00fb
;     l00fc

; Stats:
;
;     Total size (Code + Data) = 64 bytes
;     Code                     = 61 bytes (95%)
;     Data                     = 3 bytes (5%)
;
;     Number of instructions   = 28
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 3 bytes
;     Number of strings        = 1
