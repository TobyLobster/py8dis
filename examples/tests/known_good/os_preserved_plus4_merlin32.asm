; Assemble with Merlin 32, which writes the program to the file DSK names
; (os_preserved_plus4_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . os_preserved_plus4_merlin32.asm

    typ $06
    dsk os_preserved_plus4_merlin32

; Memory locations

; Zero page ($00-$ff)
CURBNK  equ $fb
XON     equ $fc

; Kernal entry points ($ff40-$fff9)
PRIMM   equ $ff4f
CIOUT   equ $ffa8
CLOSE   equ $ffc3
CHRIN   equ $ffcf

    org $2000

pydis_start
start
    ldx #3                                                            ; 2000: a2 03       ..  A:-- X:03 Y:-- n---z-
    ldy #4                                                            ; 2002: a0 04       ..  A:-- X:03 Y:04 n---z-
    jsr CHRIN                                                         ; 2004: 20 cf ff     O. A:-- X:03 Y:04 ------ ; Read a character from the input channel
    stx CURBNK                                                        ; 2007: 86 fb       ..  A:-- X:03 Y:04 ------ [fb]:03
    lda #$41 ; 'a'                                                    ; 2009: a9 41       .a  A:41 X:03 Y:04 n---z- [fb]:03 ; A=byte to send
    jsr CIOUT                                                         ; 200b: 20 a8 ff     .. A:41 X:03 Y:04 ------ ; Send a byte over the serial bus
    sta XON                                                           ; 200e: 85 fc       ..  A:41 X:03 Y:04 ------ [fc]:41
    lda #1                                                            ; 2010: a9 01       ..  A:01 X:03 Y:04 n---z- [fc]:41
    ldx #2                                                            ; 2012: a2 02       ..  A:01 X:02 Y:04 n---z- [fc]:41
    ldy #3                                                            ; 2014: a0 03       ..  A:01 X:02 Y:03 n---z- [fc]:41
    jsr PRIMM                                                         ; 2016: 20 4f ff     o. A:01 X:02 Y:03 ------ ; Print the zero-terminated string that follows the JSR
    dfb $48, $49, 0 ; petscii "hi", $00                               ; 2019: 48 49 00    hi.

    sta CURBNK                                                        ; 201c: 85 fb       ..  A:01 X:02 Y:03 ------ [fb]:01 ; A=1
    ldy #1                                                            ; 201e: a0 01       ..  A:01 X:02 Y:01 n---z- [fb]:01
    lda #2                                                            ; 2020: a9 02       ..  A:02 X:02 Y:01 n---z- [fb]:01 ; A=logical file number
    jsr CLOSE                                                         ; 2022: 20 c3 ff     C. A:-- X:-- Y:-- ------ ; Close a logical file
    sty XON                                                           ; 2025: 84 fc       ..  A:-- X:-- Y:-- ------
    rts                                                               ; 2027: 60          .   A:-- X:-- Y:-- ------

pydis_end


; Label references by decreasing frequency:
;     CURBNK:   2
;     XON:      2
;     CHRIN:    1
;     CIOUT:    1
;     CLOSE:    1
;     PRIMM:    1

; Stats:
;
;     Total size (Code + Data) = 40 bytes
;     Code                     = 37 bytes (92%)
;     Data                     = 3 bytes (8%)
;
;     Number of instructions   = 17
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 3 bytes
;     Number of strings        = 1
