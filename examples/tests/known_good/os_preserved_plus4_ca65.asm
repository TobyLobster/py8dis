; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; The character map for PETSCII (for strings and character literals)
    .charmap $41, $c1 ; 'A'
    .charmap $42, $c2 ; 'B'
    .charmap $43, $c3 ; 'C'
    .charmap $44, $c4 ; 'D'
    .charmap $45, $c5 ; 'E'
    .charmap $46, $c6 ; 'F'
    .charmap $47, $c7 ; 'G'
    .charmap $48, $c8 ; 'H'
    .charmap $49, $c9 ; 'I'
    .charmap $4a, $ca ; 'J'
    .charmap $4b, $cb ; 'K'
    .charmap $4c, $cc ; 'L'
    .charmap $4d, $cd ; 'M'
    .charmap $4e, $ce ; 'N'
    .charmap $4f, $cf ; 'O'
    .charmap $50, $d0 ; 'P'
    .charmap $51, $d1 ; 'Q'
    .charmap $52, $d2 ; 'R'
    .charmap $53, $d3 ; 'S'
    .charmap $54, $d4 ; 'T'
    .charmap $55, $d5 ; 'U'
    .charmap $56, $d6 ; 'V'
    .charmap $57, $d7 ; 'W'
    .charmap $58, $d8 ; 'X'
    .charmap $59, $d9 ; 'Y'
    .charmap $5a, $da ; 'Z'
    .charmap $61, $41 ; 'a'
    .charmap $62, $42 ; 'b'
    .charmap $63, $43 ; 'c'
    .charmap $64, $44 ; 'd'
    .charmap $65, $45 ; 'e'
    .charmap $66, $46 ; 'f'
    .charmap $67, $47 ; 'g'
    .charmap $68, $48 ; 'h'
    .charmap $69, $49 ; 'i'
    .charmap $6a, $4a ; 'j'
    .charmap $6b, $4b ; 'k'
    .charmap $6c, $4c ; 'l'
    .charmap $6d, $4d ; 'm'
    .charmap $6e, $4e ; 'n'
    .charmap $6f, $4f ; 'o'
    .charmap $70, $50 ; 'p'
    .charmap $71, $51 ; 'q'
    .charmap $72, $52 ; 'r'
    .charmap $73, $53 ; 's'
    .charmap $74, $54 ; 't'
    .charmap $75, $55 ; 'u'
    .charmap $76, $56 ; 'v'
    .charmap $77, $57 ; 'w'
    .charmap $78, $58 ; 'x'
    .charmap $79, $59 ; 'y'
    .charmap $7a, $5a ; 'z'

; Memory locations

; Zero page ($0000-$00ff)
CURBNK  = $00fb
XON     = $00fc

; Kernal entry points ($ff40-$fff9)
PRIMM   = $ff4f
CIOUT   = $ffa8
CLOSE   = $ffc3
CHRIN   = $ffcf

    .org $2000

pydis_start:
start:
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
    .byte "hi", 0                                                     ; 2019: 48 49 00    hi.

    sta CURBNK                                                        ; 201c: 85 fb       ..  A:01 X:02 Y:03 ------ [fb]:01 ; A=1
    ldy #1                                                            ; 201e: a0 01       ..  A:01 X:02 Y:01 n---z- [fb]:01
    lda #2                                                            ; 2020: a9 02       ..  A:02 X:02 Y:01 n---z- [fb]:01 ; A=logical file number
    jsr CLOSE                                                         ; 2022: 20 c3 ff     C. A:-- X:-- Y:-- ------ ; Close a logical file
    sty XON                                                           ; 2025: 84 fc       ..  A:-- X:-- Y:-- ------
    rts                                                               ; 2027: 60          .   A:-- X:-- Y:-- ------

pydis_end:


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

