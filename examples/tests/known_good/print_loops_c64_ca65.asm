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

; Kernal entry points ($ff81-$fff9)
CHROUT  = $ffd2

    .org $c000

pydis_start:
start:
    jsr sub_cc007                                                     ; c000: 20 07 c0     ..
    jsr sub_cc015                                                     ; c003: 20 15 c0     ..
    rts                                                               ; c006: 60          .

; $c007 referenced 1 time by $c000
sub_cc007:
    ldx #0                                                            ; c007: a2 00       ..
    ; Output $93 (clear screen)
    ; Print "hello\n"
    ; Output $1c (red)
    ; Print "there"
; $c009 referenced 1 time by $c012
loop_cc009:
    lda lc023,x                                                       ; c009: bd 23 c0    .#. ; A=character to output
    beq return_1                                                      ; c00c: f0 06       ..
    jsr CHROUT                                                        ; c00e: 20 d2 ff     R. ; Output a character
    inx                                                               ; c011: e8          .
    bne loop_cc009                                                    ; c012: d0 f5       P.
; $c014 referenced 1 time by $c00c
return_1:
    rts                                                               ; c014: 60          .

; $c015 referenced 1 time by $c003
sub_cc015:
    ; Call CHROUT 6 times, with A from the 6 bytes at lc031
    ldy #0                                                            ; c015: a0 00       ..
; $c017 referenced 1 time by $c020
loop_cc017:
    lda lc031,y                                                       ; c017: b9 31 c0    .1. ; A=character to output
    jsr CHROUT                                                        ; c01a: 20 d2 ff     R. ; Output a character
    iny                                                               ; c01d: c8          H
    cpy #6                                                            ; c01e: c0 06       ..
    bne loop_cc017                                                    ; c020: d0 f5       P.
    rts                                                               ; c022: 60          .

; $c023 referenced 1 time by $c009
lc023:
    .byte $93                                                         ; c023: 93          .
    .byte "hello"                                                     ; c024: 48 45 4c... hel
    .byte $0d, $1c                                                    ; c029: 0d 1c       ..
    .byte "there"                                                     ; c02b: 54 48 45... the
    .byte 0                                                           ; c030: 00          .
; A table of 6 bytes, indexed by Y (0 to 5), read at $c017
; $c031 referenced 1 time by $c017
lc031:
    .byte $a9, 0, $8d, 0, $1c, $60                                    ; c031: a9 00 8d... ...
pydis_end:


; Label references by decreasing frequency:
;     CHROUT:       2
;     lc023:        1
;     lc031:        1
;     loop_cc009:   1
;     loop_cc017:   1
;     return_1:     1
;     sub_cc007:    1
;     sub_cc015:    1

; Automatically generated labels:
;     lc023
;     lc031
;     loop_cc009
;     loop_cc017
;     return_1
;     sub_cc007
;     sub_cc015

; Stats:
;
;     Total size (Code + Data) = 55 bytes
;     Code                     = 35 bytes (64%)
;     Data                     = 20 bytes (36%)
;
;     Number of instructions   = 17
;     Number of data bytes     = 10 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 10 bytes
;     Number of strings        = 2

