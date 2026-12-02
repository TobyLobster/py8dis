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
basic_rnd_seed  = $0088
jiffy_clock     = $008d
io_start_ptr    = $00fb
STAH            = $00fc

; Kernal entry points ($ffc0-$fff9)
CLRCHN  = $ffcc
CHROUT  = $ffd2

    .org $2000

pydis_start:
start:
    ldy #0                                                            ; 2000: a0 00       ..  A:-- X:-- Y:00 n---Z-
    ; Print "hello"
; $2002 referenced 1 time by $200b
loop_c2002:
    lda l2024,y                                                       ; 2002: b9 24 20    .$  A:-- X:-- Y:0- ------ ; A=character to output
    jsr CHROUT                                                        ; 2005: 20 d2 ff     R. A:-- X:-- Y:0- ------ ; Output a character
    iny                                                               ; 2008: c8          H   A:-- X:-- Y:0- n---z-
    cpy #5                                                            ; 2009: c0 05       ..  A:-- X:-- Y:0- ----??
    bne loop_c2002                                                    ; 200b: d0 f5       P.  A:-- X:-- Y:05 n---ZC
    sty io_start_ptr                                                  ; 200d: 84 fb       ..  A:-- X:-- Y:05 n---ZC [fb]:05 ; Y=5
    ldy #7                                                            ; 200f: a0 07       ..  A:-- X:-- Y:07 n---zC [fb]:05
    jsr CLRCHN                                                        ; 2011: 20 cc ff     L. A:-- X:-- Y:07 ------ ; Restore the default input and output (keyboard and screen)
    sty STAH                                                          ; 2014: 84 fc       ..  A:-- X:-- Y:07 ------ [fc]:07
    lda #1                                                            ; 2016: a9 01       ..  A:01 X:-- Y:07 n---z- [fc]:07 ; A=character to output
    sta basic_rnd_seed+4                                              ; 2018: 85 8c       ..  A:01 X:-- Y:07 n---z- [8c]:01 [fc]:07
    sta jiffy_clock                                                   ; 201a: 85 8d       ..  A:01 X:-- Y:07 n---z- [8c]:01 [8d]:01 [fc]:07
    jsr CHROUT                                                        ; 201c: 20 d2 ff     R. A:-- X:-- Y:07 ------ [8c]:01 ; Output $01
    lda basic_rnd_seed+4                                              ; 201f: a5 8c       ..  A:01 X:-- Y:07 n---z- [8c]:01 ; Redundant instruction?
    lda jiffy_clock                                                   ; 2021: a5 8d       ..  A:-- X:-- Y:07 ------ [8c]:01
    rts                                                               ; 2023: 60          .   A:-- X:-- Y:-- ------

; A table of 5 bytes, indexed by Y (0 to 4), read at $2002
; $2024 referenced 1 time by $2002
l2024:
    .byte "hello"                                                     ; 2024: 48 45 4c... hel
pydis_end:


; Label references by decreasing frequency:
;     CHROUT:         2
;     jiffy_clock:    2
;     CLRCHN:         1
;     STAH:           1
;     io_start_ptr:   1
;     l2024:          1
;     loop_c2002:     1

; Automatically generated labels:
;     l2024
;     loop_c2002

; Stats:
;
;     Total size (Code + Data) = 41 bytes
;     Code                     = 36 bytes (88%)
;     Data                     = 5 bytes (12%)
;
;     Number of instructions   = 17
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 5 bytes
;     Number of strings        = 1

