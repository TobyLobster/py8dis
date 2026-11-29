; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0070   = $0070

; Other
l0400   = $0400
l0401   = $0401
l0402   = $0402

    .org $2000

pydis_start:
start:
    lda l0070                                                         ; 2000: a5 70       .p
    bmi return_1                                                      ; 2002: 30 13       0.
    cmp #3                                                            ; 2004: c9 03       ..
    bcs return_2                                                      ; 2006: b0 04       ..
    tax                                                               ; 2008: aa          .
    jsr sub_c200d                                                     ; 2009: 20 0d 20     .
return_2:
    rts                                                               ; 200c: 60          `

sub_c200d:
    ; On Entry:
    ;     X: 0, 1 or 2
    lda l201b,x                                                       ; 200d: bd 1b 20    ..
    pha                                                               ; 2010: 48          H
    lda l2018,x                                                       ; 2011: bd 18 20    ..
    pha                                                               ; 2014: 48          H
    lda #0                                                            ; 2015: a9 00       ..
return_1:
    rts                                                               ; 2017: 60          `

; The low bytes of a jump table of 3 entries (each the address minus 1, for the RTS at $2017)
l2018:
    .byte <(sub_c201e - 1)                                            ; 2018: 1d          .
    .byte <(sub_c2024 - 1)                                            ; 2019: 23          #
    .byte <(sub_c202a - 1)                                            ; 201a: 29          )
; The high bytes of the jump table
l201b:
    .byte >(sub_c201e - 1)                                            ; 201b: 20
    .byte >(sub_c2024 - 1)                                            ; 201c: 20
    .byte >(sub_c202a - 1)                                            ; 201d: 20

sub_c201e:
    lda #$41 ; 'A'                                                    ; 201e: a9 41       .A
    sta l0400                                                         ; 2020: 8d 00 04    ...
    rts                                                               ; 2023: 60          `

sub_c2024:
    lda #$42 ; 'B'                                                    ; 2024: a9 42       .B
    sta l0401                                                         ; 2026: 8d 01 04    ...
    rts                                                               ; 2029: 60          `

sub_c202a:
    lda #$43 ; 'C'                                                    ; 202a: a9 43       .C
    sta l0402                                                         ; 202c: 8d 02 04    ...
    rts                                                               ; 202f: 60          `

pydis_end:

.assert (<(sub_c201e - 1)) = $1d, error, "Assertion failed: <(sub_c201e - 1) = $1d"
.assert (<(sub_c2024 - 1)) = $23, error, "Assertion failed: <(sub_c2024 - 1) = $23"
.assert (<(sub_c202a - 1)) = $29, error, "Assertion failed: <(sub_c202a - 1) = $29"
.assert (>(sub_c201e - 1)) = $20, error, "Assertion failed: >(sub_c201e - 1) = $20"
.assert (>(sub_c2024 - 1)) = $20, error, "Assertion failed: >(sub_c2024 - 1) = $20"
.assert (>(sub_c202a - 1)) = $20, error, "Assertion failed: >(sub_c202a - 1) = $20"

; Automatically generated labels:
;     l0070
;     l0400
;     l0401
;     l0402
;     l2018
;     l201b
;     return_1
;     return_2
;     sub_c200d
;     sub_c201e
;     sub_c2024
;     sub_c202a

; Stats:
;
;     Total size (Code + Data) = 48 bytes
;     Code                     = 42 bytes (88%)
;     Data                     = 6 bytes (12%)
;
;     Number of instructions   = 22
;     Number of data bytes     = 6 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

