; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
rnd     = $000d
l000e   = $000e
l000f   = $000f
l0010   = $0010
l0011   = $0011
seed    = $0070
l0071   = $0071
l0072   = $0072
galois  = $0074
l0075   = $0075
l0076   = $0076
l0077   = $0077
taps    = $0078
l0079   = $0079
l007a   = $007a
other   = $007c
l007d   = $007d
l007e   = $007e
l007f   = $007f
counter = $0080
l0081   = $0081
l0082   = $0082

    .org $2000

pydis_start:
start:
    lda #$a5                                                          ; 2000: a9 a5       ..
    sta taps                                                          ; 2002: 85 78       .x
    lda #$1d                                                          ; 2004: a9 1d       ..
    sta l0079                                                         ; 2006: 85 79       .y
    jsr next_random                                                   ; 2008: 20 33 20     3
    jsr next_random_2                                                 ; 200b: 20 49 20     I
    jsr next_random_3                                                 ; 200e: 20 6a 20     j
    jsr next_random_4                                                 ; 2011: 20 90 20     .
    jsr next_random_5                                                 ; 2014: 20 a8 20     .
    jsr sub_c20bb                                                     ; 2017: 20 bb 20     .
    jsr sub_c20c2                                                     ; 201a: 20 c2 20     .
    jsr return_1                                                      ; 201d: 20 32 20     2
    ; Step the random number generator in seed to l0072 (a 24-bit shift register)
    lda seed                                                          ; 2020: a5 70       .p
    and #$48 ; 'H'                                                    ; 2022: 29 48       )H
    adc #$38 ; '8'                                                    ; 2024: 69 38       i8
    asl                                                               ; 2026: 0a          .
    asl                                                               ; 2027: 0a          .
    rol l0072                                                         ; 2028: 26 72       &r
    rol l0071                                                         ; 202a: 26 71       &q
    rol seed                                                          ; 202c: 26 70       &p
    jsr sub_c20d5                                                     ; 202e: 20 d5 20     .
    rts                                                               ; 2031: 60          `

return_1:
    ; On Exit:
    ;     C is preserved
    rts                                                               ; 2032: 60          `

next_random:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    ; Step the random number generator in seed to l0072 (a 24-bit shift register), and
    ; set A to seed
    ldx #8                                                            ; 2033: a2 08       ..
loop_c2035:
    lda seed                                                          ; 2035: a5 70       .p
    and #$48 ; 'H'                                                    ; 2037: 29 48       )H
    adc #$38 ; '8'                                                    ; 2039: 69 38       i8
    asl                                                               ; 203b: 0a          .
    asl                                                               ; 203c: 0a          .
    rol l0072                                                         ; 203d: 26 72       &r
    rol l0071                                                         ; 203f: 26 71       &q
    rol seed                                                          ; 2041: 26 70       &p
    dex                                                               ; 2043: ca          .
    bne loop_c2035                                                    ; 2044: d0 ef       ..
    lda seed                                                          ; 2046: a5 70       .p
    rts                                                               ; 2048: 60          `

next_random_2:
    ; On Entry:
    ;     l0079: $1d
    ;     taps: $a5
    ;     $7a, galois, l0075, l0076 and l0077 are inputs
    ; Step the random number generator in galois to l0077 (a 32-bit shift register),
    ; with its taps in taps to l007a, and set A to l0077
    ldy #8                                                            ; 2049: a0 08       ..
loop_c204b:
    clc                                                               ; 204b: 18          .
    lda l0077                                                         ; 204c: a5 77       .w
    bpl c205c                                                         ; 204e: 10 0c       ..
    ; Exclusive-OR 3 bytes from taps onto galois
    ldx #2                                                            ; 2050: a2 02       ..
loop_c2052:
    lda galois,x                                                      ; 2052: b5 74       .t
    eor taps,x                                                        ; 2054: 55 78       Ux
    sta galois,x                                                      ; 2056: 95 74       .t
    dex                                                               ; 2058: ca          .
    bpl loop_c2052                                                    ; 2059: 10 f7       ..
    sec                                                               ; 205b: 38          8
c205c:
    rol galois                                                        ; 205c: 26 74       &t
    rol l0075                                                         ; 205e: 26 75       &u
    rol l0076                                                         ; 2060: 26 76       &v
    rol l0077                                                         ; 2062: 26 77       &w
    dey                                                               ; 2064: 88          .
    bne loop_c204b                                                    ; 2065: d0 e4       ..
    lda l0077                                                         ; 2067: a5 77       .w
    rts                                                               ; 2069: 60          `

next_random_3:
    ; On Entry:
    ;     l007d, l007e, l007f and other are inputs
    ; Step the random number generator in other to l007f (a 32-bit shift register)
    ldy #8                                                            ; 206a: a0 08       ..
c206c:
    clc                                                               ; 206c: 18          .
    lda l007f                                                         ; 206d: a5 7f       ..
    bpl c2084                                                         ; 206f: 10 13       ..
    lda l007e                                                         ; 2071: a5 7e       .~
    eor #$76 ; 'v'                                                    ; 2073: 49 76       Iv
    sta l007e                                                         ; 2075: 85 7e       .~
    lda l007d                                                         ; 2077: a5 7d       .}
    eor #$b5                                                          ; 2079: 49 b5       I.
    sta l007d                                                         ; 207b: 85 7d       .}
    lda other                                                         ; 207d: a5 7c       .|
    eor #$53 ; 'S'                                                    ; 207f: 49 53       IS
    sta other                                                         ; 2081: 85 7c       .|
    sec                                                               ; 2083: 38          8
c2084:
    rol other                                                         ; 2084: 26 7c       &|
    rol l007d                                                         ; 2086: 26 7d       &}
    rol l007e                                                         ; 2088: 26 7e       &~
    rol l007f                                                         ; 208a: 26 7f       &.
    dey                                                               ; 208c: 88          .
    bne c206c                                                         ; 208d: d0 dd       ..
    rts                                                               ; 208f: 60          `

next_random_4:
    ; On Entry:
    ;     l000e, l000f, l0010, l0011 and rnd are inputs
    ; Step the random number generator in rnd to l0011, as BBC BASIC's RND does (32
    ; steps of a 33-bit shift register)
    ldy #$20 ; ' '                                                    ; 2090: a0 20       .
loop_c2092:
    lda l000f                                                         ; 2092: a5 0f       ..
    lsr                                                               ; 2094: 4a          J
    lsr                                                               ; 2095: 4a          J
    lsr                                                               ; 2096: 4a          J
    eor l0011                                                         ; 2097: 45 11       E.
    ror                                                               ; 2099: 6a          j
    rol rnd                                                           ; 209a: 26 0d       &.
    rol l000e                                                         ; 209c: 26 0e       &.
    rol l000f                                                         ; 209e: 26 0f       &.
    rol l0010                                                         ; 20a0: 26 10       &.
    rol l0011                                                         ; 20a2: 26 11       &.
    dey                                                               ; 20a4: 88          .
    bne loop_c2092                                                    ; 20a5: d0 eb       ..
    rts                                                               ; 20a7: 60          `

next_random_5:
    ; On Entry:
    ;     l000e, l000f, l0010, l0011 and rnd are inputs
    ; Step the random number generator in rnd to l0011 (1 step of BBC BASIC's 33-bit
    ; shift register, of which RND makes 32)
    lda l000f                                                         ; 20a8: a5 0f       ..
    lsr                                                               ; 20aa: 4a          J
    lsr                                                               ; 20ab: 4a          J
    lsr                                                               ; 20ac: 4a          J
    eor l0011                                                         ; 20ad: 45 11       E.
    ror                                                               ; 20af: 6a          j
    rol rnd                                                           ; 20b0: 26 0d       &.
    rol l000e                                                         ; 20b2: 26 0e       &.
    rol l000f                                                         ; 20b4: 26 0f       &.
    rol l0010                                                         ; 20b6: 26 10       &.
    rol l0011                                                         ; 20b8: 26 11       &.
    rts                                                               ; 20ba: 60          `

sub_c20bb:
    ; On Entry:
    ;     counter, l0081 and l0082 are inputs
    asl counter                                                       ; 20bb: 06 80       ..
    rol l0081                                                         ; 20bd: 26 81       &.
    rol l0082                                                         ; 20bf: 26 82       &.
    rts                                                               ; 20c1: 60          `

sub_c20c2:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    lda seed                                                          ; 20c2: a5 70       .p
    and #$30 ; '0'                                                    ; 20c4: 29 30       )0
    adc #$26 ; '&'                                                    ; 20c6: 69 26       i&
    asl                                                               ; 20c8: 0a          .
    asl                                                               ; 20c9: 0a          .
    rol l0072                                                         ; 20ca: 26 72       &r
    rol l0071                                                         ; 20cc: 26 71       &q
    rol seed                                                          ; 20ce: 26 70       &p
    adc seed                                                          ; 20d0: 65 70       ep
    sta seed                                                          ; 20d2: 85 70       .p
    rts                                                               ; 20d4: 60          `

sub_c20d5:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    txa                                                               ; 20d5: 8a          .
    pha                                                               ; 20d6: 48          H
    ; Step the random number generator in seed to l0072 (a 24-bit shift register)
    ldy #4                                                            ; 20d7: a0 04       ..
loop_c20d9:
    lda seed                                                          ; 20d9: a5 70       .p
    and #$48 ; 'H'                                                    ; 20db: 29 48       )H
    adc #$38 ; '8'                                                    ; 20dd: 69 38       i8
    asl                                                               ; 20df: 0a          .
    asl                                                               ; 20e0: 0a          .
    rol l0072                                                         ; 20e1: 26 72       &r
    rol l0071                                                         ; 20e3: 26 71       &q
    rol seed                                                          ; 20e5: 26 70       &p
    dey                                                               ; 20e7: 88          .
    bne loop_c20d9                                                    ; 20e8: d0 ef       ..
    pla                                                               ; 20ea: 68          h
    tax                                                               ; 20eb: aa          .
    lda seed                                                          ; 20ec: a5 70       .p
    and #$0f                                                          ; 20ee: 29 0f       ).
    sta counter                                                       ; 20f0: 85 80       ..
    rts                                                               ; 20f2: 60          `

pydis_end:


; Automatically generated labels:
;     c205c
;     c206c
;     c2084
;     l000e
;     l000f
;     l0010
;     l0011
;     l0071
;     l0072
;     l0075
;     l0076
;     l0077
;     l0079
;     l007a
;     l007d
;     l007e
;     l007f
;     l0081
;     l0082
;     loop_c2035
;     loop_c204b
;     loop_c2052
;     loop_c2092
;     loop_c20d9
;     return_1
;     sub_c20bb
;     sub_c20c2
;     sub_c20d5

; Stats:
;
;     Total size (Code + Data) = 243 bytes
;     Code                     = 243 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 137
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

