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
    jsr next_random                                                   ; 2008: 20 4e 20     N
    jsr next_random_2                                                 ; 200b: 20 64 20     d
    jsr next_random_3                                                 ; 200e: 20 85 20     .
    jsr next_random_4                                                 ; 2011: 20 ab 20     .
    jsr next_random_5                                                 ; 2014: 20 c3 20     .
    jsr sub_c20d6                                                     ; 2017: 20 d6 20     .
    jsr sub_c20dd                                                     ; 201a: 20 dd 20     .
    jsr return_1                                                      ; 201d: 20 4d 20     M
    ; Step the random number generator in seed to l0072 (a 24-bit shift register)
    lda seed                                                          ; 2020: a5 70       .p
    and #$48 ; 'H'                                                    ; 2022: 29 48       )H
    adc #$38 ; '8'                                                    ; 2024: 69 38       i8
    asl                                                               ; 2026: 0a          .
    asl                                                               ; 2027: 0a          .
    rol l0072                                                         ; 2028: 26 72       &r
    rol l0071                                                         ; 202a: 26 71       &q
    rol seed                                                          ; 202c: 26 70       &p
    jsr sub_c20f0                                                     ; 202e: 20 f0 20     .
    ; Set A to a random number from 0 to 7
    jsr next_random                                                   ; 2031: 20 4e 20     N
    and #7                                                            ; 2034: 29 07       ).
    sta counter                                                       ; 2036: 85 80       ..
c2038:
    ; Set A to a random number from 1 to 9
    jsr next_random                                                   ; 2038: 20 4e 20     N
    and #$0f                                                          ; 203b: 29 0f       ).
    beq c2038                                                         ; 203d: f0 f9       ..
    cmp #$0a                                                          ; 203f: c9 0a       ..
    bcs c2038                                                         ; 2041: b0 f5       ..
    sta counter                                                       ; 2043: 85 80       ..
    jsr next_random                                                   ; 2045: 20 4e 20     N
    and #$81                                                          ; 2048: 29 81       ).
    sta counter                                                       ; 204a: 85 80       ..
    rts                                                               ; 204c: 60          `

return_1:
    ; On Exit:
    ;     C is preserved
    rts                                                               ; 204d: 60          `

next_random:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    ; Step the random number generator in seed to l0072 (a 24-bit shift register), and
    ; set A to seed
    ldx #8                                                            ; 204e: a2 08       ..
loop_c2050:
    lda seed                                                          ; 2050: a5 70       .p
    and #$48 ; 'H'                                                    ; 2052: 29 48       )H
    adc #$38 ; '8'                                                    ; 2054: 69 38       i8
    asl                                                               ; 2056: 0a          .
    asl                                                               ; 2057: 0a          .
    rol l0072                                                         ; 2058: 26 72       &r
    rol l0071                                                         ; 205a: 26 71       &q
    rol seed                                                          ; 205c: 26 70       &p
    dex                                                               ; 205e: ca          .
    bne loop_c2050                                                    ; 205f: d0 ef       ..
    lda seed                                                          ; 2061: a5 70       .p
    rts                                                               ; 2063: 60          `

next_random_2:
    ; On Entry:
    ;     l0079: $1d
    ;     taps: $a5
    ;     $7a, galois, l0075, l0076 and l0077 are inputs
    ; Step the random number generator in galois to l0077 (a 32-bit shift register),
    ; with its taps in taps to l007a, and set A to l0077
    ldy #8                                                            ; 2064: a0 08       ..
loop_c2066:
    clc                                                               ; 2066: 18          .
    lda l0077                                                         ; 2067: a5 77       .w
    bpl c2077                                                         ; 2069: 10 0c       ..
    ; Exclusive-OR 3 bytes from taps onto galois
    ldx #2                                                            ; 206b: a2 02       ..
loop_c206d:
    lda galois,x                                                      ; 206d: b5 74       .t
    eor taps,x                                                        ; 206f: 55 78       Ux
    sta galois,x                                                      ; 2071: 95 74       .t
    dex                                                               ; 2073: ca          .
    bpl loop_c206d                                                    ; 2074: 10 f7       ..
    sec                                                               ; 2076: 38          8
c2077:
    rol galois                                                        ; 2077: 26 74       &t
    rol l0075                                                         ; 2079: 26 75       &u
    rol l0076                                                         ; 207b: 26 76       &v
    rol l0077                                                         ; 207d: 26 77       &w
    dey                                                               ; 207f: 88          .
    bne loop_c2066                                                    ; 2080: d0 e4       ..
    lda l0077                                                         ; 2082: a5 77       .w
    rts                                                               ; 2084: 60          `

next_random_3:
    ; On Entry:
    ;     l007d, l007e, l007f and other are inputs
    ; Step the random number generator in other to l007f (a 32-bit shift register)
    ldy #8                                                            ; 2085: a0 08       ..
c2087:
    clc                                                               ; 2087: 18          .
    lda l007f                                                         ; 2088: a5 7f       ..
    bpl c209f                                                         ; 208a: 10 13       ..
    lda l007e                                                         ; 208c: a5 7e       .~
    eor #$76 ; 'v'                                                    ; 208e: 49 76       Iv
    sta l007e                                                         ; 2090: 85 7e       .~
    lda l007d                                                         ; 2092: a5 7d       .}
    eor #$b5                                                          ; 2094: 49 b5       I.
    sta l007d                                                         ; 2096: 85 7d       .}
    lda other                                                         ; 2098: a5 7c       .|
    eor #$53 ; 'S'                                                    ; 209a: 49 53       IS
    sta other                                                         ; 209c: 85 7c       .|
    sec                                                               ; 209e: 38          8
c209f:
    rol other                                                         ; 209f: 26 7c       &|
    rol l007d                                                         ; 20a1: 26 7d       &}
    rol l007e                                                         ; 20a3: 26 7e       &~
    rol l007f                                                         ; 20a5: 26 7f       &.
    dey                                                               ; 20a7: 88          .
    bne c2087                                                         ; 20a8: d0 dd       ..
    rts                                                               ; 20aa: 60          `

next_random_4:
    ; On Entry:
    ;     l000e, l000f, l0010, l0011 and rnd are inputs
    ; Step the random number generator in rnd to l0011, as BBC BASIC's RND does (32
    ; steps of a 33-bit shift register)
    ldy #$20 ; ' '                                                    ; 20ab: a0 20       .
loop_c20ad:
    lda l000f                                                         ; 20ad: a5 0f       ..
    lsr                                                               ; 20af: 4a          J
    lsr                                                               ; 20b0: 4a          J
    lsr                                                               ; 20b1: 4a          J
    eor l0011                                                         ; 20b2: 45 11       E.
    ror                                                               ; 20b4: 6a          j
    rol rnd                                                           ; 20b5: 26 0d       &.
    rol l000e                                                         ; 20b7: 26 0e       &.
    rol l000f                                                         ; 20b9: 26 0f       &.
    rol l0010                                                         ; 20bb: 26 10       &.
    rol l0011                                                         ; 20bd: 26 11       &.
    dey                                                               ; 20bf: 88          .
    bne loop_c20ad                                                    ; 20c0: d0 eb       ..
    rts                                                               ; 20c2: 60          `

next_random_5:
    ; On Entry:
    ;     l000e, l000f, l0010, l0011 and rnd are inputs
    ; Step the random number generator in rnd to l0011 (1 step of BBC BASIC's 33-bit
    ; shift register, of which RND makes 32)
    lda l000f                                                         ; 20c3: a5 0f       ..
    lsr                                                               ; 20c5: 4a          J
    lsr                                                               ; 20c6: 4a          J
    lsr                                                               ; 20c7: 4a          J
    eor l0011                                                         ; 20c8: 45 11       E.
    ror                                                               ; 20ca: 6a          j
    rol rnd                                                           ; 20cb: 26 0d       &.
    rol l000e                                                         ; 20cd: 26 0e       &.
    rol l000f                                                         ; 20cf: 26 0f       &.
    rol l0010                                                         ; 20d1: 26 10       &.
    rol l0011                                                         ; 20d3: 26 11       &.
    rts                                                               ; 20d5: 60          `

sub_c20d6:
    ; On Entry:
    ;     counter, l0081 and l0082 are inputs
    asl counter                                                       ; 20d6: 06 80       ..
    rol l0081                                                         ; 20d8: 26 81       &.
    rol l0082                                                         ; 20da: 26 82       &.
    rts                                                               ; 20dc: 60          `

sub_c20dd:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    lda seed                                                          ; 20dd: a5 70       .p
    and #$30 ; '0'                                                    ; 20df: 29 30       )0
    adc #$26 ; '&'                                                    ; 20e1: 69 26       i&
    asl                                                               ; 20e3: 0a          .
    asl                                                               ; 20e4: 0a          .
    rol l0072                                                         ; 20e5: 26 72       &r
    rol l0071                                                         ; 20e7: 26 71       &q
    rol seed                                                          ; 20e9: 26 70       &p
    adc seed                                                          ; 20eb: 65 70       ep
    sta seed                                                          ; 20ed: 85 70       .p
    rts                                                               ; 20ef: 60          `

sub_c20f0:
    ; On Entry:
    ;     C is an input
    ;     l0071, l0072 and seed are inputs
    txa                                                               ; 20f0: 8a          .
    pha                                                               ; 20f1: 48          H
    ; Step the random number generator in seed to l0072 (a 24-bit shift register)
    ldy #4                                                            ; 20f2: a0 04       ..
loop_c20f4:
    lda seed                                                          ; 20f4: a5 70       .p
    and #$48 ; 'H'                                                    ; 20f6: 29 48       )H
    adc #$38 ; '8'                                                    ; 20f8: 69 38       i8
    asl                                                               ; 20fa: 0a          .
    asl                                                               ; 20fb: 0a          .
    rol l0072                                                         ; 20fc: 26 72       &r
    rol l0071                                                         ; 20fe: 26 71       &q
    rol seed                                                          ; 2100: 26 70       &p
    dey                                                               ; 2102: 88          .
    bne loop_c20f4                                                    ; 2103: d0 ef       ..
    pla                                                               ; 2105: 68          h
    tax                                                               ; 2106: aa          .
    lda seed                                                          ; 2107: a5 70       .p
    and #$0f                                                          ; 2109: 29 0f       ).
    sta counter                                                       ; 210b: 85 80       ..
    rts                                                               ; 210d: 60          `

pydis_end:


; Automatically generated labels:
;     c2038
;     c2077
;     c2087
;     c209f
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
;     loop_c2050
;     loop_c2066
;     loop_c206d
;     loop_c20ad
;     loop_c20f4
;     return_1
;     sub_c20d6
;     sub_c20dd
;     sub_c20f0

; Stats:
;
;     Total size (Code + Data) = 270 bytes
;     Code                     = 270 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 149
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

